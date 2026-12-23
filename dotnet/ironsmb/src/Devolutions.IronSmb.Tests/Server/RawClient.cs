using System.Buffers.Binary;
using System.Net;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>A client whose frames the test makes itself, to send what a correct client never does.</summary>
internal sealed class RawClient : IDisposable
{
    private readonly Stream _stream;
    private readonly SmbCredential _credential;
    private SessionCrypto? _crypto;
    private ulong _nextMessageId = 1;

    /// <summary>The SMB1 NEGOTIATE of Windows clients.</summary>
    public static byte[] Smb1Negotiate { get; } =
    [
        0xFF, .. "SMB"u8, 0x72, .. new byte[28],
        34, 0, .. "\u0002NT LM 0.12\0\u0002SMB 2.002\0\u0002SMB 2.???\0"u8,
    ];

    private RawClient(Stream stream, SmbCredential credential)
    {
        _stream = stream;
        _credential = credential;
    }

    /// <summary>What the NEGOTIATE settled, after <see cref="ConnectAsync"/>.</summary>
    public ConnectionInfo? Info { get; private set; }

    public ulong SessionId { get; private set; }

    /// <summary>A connection on which nothing was sent.</summary>
    public static Task<RawClient> OpenAsync(TestServer server) => OpenAsync(server.Address, TestServer.Credential);

    /// <summary>A connection past NEGOTIATE.</summary>
    public static Task<RawClient> ConnectAsync(TestServer server) =>
        ConnectAsync(server.Address, server.Options, TestServer.Credential);

    /// <summary>
    /// A connection past NEGOTIATE, to something else than a test server; <paramref name="fromSmb1"/> begins it as
    /// Windows clients do: in SMB1, offering SMB2 ([MS-SMB2] 3.3.5.3.1).
    /// </summary>
    public static async Task<RawClient> ConnectAsync(
        IPEndPoint address, SmbClientOptions options, SmbCredential credential, bool fromSmb1 = false)
    {
        return await ConnectAsync(await TestNetwork.Instance.ConnectAsync(address), options, credential, fromSmb1);
    }

    /// <summary>The same over a stream, which this closes.</summary>
    public static async Task<RawClient> ConnectAsync(
        Stream stream, SmbClientOptions options, SmbCredential credential, bool fromSmb1 = false)
    {
        var client = new RawClient(stream, credential);
        if (fromSmb1)
        {
            await client.SendAsync(Smb1Negotiate);
            var response = Assert.Single(await client.ReceiveAsync());
            Assert.Equal((0UL, 1), (response.Header.MessageId, response.Header.Credits));
            Assert.Equal(Dialect.Wildcard, Assert.IsType<NegotiateResponse>(response.Body).Dialect);
        }

        var negotiator = new Negotiator(options, "localhost");
        var message = negotiator.Request.EncodeRequest(
            new Header { Credits = 1, MessageId = fromSmb1 ? client._nextMessageId++ : 0 });
        await client.SendAsync(message);
        negotiator.RequestSent(message);
        client.Info = negotiator.ResponseReceived(await client.ReceiveFrameAsync());
        return client;
    }

    /// <summary>A connection with a session.</summary>
    public static async Task<RawClient> AuthenticateAsync(TestServer server)
    {
        var client = await ConnectAsync(server);
        await client.AuthenticateAsync();
        return client;
    }

    public SessionSetup NewSetup() =>
        SessionSetup.Create(Info!, _credential, SspiSecurityContextFactory.Instance);

    /// <summary>The header of the next request: one credit charged, 64 asked for.</summary>
    public Header NextHeader(ushort charge = 1) => new()
    {
        MessageId = _nextMessageId++,
        CreditCharge = charge,
        Credits = 64,
        SessionId = SessionId,
    };

    /// <summary>Sends a frame as it is.</summary>
    public async Task SendAsync(ReadOnlyMemory<byte> message) => await SmbTransport.WriteFrameAsync(_stream, message);

    /// <summary>Sends bytes without framing them.</summary>
    public async Task SendUnframedAsync(ReadOnlyMemory<byte> bytes) => await _stream.WriteAsync(bytes);

    /// <summary>Sends the requests as one encrypted chain, in this session whatever their headers say.</summary>
    public Task SendEncryptedAsync(params (Header Header, RequestBody Body)[] requests)
    {
        var chain = requests.Select(request => request.Body.EncodeRequest(request.Header)).ToArray();
        Framing.ChainCompound(chain);
        return SendAsync(_crypto!.Encryption!.Encrypt(SessionId, chain.SelectMany(message => message).ToArray()));
    }

    /// <summary>Sends one encrypted request and returns the status of its response.</summary>
    public async Task<NtStatus> RequestAsync(Header header, RequestBody body)
    {
        await SendEncryptedAsync((header, body));
        return (await ReceiveAsync())[0].Header.Status;
    }

    /// <summary>The messages of the next frame.</summary>
    public async Task<IReadOnlyList<ResponseMessage>> ReceiveAsync() =>
        Assert.IsAssignableFrom<IReadOnlyList<ResponseMessage>>(await TryReceiveAsync());

    /// <summary>The messages of the next frame; null once the server closed the connection.</summary>
    public async Task<IReadOnlyList<ResponseMessage>?> TryReceiveAsync()
    {
        if (await TryReceiveFrameAsync() is not { } frame)
        {
            return null;
        }

        var opened = Codec.OpenFrame(frame, _ => _crypto?.Decryption);
        return [.. opened.SplitMessages().Select(ResponseMessage.Decode)];
    }

    /// <summary>Checks that the server answers nothing more, and closes the connection.</summary>
    public async Task ExpectEndAsync() => Assert.Null(await TryReceiveFrameAsync());

    /// <summary>
    /// Starts new sessions, none to the end, until the server refuses one; returns how many it took.
    /// </summary>
    public async Task<int> StartSessionsAsync(int most)
    {
        for (var started = 0; started < most; started++)
        {
            using var setup = NewSetup();
            await SendAsync((await setup.StartAsync()).EncodeRequest(NextHeader() with { SessionId = 0 }));
            var status = (await ReceiveAsync())[0].Header.Status;
            if (status != NtStatus.MoreProcessingRequired)
            {
                Assert.Equal(NtStatus.InsufficientResources, status);
                return started;
            }
        }

        return most;
    }

    /// <summary>Opens a session, whose keys the later messages use.</summary>
    public async Task AuthenticateAsync()
    {
        using var setup = NewSetup();
        var request = await setup.StartAsync();
        while (true)
        {
            SessionId = setup.SessionId;
            var message = request.EncodeRequest(NextHeader());
            await SendAsync(message);
            setup.RequestSent(message);
            switch (await setup.ResponseReceivedAsync(await ReceiveFrameAsync()))
            {
                case SessionStep.Send send:
                    request = send.Request;
                    break;
                case SessionStep.Established established:
                    SessionId = established.Info.SessionId;
                    _crypto = SessionCrypto.FromSession(established.Info);
                    return;
                case var step:
                    throw new InvalidOperationException($"unexpected {step}");
            }
        }
    }

    public void Dispose() => _stream.Dispose();

    private static async Task<RawClient> OpenAsync(IPEndPoint address, SmbCredential credential) =>
        new(await TestNetwork.Instance.ConnectAsync(address), credential);

    private async Task<byte[]> ReceiveFrameAsync() => Assert.IsType<byte[]>(await TryReceiveFrameAsync());

    /// <summary>The next frame; null once the server closed the connection.</summary>
    private async Task<byte[]?> TryReceiveFrameAsync()
    {
        try
        {
            return await SmbTransport.ReadFrameAsync(_stream).AsTask().WaitAsync(TestServer.Patience);
        }
        catch (IOException)
        {
            // Reset: the server had not read everything.
            return null;
        }
    }
}

/// <summary>What a man in the middle does to the responses, for a <see cref="RelayConnector"/>.</summary>
internal static class Forger
{
    private const int StatusOffset = 8;
    private const int SessionIdOffset = 40;

    /// <summary>The data length of a READ response, and the count of a WRITE ([MS-SMB2] 2.2.20, 2.2.22).</summary>
    private const int CountOffset = Header.Size + 4;

    /// <summary>
    /// The last byte flipped, the signature removed, and a <c>SessionId</c> the client does not know.
    /// </summary>
    public static byte[] Forge(byte[] frame)
    {
        Unsign(frame);
        BinaryPrimitives.WriteUInt64LittleEndian(frame.AsSpan(SessionIdOffset), 0xBAD0_BAD0);
        frame[^1] ^= 0xFF;
        return frame;
    }

    /// <summary>Takes the signature off the final SESSION_SETUP response.</summary>
    public static byte[] UnsignSessionSetup(byte[] frame)
    {
        if (IsSuccess(frame, Command.SessionSetup))
        {
            Unsign(frame);
        }

        return frame;
    }

    /// <summary>Ends SESSION_SETUP without the server's last token, and the signature that would show it.</summary>
    public static byte[] DropLastToken(byte[] frame)
    {
        if (!IsSuccess(frame, Command.SessionSetup))
        {
            return frame;
        }

        // SecurityBufferLength, and the buffer.
        Unsign(frame);
        frame.AsSpan(Header.Size + 6, 2).Clear();
        return frame[..(Header.Size + 8)];
    }

    /// <summary>Makes the session of the final SESSION_SETUP response one of a guest, which nothing signs.</summary>
    public static byte[] MakeGuest(byte[] frame)
    {
        if (IsSuccess(frame, Command.SessionSetup))
        {
            Unsign(frame);
            frame[Header.Size + 2] |= (byte)SessionFlags.IsGuest;
        }

        return frame;
    }

    /// <summary>Takes the signature off the IOCTL responses.</summary>
    public static byte[] UnsignIoctls(byte[] frame)
    {
        if (IsOf(frame, Command.Ioctl))
        {
            Unsign(frame);
        }

        return frame;
    }

    /// <summary>Makes a READ or WRITE response say one byte more than it was asked for.</summary>
    public static byte[] AddOneByte(byte[] frame)
    {
        if (IsOf(frame, Command.Read) || IsOf(frame, Command.Write))
        {
            frame[CountOffset]++;
        }

        return IsOf(frame, Command.Read) ? [.. frame, 0] : frame;
    }

    /// <summary>
    /// Makes the output of an IOCTL, QUERY_DIRECTORY, CHANGE_NOTIFY or QUERY_INFO response 65537 bytes long.
    /// </summary>
    public static byte[] LengthenOutputs(byte[] frame)
    {
        const int Longer = 65537;

        // OutputOffset and OutputCount of an IOCTL, OutputBufferOffset and OutputBufferLength of the others ([MS-SMB2]
        // 2.2.32, 2.2.34, 2.2.36, 2.2.38).
        var (offset, count) = IsSuccess(frame, Command.Ioctl) ? (Header.Size + 32, Header.Size + 36)
            : IsSuccess(frame, Command.QueryDirectory) || IsSuccess(frame, Command.ChangeNotify)
                || IsSuccess(frame, Command.QueryInfo) ? (Header.Size + 2, Header.Size + 4)
            : (0, 0);
        if (offset != 0)
        {
            Array.Resize(ref frame, BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(offset)) + Longer);
            BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(count), Longer);
        }

        return frame;
    }

    /// <summary>A READ response that carries half of the data it had.</summary>
    public static byte[] HalveReads(byte[] frame)
    {
        if (!IsSuccess(frame, Command.Read))
        {
            return frame;
        }

        var count = BinaryPrimitives.ReadInt32LittleEndian(frame.AsSpan(CountOffset));
        var half = (count + 1) / 2;
        BinaryPrimitives.WriteInt32LittleEndian(frame.AsSpan(CountOffset), half);
        return frame[..^(count - half)];
    }

    /// <summary>
    /// A QUERY_INFO response (<c>FileNetworkOpenInformation</c>) whose file is as long as can be.
    /// </summary>
    public static byte[] EndlessFile(byte[] frame)
    {
        if (IsSuccess(frame, Command.QueryInfo))
        {
            frame.AsSpan(Header.Size + 8 + 40, 8).Fill(0xFF);
        }

        return frame;
    }

    /// <summary>A QUERY_DIRECTORY response whose names have <paramref name="other"/> for each <c>#</c>.</summary>
    public static byte[] ReplaceHashes(byte[] frame, char other)
    {
        if (IsSuccess(frame, Command.QueryDirectory))
        {
            MemoryMarshal.Cast<byte, char>(frame.AsSpan(Header.Size + 8)).Replace('#', other);
        }

        return frame;
    }

    private static bool IsOf(byte[] frame, Command command) =>
        FrameKinds.Detect(frame) == FrameKind.Smb2 && Header.Decode(frame).Command == command;

    private static bool IsSuccess(byte[] frame, Command command) => IsOf(frame, command)
        && BinaryPrimitives.ReadUInt32LittleEndian(frame.AsSpan(StatusOffset)) == (uint)NtStatus.Success;

    private static void Unsign(byte[] frame)
    {
        frame[Header.FlagsOffset] &= unchecked((byte)~HeaderFlags.Signed);
        frame.AsSpan(Header.SignatureOffset, 16).Clear();
    }
}
