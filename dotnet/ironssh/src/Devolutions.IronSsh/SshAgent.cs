using System.Buffers.Binary;
using System.IO.Pipes;
using System.Net.Sockets;
using System.Security.Principal;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>
/// A client of an SSH agent (draft-ietf-sshm-ssh-agent): lists the keys it holds and has it sign, so that the private keys
/// never enter the process.
/// </summary>
public sealed class SshAgent : ISshAgent, IDisposable
{
    /// <summary>The named pipe of the OpenSSH agent service of Windows.</summary>
    public const string WindowsPipe = PipePrefix + "openssh-ssh-agent";

    private const string PipePrefix = @"\\.\pipe\";
    private const byte Failure = 5;
    private const byte RequestIdentities = 11;
    private const byte IdentitiesAnswer = 12;
    private const byte SignRequest = 13;
    private const byte SignResponse = 14;
    private const uint RsaSha256 = 2;
    private const uint RsaSha512 = 4;

    /// <summary>The largest message accepted: a list of many keys fits easily.</summary>
    private const int MaxMessage = 256 * 1024;

    private readonly Stream _stream;
    private readonly SemaphoreSlim _turn = new(1, 1);
    private bool _isBroken;

    /// <summary>An agent at the other end of a stream, which it owns from then on.</summary>
    public SshAgent(Stream stream) => _stream = stream;

    /// <summary>Connects to an agent, as <see cref="OpenAsync"/> finds it.</summary>
    /// <exception cref="SshException">There is none (<see cref="SshError.Agent"/>).</exception>
    public static async Task<SshAgent> ConnectAsync(string? path = null, CancellationToken cancellationToken = default) =>
        new(await OpenAsync(path, cancellationToken).ConfigureAwait(false));

    /// <summary>A connection to an agent as a stream, such as <see cref="SshClient.ForwardAgent"/> needs.</summary>
    /// <param name="path">
    /// A Unix socket or a Windows named pipe (<c>\\.\pipe\...</c>). Null for that of <c>SSH_AUTH_SOCK</c>, or, when it is not
    /// set, for that of the OpenSSH agent service on Windows.
    /// </param>
    /// <param name="cancellationToken">Gives up connecting.</param>
    /// <exception cref="SshException">There is none (<see cref="SshError.Agent"/>).</exception>
    public static async Task<Stream> OpenAsync(string? path = null, CancellationToken cancellationToken = default)
    {
        path ??= Environment.GetEnvironmentVariable("SSH_AUTH_SOCK");
        if (string.IsNullOrEmpty(path))
        {
            path = OperatingSystem.IsWindows() ? WindowsPipe : throw Error("SSH_AUTH_SOCK is not set");
        }

        try
        {
            if (OperatingSystem.IsWindows() && path.StartsWith(PipePrefix, StringComparison.OrdinalIgnoreCase))
            {
                // The agent learns who the user is, but cannot act for them.
                var pipe = new NamedPipeClientStream(
                    ".",
                    path[PipePrefix.Length..],
                    PipeDirection.InOut,
                    PipeOptions.Asynchronous,
                    TokenImpersonationLevel.Identification);
                try
                {
                    // For the time that another client keeps the pipe busy.
                    await pipe.ConnectAsync(1000, cancellationToken).ConfigureAwait(false);
                    return pipe;
                }
                catch
                {
                    await pipe.DisposeAsync().ConfigureAwait(false);
                    throw;
                }
            }

            return await LocalSocket.ConnectAsync(new UnixDomainSocketEndPoint(path), cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (e is IOException or SocketException or TimeoutException or UnauthorizedAccessException
            or ArgumentException or PlatformNotSupportedException)
        {
            throw Error($"{path}: {e.Message}", e);
        }
    }

    /// <summary>Connects to Pageant, as <see cref="OpenPageantAsync"/> does.</summary>
    /// <exception cref="SshException">It does not run (<see cref="SshError.Agent"/>).</exception>
    public static async Task<SshAgent> ConnectPageantAsync(CancellationToken cancellationToken = default) =>
        new(await OpenPageantAsync(cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// A connection to PuTTY's agent, Pageant, or to one that takes its place: by the named pipe that it has since PuTTY 0.75, or by
    /// its window. On Windows only.
    /// </summary>
    /// <exception cref="SshException">It does not run (<see cref="SshError.Agent"/>).</exception>
    public static async Task<Stream> OpenPageantAsync(CancellationToken cancellationToken = default)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw Error("Pageant runs on Windows only");
        }

        return await PageantPipe.OpenAsync(PageantPipe.Prefix, cancellationToken).ConfigureAwait(false)
            ?? (Stream)new PageantStream(PageantStream.Window);
    }

    /// <summary>The keys that the agent holds.</summary>
    public async Task<IReadOnlyList<SshAgentIdentity>> GetIdentitiesAsync(CancellationToken cancellationToken = default)
    {
        var reply = await RequestAsync([RequestIdentities], cancellationToken).ConfigureAwait(false);
        return Parse(reply, IdentitiesAnswer, "the key list", static (ref WireReader reader) =>
        {
            var identities = new List<SshAgentIdentity>();
            for (var left = reader.ReadUInt32BigEndian(); left != 0; left--)
            {
                identities.Add(new SshAgentIdentity(
                    reader.ReadSshBytes().ToArray(), Encoding.UTF8.GetString(reader.ReadSshBytes())));
            }

            return identities;
        });
    }

    /// <summary>
    /// Has the agent sign with a key of its own, using <paramref name="algorithm"/>, such as <c>ssh-ed25519</c> or
    /// <c>rsa-sha2-256</c>. Returns the signature blob: the algorithm, then the signature.
    /// </summary>
    public async Task<byte[]> SignAsync(
        byte[] publicKey, byte[] data, string algorithm, CancellationToken cancellationToken = default)
    {
        var request = new WireWriter();
        request.WriteByte(SignRequest);
        request.WriteSshBytes(publicKey);
        request.WriteSshBytes(data);
        request.WriteUInt32BigEndian(algorithm switch
        {
            "rsa-sha2-256" => RsaSha256,
            "rsa-sha2-512" => RsaSha512,
            _ => 0,
        });
        var reply = await RequestAsync(request.ToArray(), cancellationToken).ConfigureAwait(false);
        var signature = Parse(reply, SignResponse, "the signature", static (ref WireReader reader) =>
            reader.ReadSshBytes().ToArray());

        // An agent that ignores the RSA flags signs with SHA-1, `ssh-rsa`, which the server would refuse.
        var signedWith = ReadAlgorithm(signature);
        return signedWith == algorithm ? signature : throw Error($"signed with `{signedWith}`, not `{algorithm}`");
    }

    public void Dispose() => _stream.Dispose();

    private delegate T ReadBody<T>(ref WireReader reader);

    private static string ReadAlgorithm(byte[] signature)
    {
        try
        {
            var reader = new WireReader(signature);
            return reader.ReadSshString();
        }
        catch (WireFormatException e)
        {
            throw Error($"malformed answer: {e.Message}", e);
        }
    }

    private static T Parse<T>(byte[] reply, byte expected, string what, ReadBody<T> read)
    {
        if (reply[0] != expected)
        {
            throw Error(reply[0] == Failure
                ? $"the agent refused to give {what}"
                : $"unexpected answer type {reply[0]} for {what}");
        }

        try
        {
            var reader = new WireReader(reply.AsSpan(1));
            return read(ref reader);
        }
        catch (WireFormatException e)
        {
            throw Error($"malformed answer: {e.Message}", e);
        }
    }

    /// <summary>Sends a message and reads the answer. One at a time: the answers have no number.</summary>
    private async Task<byte[]> RequestAsync(byte[] message, CancellationToken cancellationToken)
    {
        await _turn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            if (_isBroken)
            {
                throw Error("an earlier request was given up, or failed");
            }

            // Until the answer is read: the next request would get it.
            _isBroken = true;
            var framed = new byte[sizeof(uint) + message.Length];
            BinaryPrimitives.WriteInt32BigEndian(framed, message.Length);
            message.CopyTo(framed, sizeof(uint));
            await _stream.WriteAsync(framed, cancellationToken).ConfigureAwait(false);
            await _stream.FlushAsync(cancellationToken).ConfigureAwait(false);
            var header = new byte[sizeof(uint)];
            await _stream.ReadExactlyAsync(header, cancellationToken).ConfigureAwait(false);
            var length = BinaryPrimitives.ReadUInt32BigEndian(header);
            if (length is 0 or > MaxMessage)
            {
                throw Error($"answer of {length} bytes");
            }

            var reply = new byte[length];
            await _stream.ReadExactlyAsync(reply, cancellationToken).ConfigureAwait(false);
            _isBroken = false;
            return reply;
        }
        catch (Exception e) when (e is IOException and not SshException or ObjectDisposedException)
        {
            throw Error(e.Message, e);
        }
        finally
        {
            _turn.Release();
        }
    }

    private static SshException Error(string message, Exception? innerException = null) =>
        new(SshError.Agent, $"SSH agent: {message}", innerException);
}
