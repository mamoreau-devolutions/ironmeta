using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Compression;

namespace Devolutions.IronSmb.Tests.Pdu;

public class MessageTests
{
    private static readonly FileId SomeFile = new(0x0102_0304_0506_0708, 0x1112_1314_1516_1718);

    /// <summary>One request of each kind, with its variable parts.</summary>
    public static IReadOnlyList<RequestBody> Requests { get; } =
    [
        new NegotiateRequest
        {
            SecurityMode = SecurityMode.SigningEnabled,
            Capabilities = Capabilities.LargeMtu | Capabilities.Encryption,
            ClientGuid = Guid.NewGuid(),
            Dialects = Dialects.All,
            Contexts =
            [
                new PreauthIntegrityCapabilities { Salt = TestData.Noise(32, 1) },
                new EncryptionCapabilities { Ciphers = [CipherId.Aes128Gcm, CipherId.Aes128Ccm] },
                new NetNameContext { Name = "server" },
                new SigningCapabilities { Algorithms = [SigningAlgorithmId.AesGmac] },
                new CompressionCapabilities { Algorithms = CompressionAlgorithms.Supported, Chained = true },
                OtherNegotiateContext.TransportCapabilities(OtherNegotiateContext.AcceptTransportLevelSecurity),
            ],
        },
        new SessionSetupRequest { PreviousSessionId = 9, SecurityBuffer = new byte[] { 1, 2 } },
        new LogoffRequest(),
        new TreeConnectRequest { Path = @"\\s\x" },
        new TreeDisconnectRequest(),
        new CreateRequest
        {
            DesiredAccess = AccessMask.GenericRead,
            ShareAccess = ShareAccess.Read | ShareAccess.Write,
            CreateDisposition = CreateDisposition.OpenIf,
            CreateOptions = CreateOptions.NonDirectoryFile,
            Name = @"dir\file.txt",
            Contexts =
            [
                new CreateContext(CreateContext.QueryMaximalAccess, ReadOnlyMemory<byte>.Empty),
                new CreateContext(CreateContext.QueryOnDiskId, new byte[] { 1, 2, 3 }),
            ],
        },
        new CloseRequest { Flags = CloseFlags.PostQueryAttributes, FileId = SomeFile },
        new FlushRequest { FileId = SomeFile },
        new ReadRequest { Length = 100_000, Offset = 5, FileId = SomeFile, Flags = ReadFlags.RequestCompressed },
        new WriteRequest { Offset = 7, FileId = SomeFile, Data = new byte[] { 1 }, Flags = WriteFlags.WriteThrough },
        new LockRequest
        {
            FileId = SomeFile,
            LockSequence = 3,
            Locks = [new LockElement(1, 2, LockFlags.ExclusiveLock), new LockElement(3, 4, LockFlags.Unlock)],
        },
        new IoctlRequest
        {
            ControlCode = ControlCode.PipeTransceive,
            FileId = SomeFile,
            Input = new byte[] { 1 },
            MaxOutputResponse = 70_000,
            Flags = IoctlFlags.IsFsctl,
        },
        new CancelRequest(),
        new EchoRequest(),
        new QueryDirectoryRequest
        {
            FileInformationClass = FileInformationClass.IdBothDirectory,
            Pattern = "*",
            FileId = SomeFile,
            OutputBufferLength = 65536,
        },
        new ChangeNotifyRequest
        {
            Flags = ChangeNotifyFlags.WatchTree,
            FileId = SomeFile,
            CompletionFilter = CompletionFilter.All,
            OutputBufferLength = 4096,
        },
        new QueryInfoRequest { InfoType = InfoType.File, Input = new byte[] { 1 }, FileId = SomeFile, Flags = 4 },
        new SetInfoRequest { InfoType = InfoType.File, Buffer = new byte[] { 1 }, FileId = SomeFile },
        new OplockBreakAcknowledgment(OplockLevel.LevelII, SomeFile),
        new LeaseBreakAcknowledgment(Guid.NewGuid(), LeaseState.ReadHandle),
    ];

    /// <summary>One response of each kind.</summary>
    public static IReadOnlyList<(Command Command, ResponseBody Body)> Responses { get; } =
    [
        (Command.Negotiate, new NegotiateResponse
        {
            SecurityMode = SecurityMode.SigningEnabled | SecurityMode.SigningRequired,
            Dialect = Dialect.Smb311,
            ServerGuid = Guid.NewGuid(),
            Capabilities = Capabilities.LargeMtu,
            MaxTransactSize = 65536,
            MaxReadSize = 1 << 20,
            MaxWriteSize = 1 << 20,
            SystemTime = new FileTime(1),
            SecurityBuffer = new byte[] { 0x60, 0x01, 0x00 },
            Contexts =
            [
                new PreauthIntegrityCapabilities { Salt = TestData.Noise(32, 2) },
                new EncryptionCapabilities { Ciphers = [CipherId.Aes256Gcm] },
            ],
        }),
        (Command.SessionSetup, new SessionSetupResponse
        {
            SessionFlags = SessionFlags.EncryptData, SecurityBuffer = new byte[] { 1, 2, 3 },
        }),
        (Command.Logoff, new LogoffResponse()),
        (Command.TreeConnect, new TreeConnectResponse { MaximalAccess = AccessMask.FileAllAccess }),
        (Command.TreeDisconnect, new TreeDisconnectResponse()),
        (Command.Create, new CreateResponse
        {
            CreateAction = CreateAction.Created,
            EndOfFile = 42,
            FileId = SomeFile,
            Contexts = [new CreateContext(CreateContext.QueryMaximalAccess, new byte[8])],
        }),
        (Command.Close, new CloseResponse { EndOfFile = 5, FileAttributes = FileAttributes.Archive }),
        (Command.Flush, new FlushResponse()),
        (Command.Read, new ReadResponse { Data = new byte[] { 1, 2, 3 }, DataRemaining = 4 }),
        (Command.Write, new WriteResponse { Count = 3 }),
        (Command.Lock, new LockResponse()),
        (Command.Ioctl, new IoctlResponse
        {
            ControlCode = ControlCode.SrvCopyChunk, Input = new byte[] { 1 }, Output = new byte[] { 2, 3 },
        }),
        (Command.Echo, new EchoResponse()),
        (Command.QueryDirectory, new QueryDirectoryResponse { Buffer = new byte[] { 1, 2 } }),
        (Command.ChangeNotify, new ChangeNotifyResponse { Buffer = new byte[] { 1, 2 } }),
        (Command.QueryInfo, new QueryInfoResponse { Buffer = new byte[] { 1, 2 } }),
        (Command.SetInfo, new SetInfoResponse()),
        (Command.OplockBreak, new OplockBreakResponse(OplockLevel.LevelII, SomeFile)),
        (Command.OplockBreak, new LeaseBreakResponse(Guid.NewGuid(), LeaseState.Read)),
        (Command.OplockBreak, new LeaseBreakNotification
        {
            NewEpoch = 4,
            AckRequired = true,
            LeaseKey = Guid.NewGuid(),
            CurrentState = LeaseState.ReadWriteHandle,
            NewState = LeaseState.ReadHandle,
        }),
    ];

    [Fact]
    public void RequestsRoundTrip()
    {
        foreach (var body in Requests)
        {
            var header = new Header(body.Command) { MessageId = 3, TreeId = 4, SessionId = 5 };
            var decoded = RequestMessage.Decode(new RequestMessage(header, body).Encode());
            Assert.Equal(header, decoded.Header);
            Dump.AssertEqual(body, decoded.Body);
        }
    }

    [Fact]
    public void ResponsesRoundTrip()
    {
        foreach (var (command, body) in Responses)
        {
            var header = new Header(command) { Flags = HeaderFlags.ServerToRedir };
            var decoded = ResponseMessage.Decode(new ResponseMessage(header, body).Encode());
            Assert.Equal(header, decoded.Header);
            Dump.AssertEqual(body, decoded.Body);
        }
    }

    /// <summary>Truncated and corrupted messages only fail with the exception of the codecs.</summary>
    [Fact]
    public void MalformedMessagesOnlyThrowWireFormatException()
    {
        var random = new Random(1);
        var encoded = Requests.Select(b => (Response: false, Bytes: b.EncodeRequest(new Header(b.Command))))
            .Concat(Responses.Select(r => (Response: true, Bytes: new ResponseMessage(
                new Header(r.Command) { Flags = HeaderFlags.ServerToRedir }, r.Body).Encode())));
        foreach (var (response, bytes) in encoded)
        {
            for (var length = 0; length < bytes.Length; length++)
            {
                Decode(response, bytes[..length]);
            }

            for (var i = 0; i < 2000; i++)
            {
                var corrupt = bytes.ToArray();
                for (var change = random.Next(1, 4); change > 0; change--)
                {
                    corrupt[random.Next(Header.Size, corrupt.Length)] =
                        random.Next(3) == 0 ? (byte)0xFF : (byte)random.Next(256);
                }

                Decode(response, corrupt);
            }
        }

        static void Decode(bool response, byte[] bytes)
        {
            try
            {
                _ = response ? (object)ResponseMessage.Decode(bytes) : RequestMessage.Decode(bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    /// <summary>STATUS_BUFFER_OVERFLOW comes with the output that fits, or with an error body.</summary>
    [Fact]
    public void AnOverflowMayBeAnError()
    {
        var header = new Header(Command.Ioctl)
        {
            Status = NtStatus.BufferOverflow,
            Flags = HeaderFlags.ServerToRedir,
        };
        foreach (var body in new ResponseBody[] { new ErrorResponse(), new IoctlResponse { Output = new byte[3] } })
        {
            Dump.AssertEqual(body, ResponseMessage.Decode(new ResponseMessage(header, body).Encode()).Body);
        }
    }

    /// <summary>Buffers follow the fixed part of the body: offset == 64 + (StructureSize &amp; ~1).</summary>
    [Fact]
    public void BufferOffsetsFollowTheFixedPart()
    {
        (Command Command, int OffsetAt)[] cases =
        [
            (Command.SessionSetup, 12),
            (Command.TreeConnect, 4),
            (Command.Create, 44),
            (Command.Write, 2),
            (Command.Ioctl, 24),
            (Command.QueryDirectory, 24),
            (Command.QueryInfo, 8),
            (Command.SetInfo, 8),
        ];
        foreach (var (command, offsetAt) in cases)
        {
            var bytes = Requests.First(r => r.Command == command).EncodeRequest(default);
            var size = BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(Header.Size));
            var offset = BinaryPrimitives.ReadUInt16LittleEndian(bytes.AsSpan(Header.Size + offsetAt));
            Assert.Equal(Header.Size + (size & ~1), offset);
        }
    }

    [Fact]
    public void ErrorBodySelection()
    {
        var header = new Header(Command.QueryDirectory) { Status = NtStatus.NoMoreFiles };
        var bytes = new ResponseMessage(header, new ErrorResponse()).Encode();
        Assert.IsType<ErrorResponse>(ResponseMessage.Decode(bytes).Body);

        header = new Header(Command.SessionSetup) { Status = NtStatus.MoreProcessingRequired };
        bytes = new ResponseMessage(header, new SessionSetupResponse { SecurityBuffer = new byte[3] }).Encode();
        Assert.IsType<SessionSetupResponse>(ResponseMessage.Decode(bytes).Body);
    }

    [Fact]
    public void CompoundChain()
    {
        List<byte[]> messages = [new EchoRequest().EncodeRequest(default), new EchoRequest().EncodeRequest(default)];
        Framing.ChainCompound(messages);
        Assert.Equal(72, messages[0].Length);
        var parts = Framing.SplitCompound(messages.SelectMany(m => m).ToArray());
        Assert.Equal(2, parts.Count);
        Assert.IsType<EchoRequest>(RequestMessage.Decode(parts[1]).Body);
    }

    [Fact]
    public void CreditChargeCountsPayloadIn64KiBUnits()
    {
        Assert.Equal(1, new EchoRequest().CreditCharge);
        Assert.Equal(1, new ReadRequest { Length = 65536 }.CreditCharge);
        Assert.Equal(2, new ReadRequest { Length = 65537 }.CreditCharge);
        Assert.Equal(16, new WriteRequest { Data = new byte[1 << 20] }.CreditCharge);
    }

    [Fact]
    public void HeaderRoundTrip()
    {
        var header = new Header(Command.Create)
        {
            CreditCharge = 1,
            Status = NtStatus.AccessDenied,
            Credits = 31,
            Flags = HeaderFlags.ServerToRedir | HeaderFlags.Signed,
            MessageId = 7,
            TreeId = 5,
            SessionId = 0x1122_3344_5566_7788,
            Signature = UInt128.MaxValue / 3,
        };
        var writer = new WireWriter();
        header.Encode(writer);
        Assert.Equal(Header.Size, writer.Length);
        Assert.Equal(header, Header.Decode(writer.WrittenSpan));

        header.Flags = HeaderFlags.ServerToRedir | HeaderFlags.AsyncCommand;
        header.AsyncId = 99;
        header.TreeId = 0;
        writer.Clear();
        header.Encode(writer);
        Assert.Equal(header, Header.Decode(writer.WrittenSpan));
    }

    [Fact]
    public void TransportFraming()
    {
        Assert.Equal([0, 0, 0, 3, 1, 2, 3], Framing.TransportFrame([1, 2, 3]));
        Assert.Equal(0x010203, Framing.TransportFrameLength([0, 1, 2, 3]));
        Assert.Throws<WireFormatException>(() => Framing.TransportFrameLength([0x85, 0, 0, 0]));
    }

    [Fact]
    public void TransformHeaderRoundTrip()
    {
        var header = new TransformHeader
        {
            Signature = TestData.Noise(16, 1),
            Nonce = TestData.Noise(16, 2),
            OriginalMessageSize = 100,
            Flags = TransformHeader.FlagEncrypted,
            SessionId = 0x55,
        };
        var writer = new WireWriter();
        header.Encode(writer);
        Assert.Equal(TransformHeader.Size, writer.Length);
        Assert.Equal(FrameKind.Transform, FrameKinds.Detect(writer.WrittenSpan));
        var reader = new WireReader(writer.WrittenSpan);
        Dump.AssertEqual(header, TransformHeader.Decode(ref reader));
    }

    [Fact]
    public void CreateContextsCannotOverlap()
    {
        // Entries 16 bytes apart, each claiming data over half the buffer: one copy per entry made decoding quadratic.
        // Each entry now ends where the next begins.
        var buffer = new byte[64 * 1024];
        for (var entry = 0; entry < buffer.Length; entry += 16)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(entry), 16);
            BinaryPrimitives.WriteUInt16LittleEndian(buffer.AsSpan(entry + 10), 16);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(entry + 12), 32 * 1024);
        }

        Assert.Throws<WireFormatException>(() => CreateContext.DecodeList(buffer));

        // A Next past the end of the list, or misaligned, is an error rather than the end of the list.
        var far = new byte[24];
        BinaryPrimitives.WriteUInt32LittleEndian(far, 0xFFFF_FFF0);
        Assert.Throws<WireFormatException>(() => CreateContext.DecodeList(far));
        BinaryPrimitives.WriteUInt32LittleEndian(far, 20);
        Assert.Throws<WireFormatException>(() => CreateContext.DecodeList(far));
    }

    [Fact]
    public void RootCreateHasNamePadding() =>
        Assert.Equal(64 + 57, new CreateRequest().EncodeRequest(new Header(Command.Create)).Length);

    [Fact]
    public void DialectParsing()
    {
        Assert.True(Dialects.TryParse("3.1.1", out var dialect));
        Assert.Equal(Dialect.Smb311, dialect);
        Assert.True(Dialects.TryParse("SMB 2.1", out dialect));
        Assert.Equal(Dialect.Smb21, dialect);
        Assert.False(Dialects.TryParse("1.0", out _));
        Assert.True(Dialect.Smb30.IsSmb3());
        Assert.False(Dialect.Smb21.IsSmb3());
        Assert.False(Dialect.Wildcard.IsSmb3());
    }

    [Fact]
    public void Smb1NegotiateOffersSmb2()
    {
        static byte[] Frame(byte command, string dialects) =>
            [0xFF, .. "SMB"u8, command, .. new byte[28], (byte)dialects.Length, 0, .. Encoding.ASCII.GetBytes(dialects)];
        var windows = Frame(0x72, "\u0002NT LM 0.12\0\u0002SMB 2.002\0\u0002SMB 2.???\0");
        Assert.Equal([Dialect.Smb202, Dialect.Wildcard], NegotiateRequest.FromSmb1(windows)!.Dialects);
        for (var length = 0; length < windows.Length; length++)
        {
            Assert.Null(NegotiateRequest.FromSmb1(windows.AsSpan(0, length)));
        }

        Assert.Null(NegotiateRequest.FromSmb1(Frame(0x72, "\u0002NT LM 0.12\0")));
        Assert.Null(NegotiateRequest.FromSmb1(Frame(0x73, "\u0002SMB 2.???\0")));
    }

    [Fact]
    public void StatusNamesAndSeverity()
    {
        Assert.Equal("STATUS_ACCESS_DENIED", NtStatus.AccessDenied.Name());
        Assert.True(NtStatus.AccessDenied.IsError());
        Assert.False(NtStatus.BufferOverflow.IsError());
        Assert.False(NtStatus.BufferOverflow.IsSuccess());
        Assert.True(NtStatus.Pending.IsSuccess());
        Assert.Contains("0x00001234", ((NtStatus)0x1234).Describe(), StringComparison.Ordinal);
    }

    [Fact]
    public void ValidateNegotiateInfoRoundTrips()
    {
        var request = new ValidateNegotiateInfoRequest
        {
            Capabilities = Capabilities.Dfs,
            Guid = Guid.NewGuid(),
            SecurityMode = SecurityMode.SigningEnabled,
            Dialects = [Dialect.Smb21, Dialect.Smb302],
        };
        Dump.AssertEqual(request, ValidateNegotiateInfoRequest.Decode(request.Encode()));
        var response = new ValidateNegotiateInfoResponse { Guid = Guid.NewGuid(), Dialect = Dialect.Smb302 };
        Assert.Equal(response, ValidateNegotiateInfoResponse.Decode(response.Encode()));
    }

    [Fact]
    public void EachMessageIdIsUsedOnceAndOnlyWhenGranted()
    {
        var window = new SequenceWindow();
        Assert.False(window.Take(1, 1), "not granted yet");
        Assert.True(window.Take(0, 0));
        Assert.Equal(0u, window.Credits);
        window.Grant(4);
        Assert.True(window.Take(2, 2), "out of order, two at once");
        Assert.False(window.Take(3, 1), "used");
        Assert.False(window.Take(1, 2), "one of them used");
        Assert.False(window.Take(4, 2), "one of them not granted");
        Assert.Equal(2u, window.Credits);
        Assert.True(window.Take(1, 1) && window.Take(4, 1));
        Assert.Equal(0u, window.Credits);
        Assert.False(window.Take(ulong.MaxValue, 2));
    }

    [Fact]
    public void ASkippedMessageIdDoesNotMakeTheWindowGrowForEver()
    {
        var window = new SequenceWindow();
        for (ulong id = 1; id < 100_000; id++)
        {
            window.Grant(1);
            Assert.True(window.Take(id, 1));
        }

        Assert.True(window.UsedCount <= SequenceWindow.MaxUsed);
        Assert.Equal(0u, window.Credits);
    }
}
