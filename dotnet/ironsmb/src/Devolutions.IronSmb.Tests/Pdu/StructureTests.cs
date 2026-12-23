using System.Buffers.Binary;
using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Pdu.Rpc;

namespace Devolutions.IronSmb.Tests.Pdu;

public class StructureTests
{
    // [MS-SRVS] 2.2.2.4: the low half is the type, the rest are flags (0x02000000: a share of a cluster).
    [Theory]
    [InlineData(0x0000_0000, true, false)]
    [InlineData(0x8000_0000, true, true)]
    [InlineData(0x4200_0000, true, false)]
    [InlineData(0x0000_0001, false, false)]
    [InlineData(0x8000_0003, false, true)]
    public void ShareTypesTellSharesApart(uint type, bool isDisk, bool isSpecial)
    {
        var share = new ShareInfo1("share", (ShareTypes)type, "");
        Assert.Equal((isDisk, isSpecial), (share.IsDisk, share.IsSpecial));
    }

    [Fact]
    public void AccessDeniedIsToldApart()
    {
        var denied = new SmbRpcException("NetrShareEnum", 5);
        Assert.True(denied.IsAccessDenied);
        Assert.Equal("NetrShareEnum failed: access denied", denied.Message);
        Assert.False(new SmbRpcException("NetrShareEnum", 124).IsAccessDenied);
    }

    [Fact]
    public void LeaseContextsRoundTrip()
    {
        var v1 = new LeaseContext { Key = Guid.NewGuid(), State = LeaseState.ReadWriteHandle };
        Assert.Equal(LeaseContext.V1Size, v1.Encode().Length);
        Assert.Equal(v1, LeaseContext.Decode(v1.Encode()));
        var v2 = v1 with
        {
            IsV2 = true,
            Flags = LeaseFlags.ParentLeaseKeySet,
            ParentKey = Guid.NewGuid(),
            Epoch = 3,
        };
        Assert.Equal(LeaseContext.V2Size, v2.Encode().Length);
        Assert.Equal(v2, LeaseContext.Decode(v2.Encode()));
        Assert.Throws<WireFormatException>(() => LeaseContext.Decode(new byte[40]));
    }

    [Fact]
    public void DurableContextsRoundTrip()
    {
        var fileId = new FileId(0x1122, 0x3344);
        Assert.Equal(fileId, DurableHandleV1.DecodeReconnect(DurableHandleV1.EncodeReconnect(fileId)));
        var request = new DurableRequestV2
        {
            TimeoutMilliseconds = 60_000,
            Persistent = true,
            CreateGuid = Guid.NewGuid(),
        };
        Assert.Equal(request, DurableRequestV2.Decode(request.Encode()));
        var response = new DurableResponseV2 { TimeoutMilliseconds = 30_000 };
        Assert.Equal(response, DurableResponseV2.Decode(response.Encode()));
        var reconnect = new DurableReconnectV2 { FileId = fileId, CreateGuid = Guid.NewGuid() };
        Assert.Equal(reconnect, DurableReconnectV2.Decode(reconnect.Encode()));
        Assert.Throws<WireFormatException>(() => DurableRequestV2.Decode(new byte[31]));
    }

    [Fact]
    public void NetworkInterfacesRoundTrip()
    {
        NetworkInterfaceInfo[] interfaces =
        [
            new()
            {
                InterfaceIndex = 3,
                Capability = InterfaceCapability.RssCapable,
                LinkSpeed = 10_000_000_000,
                Address = IPEndPoint.Parse("192.168.1.20:445"),
            },
            new() { InterfaceIndex = 4, LinkSpeed = 1_000_000_000, Address = IPEndPoint.Parse("[fe80::1]:0") },
        ];
        var encoded = NetworkInterfaceInfo.EncodeList(interfaces);
        Assert.Equal(2 * NetworkInterfaceInfo.EntrySize, encoded.Length);

        // Family in little endian, port and address in network byte order.
        Assert.Equal([0x02, 0x00, 0x01, 0xBD, 192, 168, 1, 20], encoded[24..32]);
        Assert.Equal(interfaces, NetworkInterfaceInfo.DecodeList(encoded));
        Assert.Throws<WireFormatException>(() => NetworkInterfaceInfo.DecodeList(encoded.AsSpan(0, 100)));
    }

    [Fact]
    public void DfsReferralEntriesCannotOverlap()
    {
        // Two V3 entries 8 bytes apart, though each reads 18: overlapping entries let a reply repeat its work.
        var reply = new byte[64];
        reply[2] = 2;
        foreach (var entry in (int[])[8, 16])
        {
            reply[entry] = 3;
            reply[entry + 2] = 8;
        }

        Assert.Throws<WireFormatException>(() => DfsReferralResponse.Decode(reply));

        // Expanded names beyond what the reply can hold.
        var names = new byte[64];
        names[2] = 1;
        names[8] = 3;
        names[10] = 40;
        names[14] = (byte)ReferralEntryFlags.NameListReferral;
        names[20] = 40;
        names[22] = names[23] = 0xFF;
        names[24] = 40;
        Assert.Throws<WireFormatException>(() => DfsReferralResponse.Decode(names));
    }

    /// <summary>Entries may share a string: a reply of 64 KiB must not take hundreds of megabytes.</summary>
    [Fact]
    public void SharedDfsStringsAreBounded()
    {
        static byte[] Reply(ushort entries, int length)
        {
            var writer = new WireWriter();
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt16LittleEndian(entries);
            writer.WriteUInt32LittleEndian(0);
            for (var i = 0; i < entries; i++)
            {
                writer.WriteUInt16LittleEndian(3);
                writer.WriteUInt16LittleEndian(18);
                writer.WriteZeros(8);
                for (var path = 0; path < 3; path++)
                {
                    writer.WriteUInt16LittleEndian((ushort)((entries - i) * 18));
                }
            }

            writer.WriteBytes(Encoding.Unicode.GetBytes(new string('x', length)));
            writer.WriteUInt16LittleEndian(0);
            return writer.ToArray();
        }

        var shared = DfsReferralResponse.Decode(Reply(1000, 260));
        Assert.Equal(1000, shared.Referrals.Count);
        Assert.Equal(260, shared.Referrals[^1].DfsPath.Length);
        Assert.Throws<WireFormatException>(() => DfsReferralResponse.Decode(Reply(1700, 16_000)));
    }

    [Fact]
    public void DfsNameListReferralsRoundTrip()
    {
        var domain = new DfsReferral
        {
            Version = 3,
            Flags = ReferralEntryFlags.NameListReferral,
            TimeToLive = 600,
            DfsPath = @"\corp.example",
        };
        var response = new DfsReferralResponse
        {
            Referrals =
            [
                domain with { ExpandedNames = [@"\dc1.corp.example", @"\dc2.corp.example"] },
                domain with { DfsPath = @"\CORP" },
            ],
        };
        Dump.AssertEqual(response, DfsReferralResponse.Decode(response.Encode()));
    }

    [Fact]
    public void DfsRequestRoundTrip()
    {
        var request = new DfsReferralRequest { RequestFileName = @"\server\dfs\link" };
        var bytes = request.Encode();
        Assert.Equal([4, 0], bytes[..2]);
        Assert.Equal([0, 0], bytes[^2..]);
        Assert.Equal(request, DfsReferralRequest.Decode(bytes));
    }

    [Fact]
    public void DfsResponseRoundTrip()
    {
        const string path = @"\server\dfs\link";
        var referral = new DfsReferral
        {
            Version = 4,
            Flags = ReferralEntryFlags.TargetSetBoundary,
            TimeToLive = 300,
            DfsPath = path,
            DfsAlternatePath = path,
            NetworkAddress = @"\a\share",
        };
        var response = new DfsReferralResponse
        {
            PathConsumed = (ushort)(path.Length * 2),
            HeaderFlags = ReferralHeaderFlags.StorageServers,
            Referrals =
                [referral, referral with { Flags = ReferralEntryFlags.None, NetworkAddress = @"\b\share\dir" }],
        };
        Dump.AssertEqual(response, DfsReferralResponse.Decode(response.Encode()));
        Assert.Equal(@"\x\y.txt", response.RemainingPath(@"\server\dfs\link\x\y.txt"));
        Assert.Equal("", response.RemainingPath(path));
    }

    [Fact]
    public void DecodesAVersion3RootReferral()
    {
        // A V3 root referral for \contoso.com\dfs with one target, \FS1\dfs.
        byte[] bytes =
        [
            0x24, 0x00, // PathConsumed
            0x01, 0x00, // NumberOfReferrals
            0x03, 0x00, 0x00, 0x00, // ReferralServers | StorageServers
            0x03, 0x00, 0x22, 0x00, 0x01, 0x00, 0x00, 0x00, // V3, size 34, root
            0x2C, 0x01, 0x00, 0x00, // TTL 300
            0x22, 0x00, 0x22, 0x00, 0x44, 0x00, // offsets
            .. new byte[16],
            .. Utf16.GetBytes("\\contoso.com\\dfs\0"),
            .. Utf16.GetBytes("\\FS1\\dfs\0"),
        ];
        var referral = Assert.Single(DfsReferralResponse.Decode(bytes).Referrals);
        Assert.True(referral.IsRoot);
        Assert.Equal(300u, referral.TimeToLive);
        Assert.Equal(@"\contoso.com\dfs", referral.DfsPath);
        Assert.Equal(@"\FS1\dfs", referral.NetworkAddress);
    }

    [Fact]
    public void ListingEntriesCannotOverlap()
    {
        // Entries 16 bytes apart (12 for notifications), each naming half the buffer: decoding was quadratic.
        static byte[] Overlapping(int size, int step)
        {
            var buffer = new byte[size];
            for (var entry = 0; entry + step <= size; entry += step)
            {
                BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(entry), (uint)step);
                BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(entry + 8), 32 * 1024);
            }

            return buffer;
        }

        Assert.Throws<WireFormatException>(
            () => DirectoryEntry.DecodeList(FileInformationClass.Names, Overlapping(64 * 1024, 16)));
        Assert.Throws<WireFormatException>(
            () => FileNotifyInformation.DecodeList(Overlapping((64 * 1024) + 8, 12)));
    }

    [Fact]
    public void NotifyInformationRoundTrip()
    {
        FileNotifyInformation[] entries =
            [new(FileAction.RenamedOldName, "a.txt"), new(FileAction.RenamedNewName, @"dir\b.txt")];
        var bytes = FileNotifyInformation.EncodeList(entries);
        Assert.Equal(24, bytes[0]); // 12 + 10 bytes, padded.
        Assert.Equal(0, bytes.Length % 4);
        Assert.Equal(entries, FileNotifyInformation.DecodeList(bytes));
        Assert.Empty(FileNotifyInformation.DecodeList([]));
    }

    [Fact]
    public void FileTimeConversion()
    {
        var epoch = new FileTime(116_444_736_000_000_000);
        Assert.Equal(DateTimeOffset.UnixEpoch, epoch.ToDateTimeOffset());
        Assert.Equal(epoch, FileTime.FromDateTimeOffset(DateTimeOffset.UnixEpoch));
        Assert.Null(default(FileTime).ToDateTimeOffset());
        Assert.Null(new FileTime(ulong.MaxValue).ToDateTimeOffset());
        Assert.Equal(1ul, FileTime.FromDateTimeOffset(DateTimeOffset.MinValue).Value);
        var now = DateTimeOffset.UtcNow;
        Assert.Equal(now, FileTime.FromDateTimeOffset(now).ToDateTimeOffset());
        Assert.Equal(DateTimeOffset.MaxValue, FileTime.FromDateTimeOffset(DateTimeOffset.MaxValue).ToDateTimeOffset());
    }

    [Fact]
    public void DirectoryEntriesRoundTrip()
    {
        DirectoryEntry[] entries =
        [
            new() { FileName = ".", FileAttributes = FileAttributes.Directory },
            new()
            {
                FileName = "hello world.txt",
                EndOfFile = 1234,
                AllocationSize = 4096,
                CreationTime = new FileTime(5),
                LastWriteTime = new FileTime(6),
                FileAttributes = FileAttributes.Archive,
            },
        ];
        foreach (var informationClass in Enum.GetValues<FileInformationClass>().Where(DirectoryEntry.Supports))
        {
            var (buffer, count) = DirectoryEntry.EncodeList(informationClass, entries, 65536);
            Assert.Equal(2, count);
            var decoded = DirectoryEntry.DecodeList(informationClass, buffer);
            if (informationClass == FileInformationClass.Names)
            {
                Assert.Equal(entries.Select(e => e.FileName), decoded.Select(e => e.FileName));
                continue;
            }

            Assert.Equal(entries, decoded);
            Assert.True(DirectoryEntry.EncodeList(informationClass, entries, 100).Count < 2);
        }
    }

    [Fact]
    public void InformationClassesRoundTrip()
    {
        var all = new FileAllInformation
        {
            Standard = new FileStandardInformation { EndOfFile = 10, NumberOfLinks = 1 },
            Name = @"\dir\file",
        };
        var writer = new WireWriter();
        all.Encode(writer);
        var reader = new WireReader(writer.WrittenSpan);
        Assert.Equal(all, FileAllInformation.Decode(ref reader));

        var rename = new FileRenameInformation { ReplaceIfExists = true, FileName = @"new\name.txt" };
        writer.Clear();
        rename.Encode(writer);
        reader = new WireReader(writer.WrittenSpan);
        Assert.Equal(rename, FileRenameInformation.Decode(ref reader));

        // Windows refuses less than 24 bytes.
        writer.Clear();
        new FileRenameInformation { FileName = "a" }.Encode(writer);
        Assert.Equal(24, writer.Length);
    }

    [Fact]
    public void ShareEnumCountsBeyondTheReplyAreErrors()
    {
        // Level 1, a container whose array claims uint.MaxValue entries, then nothing.
        var stub = new WireWriter();
        foreach (var value in (uint[])[1, 1, 1, uint.MaxValue, 1, uint.MaxValue])
        {
            stub.WriteUInt32LittleEndian(value);
        }

        Assert.Throws<WireFormatException>(() => NetShareEnumResponse.Decode(stub.WrittenSpan));
    }

    [Fact]
    public void SyntaxIdsAreInWireOrder() => Assert.Equal(
        TestData.Hex("C84F324B7016D30112785A47BF6EE188"), SyntaxId.Srvsvc.Uuid.ToByteArray());

    [Fact]
    public void RpcPdusRoundTrip()
    {
        RpcPdu[] pdus =
        [
            new RpcBind(1, [new PresentationContext(0, SyntaxId.Srvsvc, [SyntaxId.Ndr])]),
            new RpcBindAck(1, [new PresentationResult(0, 0, SyntaxId.Ndr)])
            {
                AssociationGroupId = 0x1234, SecondaryAddress = @"\PIPE\srvsvc",
            },
            new RpcBindNak(1, 4),
            new RpcRequest(2, 0, 15, new byte[] { 1, 2, 3, 4 }),
            new RpcResponse(2, 0, new byte[16]) { Last = false },
            new RpcFault(2, RpcPdu.OperationRangeError),
        ];
        foreach (var pdu in pdus)
        {
            var bytes = pdu.Encode();
            Assert.Equal(bytes.Length, RpcPdu.FrameLength(bytes));
            Dump.AssertEqual(pdu, RpcPdu.Decode(bytes));
        }
    }

    [Fact]
    public void ShareEnumRoundTrip()
    {
        var request = new NetShareEnumRequest { ServerName = @"\\server" };
        Assert.Equal(request, NetShareEnumRequest.Decode(request.Encode()));
        var response = new NetShareEnumResponse
        {
            Shares =
            [
                new ShareInfo1("data", ShareTypes.DiskTree, "Some data"),
                new ShareInfo1("IPC$", ShareTypes.Ipc | ShareTypes.Special, "Remote IPC"),
            ],
            TotalEntries = 2,
            ResumeHandle = 0,
        };
        Dump.AssertEqual(response, NetShareEnumResponse.Decode(response.Encode()));
        Dump.AssertEqual(new NetShareEnumResponse(), NetShareEnumResponse.Decode(new NetShareEnumResponse().Encode()));
    }

    [Fact]
    public void RpcResponseFragments()
    {
        var stub = TestData.Noise(10_000, 1);
        var fragments = RpcResponse.Fragments(3, 0, stub, 1024);
        Assert.True(fragments.Count > 1);
        var joined = new List<byte>();
        for (var i = 0; i < fragments.Count; i++)
        {
            var bytes = fragments[i].Encode();
            Assert.True(bytes.Length <= 1024);
            var response = Assert.IsType<RpcResponse>(RpcPdu.Decode(bytes));
            Assert.Equal(i == 0, response.First);
            Assert.Equal(i + 1 == fragments.Count, response.Last);
            joined.AddRange(response.Stub.ToArray());
        }

        Assert.Equal(stub, joined);
    }
}
