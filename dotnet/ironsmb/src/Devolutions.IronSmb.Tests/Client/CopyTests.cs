using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Server;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>Copies on a server whose answers to the copy the test makes: the test servers do not copy.</summary>
public class CopyTests
{
    /// <summary>
    /// [MS-SMB2] 3.3.5.15.6.2, 3.2.5.14.3: a server that takes less at a time than Windows by default says how much, and
    /// is asked again for that.
    /// </summary>
    [Theory]
    [InlineData(2, 1000, 5000)]
    [InlineData(16, 1 << 20, 1500)]
    public async Task ACopyFollowsTheLimitsOfTheServer(uint maxChunks, uint maxChunk, uint maxTotal)
    {
        const int Size = 10_001;
        await using var server = LocalServer.Start();
        var copying = new CopyingServer { Limits = (maxChunks, maxChunk, maxTotal) };
        var tree = await ConnectAsync(server, copying);
        await tree.WriteAllBytesAsync("from.bin", new byte[Size]);
        await tree.CopyFileAsync("from.bin", "to.bin");
        ulong end = 0;
        foreach (var (offset, length) in copying.Copied)
        {
            Assert.Equal(end, offset);
            end += length;
        }

        Assert.Equal((ulong)Size, end);
        Assert.Equal(1, copying.Refused);
    }

    /// <summary>A server that refuses what it says it takes is not asked for ever.</summary>
    [Fact]
    public async Task ACopyRefusedWithinTheLimitsFails()
    {
        await using var server = LocalServer.Start();
        var copying = new CopyingServer { Limits = (16, 1 << 20, 16 << 20), RefusesAll = true };
        var tree = await ConnectAsync(server, copying);
        await tree.WriteAllBytesAsync("from.bin", new byte[10]);
        var error = await Assert.ThrowsAsync<SmbStatusException>(() => tree.CopyFileAsync("from.bin", "to.bin"));
        Assert.Equal(NtStatus.InvalidParameter, error.Status);
        Assert.Equal(1, copying.Refused);
    }

    /// <summary>What a copy that fails, or is given up, halfway made is not left there as if it were the file.</summary>
    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ACopyThatFailsHalfwayLeavesNoFile(bool isCancelled)
    {
        await using var server = LocalServer.Start();
        using var stop = new CancellationTokenSource();
        var copying = new CopyingServer { FailsAfter = isCancelled ? int.MaxValue : 1 };
        var tree = await ConnectAsync(server, copying);
        await tree.WriteAllBytesAsync("from.bin", new byte[(16 << 20) + 1]);
        var copy = tree.CopyFileAsync(
            "from.bin", "to.bin", progress: new Reporter(_ => (isCancelled ? stop : null)?.Cancel()), cancellationToken: stop.Token);
        if (isCancelled)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(() => copy);
        }
        else
        {
            var error = await Assert.ThrowsAsync<SmbStatusException>(() => copy);
            Assert.Equal(NtStatus.DiskFull, error.Status);
        }

        Assert.False(await tree.ExistsAsync("to.bin"));
        Assert.True(await tree.ExistsAsync("from.bin"));
    }

    /// <summary>A file that was there, and is not to be replaced, is not deleted either.</summary>
    [Fact]
    public async Task ACopyThatIsRefusedLeavesTheFileThatWasThere()
    {
        await using var server = LocalServer.Start();
        var tree = await ConnectAsync(server, new CopyingServer());
        await tree.WriteAllBytesAsync("from.bin", new byte[1]);
        await tree.WriteAllBytesAsync("to.bin", "kept"u8.ToArray());
        var error = await Assert.ThrowsAsync<SmbStatusException>(() => tree.CopyFileAsync("from.bin", "to.bin"));
        Assert.Equal(NtStatus.ObjectNameCollision, error.Status);
        Assert.Equal("kept"u8.ToArray(), await tree.ReadAllBytesAsync("to.bin"));
    }

    private static Task<SmbTree> ConnectAsync(TestServer server, CopyingServer copying) =>
        server.ConnectTreeAsync(o => o with { Connector = copying.Relay, AlwaysSign = false });

    /// <summary>Told at once, unlike with <see cref="Progress{T}"/>.</summary>
    internal sealed class Reporter(Action<long> report) : IProgress<long>
    {
        public void Report(long value) => report(value);
    }

    /// <summary>Answers the control codes of a copy in the place of the server.</summary>
    private sealed class CopyingServer
    {
        private readonly Dictionary<ulong, IoctlRequest> _requests = [];

        public CopyingServer() => Relay = new RelayConnector { OnRequest = See, OnResponse = Answer };

        public RelayConnector Relay { get; }

        public (uint Chunks, uint Chunk, uint Total) Limits { get; init; } = (256, 1 << 20, 16 << 20);

        public bool RefusesAll { get; init; }

        /// <summary>How many requests are answered before the disk is full.</summary>
        public int FailsAfter { get; init; } = int.MaxValue;

        public List<(ulong Offset, uint Length)> Copied { get; } = [];

        public int Refused { get; private set; }

        private int Answered { get; set; }

        private static ulong MessageIdOf(byte[] frame) => BinaryPrimitives.ReadUInt64LittleEndian(frame.AsSpan(24));

        private static byte[] Response(byte[] frame, NtStatus status, IoctlRequest request, ReadOnlySpan<byte> output)
        {
            // [MS-SMB2] 2.2.32.
            var writer = new WireWriter(112 + output.Length);
            writer.WriteBytes(frame.AsSpan(0, Header.Size));
            writer.WriteUInt16LittleEndian(49);
            writer.WriteUInt16LittleEndian(0);
            writer.WriteUInt32LittleEndian((uint)request.ControlCode);
            writer.WriteUInt64LittleEndian(request.FileId.Persistent);
            writer.WriteUInt64LittleEndian(request.FileId.Volatile);
            writer.WriteUInt32LittleEndian(112);
            writer.WriteUInt32LittleEndian(0);
            writer.WriteUInt32LittleEndian(112);
            writer.WriteUInt32LittleEndian((uint)output.Length);
            writer.WriteUInt64LittleEndian(0);
            writer.WriteBytes(output);
            var response = writer.WrittenMemory.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(response.AsSpan(8), (uint)status);
            return response;
        }

        private static byte[] Output(uint chunks, uint chunk, uint total)
        {
            var output = new byte[12];
            BinaryPrimitives.WriteUInt32LittleEndian(output, chunks);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(4), chunk);
            BinaryPrimitives.WriteUInt32LittleEndian(output.AsSpan(8), total);
            return output;
        }

        private bool See(byte[] frame)
        {
            if (BinaryPrimitives.ReadUInt16LittleEndian(frame.AsSpan(12)) == (ushort)Command.Ioctl
                && RequestMessage.Decode(frame).Body is IoctlRequest
                {
                    ControlCode: ControlCode.SrvRequestResumeKey or ControlCode.SrvCopyChunk
                } request)
            {
                lock (_requests)
                {
                    _requests[MessageIdOf(frame)] = request;
                }
            }

            return true;
        }

        private byte[] Answer(byte[] frame)
        {
            lock (_requests)
            {
                if (!_requests.Remove(MessageIdOf(frame), out var request))
                {
                    return frame;
                }

                return request.ControlCode == ControlCode.SrvRequestResumeKey
                    ? Response(frame, NtStatus.Success, request, new byte[32])
                    : Copy(frame, request);
            }
        }

        private byte[] Copy(byte[] frame, IoctlRequest request)
        {
            // [MS-SMB2] 2.2.31.1.
            var input = request.Input.Span;
            var chunks = new List<(ulong Offset, uint Length)>();
            for (var at = 32; at < input.Length; at += 24)
            {
                chunks.Add((
                    BinaryPrimitives.ReadUInt64LittleEndian(input[(at + 8)..]),
                    BinaryPrimitives.ReadUInt32LittleEndian(input[(at + 16)..])));
            }

            var total = (uint)chunks.Sum(chunk => chunk.Length);
            if (RefusesAll
                || chunks.Count > Limits.Chunks
                || total > Limits.Total
                || chunks.Any(chunk => chunk.Length > Limits.Chunk))
            {
                Refused++;
                return Response(
                    frame, NtStatus.InvalidParameter, request, Output(Limits.Chunks, Limits.Chunk, Limits.Total));
            }

            if (Answered++ >= FailsAfter)
            {
                return Response(frame, NtStatus.DiskFull, request, Output(0, 0, 0));
            }

            Copied.AddRange(chunks);
            return Response(frame, NtStatus.Success, request, Output((uint)chunks.Count, 0, total));
        }
    }
}
