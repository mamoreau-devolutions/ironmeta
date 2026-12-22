using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Tests.Client;
using static Devolutions.IronSmb.Tests.Client.FileTests;
using static Devolutions.IronSmb.Tests.Client.SessionTests;

namespace Devolutions.IronSmb.Tests.Server;

/// <summary>Byte-range locks between connections ([MS-SMB2] 3.3.5.14).</summary>
public abstract class LockRequestTests
{
    /// <summary>Against the server of this library.</summary>
    public class Local : LockRequestTests
    {
        private protected override Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            Task.FromResult<TestServer>(LocalServer.Start(setup));
    }

    /// <summary>Against the Rust server.</summary>
    public class Rust : LockRequestTests
    {
        private protected override async Task<TestServer> StartAsync(ServerSetup? setup = null) =>
            await RustServer.StartAsync(setup);
    }

    private protected abstract Task<TestServer> StartAsync(ServerSetup? setup = null);

    [SkippableFact]
    public async Task ConflictingLocks()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await tree.WriteAllBytesAsync("locked.bin", new byte[1000]);
        await using var a = await tree.OpenAsync("locked.bin", ReadWrite);
        await using var b = await (await server.ConnectTreeAsync()).OpenAsync("locked.bin", ReadWrite);
        await a.LockAsync(0, 100, exclusive: true);
        Assert.False(await b.TryLockAsync(50, 10, exclusive: false), "overlaps the exclusive lock");
        Assert.True(await b.TryLockAsync(100, 100, exclusive: false), "next to it");
        Assert.True(await a.TryLockAsync(150, 10, exclusive: false), "shared over shared");
        Assert.False(await a.TryLockAsync(150, 1, exclusive: true), "exclusive over shared");

        // Reads and writes respect the locks.
        await FailsAsync(NtStatus.FileLockConflict, () => b.ReadBlockAsync(10, 10));
        Assert.Equal(10, (await b.ReadBlockAsync(500, 10)).Length);
        Assert.Equal(10, (await a.ReadBlockAsync(10, 10)).Length);
        await a.WriteAsync(10, "mine"u8.ToArray());
        await FailsAsync(NtStatus.FileLockConflict, () => a.WriteAsync(150, new byte[1]));

        await FailsAsync(NtStatus.RangeNotLocked, () => b.UnlockAsync(0, 100));
        await a.UnlockAsync(0, 100);
        Assert.True(await b.TryLockAsync(0, 100, exclusive: false));

        // Closing a handle releases its locks: a's own shared one remains.
        await b.CloseAsync();
        Assert.False(await a.TryLockAsync(0, 200, exclusive: true));
        await a.UnlockAsync(150, 10);
        Assert.True(await a.TryLockAsync(0, 200, exclusive: true));
    }

    [SkippableFact]
    public async Task SeveralRangesAreTakenTogether()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var a = await tree.OpenAsync("multi.bin", ReadWrite);
        await using var b = await tree.OpenAsync("multi.bin", ReadWrite);
        await a.LockAsync(20, 10, exclusive: true);
        const LockFlags Exclusive = LockFlags.ExclusiveLock | LockFlags.FailImmediately;
        await FailsAsync(
            NtStatus.LockNotGranted,
            () => b.LockAsync([new LockElement(0, 5, Exclusive), new LockElement(22, 5, Exclusive)]));
        Assert.True(await b.TryLockAsync(0, 5, exclusive: true), "the first range was rolled back");

        // Several locks must all fail immediately.
        var blocking = new LockElement(100, 1, LockFlags.SharedLock);
        await FailsAsync(NtStatus.InvalidParameter, () => b.LockAsync([blocking, blocking]));
    }

    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ABlockedLockIsGrantedOnRelease(bool disconnect)
    {
        await using var server = await StartAsync();
        var first = await server.ConnectTreeAsync();
        var second = await server.ConnectTreeAsync();
        var a = await first.OpenAsync("wait.bin", ReadWrite);
        await using var b = await second.OpenAsync("wait.bin", ReadWrite);
        await a.LockAsync(0, 10, exclusive: false);

        // Other requests of the connection are answered meanwhile.
        var waiting = b.LockAsync(5, 10, exclusive: true);
        await second.GetMetadataAsync("wait.bin");
        Assert.False(waiting.IsCompleted);
        await (disconnect ? first.DisconnectAsync() : a.UnlockAsync(0, 10));
        await waiting.WaitAsync(TestServer.Patience);
        await using var probe = await second.OpenAsync("wait.bin", ReadWrite);
        Assert.False(await probe.TryLockAsync(0, 10, exclusive: false));
        await b.UnlockAsync(5, 10);
    }

    // [MS-FSA] 2.1.5.7: a range whose last byte would be past 2^64 - 1 is refused; one that ends exactly there is not.
    [SkippableFact]
    public async Task RangesPastTheEndOfTheFileSpaceAreInvalid()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var file = await tree.OpenAsync("range.bin", ReadWrite);
        await FailsAsync(NtStatus.InvalidLockRange, () => file.TryLockAsync(ulong.MaxValue - 1, 10, exclusive: true));
        Assert.True(await file.TryLockAsync(ulong.MaxValue - 9, 10, exclusive: true));
        await file.UnlockAsync(ulong.MaxValue - 9, 10);
    }

    [SkippableFact]
    public async Task LocksFollowARename()
    {
        await using var server = await StartAsync();
        var tree = await server.ConnectTreeAsync();
        await using var holder = await tree.OpenAsync("before.bin", ReadWrite);
        Assert.True(await holder.TryLockAsync(0, 10, exclusive: true));
        await tree.RenameAsync("before.bin", "after.bin");
        await using var other = await (await server.ConnectTreeAsync()).OpenAsync(
            "after.bin", ReadWrite with { Disposition = CreateDisposition.Open });
        Assert.False(await other.TryLockAsync(0, 10, exclusive: true), "still locked");
        await holder.UnlockAsync(0, 10);
        Assert.True(await other.TryLockAsync(0, 10, exclusive: true));
    }
}
