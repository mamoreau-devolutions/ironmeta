using System.Buffers.Binary;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Sam = Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// Servers that move on at each page and never come to an end: the clients asked for ever, and kept every page.
/// </summary>
public class EndlessEnumerationTests
{
    /// <summary>So that a few pages get to the limit.</summary>
    private const int Page = 1 << 17;

    /// <summary>A million entries take a few seconds, but minutes when the machine is busy.</summary>
    private static readonly TimeSpan Limit = TimeSpan.FromMinutes(5);
    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]));

    [Fact]
    public async Task Accounts()
    {
        var entries = Enumerable.Repeat(new SamEntry(), Page).ToArray();
        await using var rpc = await TestServer.ConnectAsync(new RpcService(Sam.Interface)
            .Serve(Sam.Connect, (_, _) => (Handle, 0u))
            .Serve(Sam.EnumerateDomainsInSamServer, (_, r) => (r.Context + 1, entries, (uint)Page, SamStatus.MoreEntries)));
        var client = new SamClient(rpc);
        var server = await client.OpenServerAsync();
        await EndsAsync(client.GetDomainsAsync(server));
    }

    [Fact]
    public async Task Services()
    {
        // The entries share an empty name, after them.
        const int entrySize = 36;
        const int count = ((int)ServiceControl.MaxEnumerationBuffer / entrySize) - 1;
        var buffer = new byte[(count * entrySize) + 2];
        for (var i = 0; i < count; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(i * entrySize), count * entrySize);
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan((i * entrySize) + 4), count * entrySize);
        }

        await using var rpc = await TestServer.ConnectAsync(new RpcService(ServiceControl.Interface)
            .Serve(ServiceControl.OpenManager, (_, _) => (Handle, 0u))
            .Serve(
                ServiceControl.EnumServicesStatus,
                (_, r) => (buffer, 0u, (uint)count, r.ResumeIndex + 1, ServiceError.MoreData)));
        var manager = await new ServiceControlClient(rpc).OpenManagerAsync();
        await EndsAsync(manager.GetServicesAsync());
    }

    [Fact]
    public async Task Tasks()
    {
        var names = Enumerable.Repeat("", Page).ToArray();
        await using var rpc = await TestServer.ConnectAsync(new RpcService(TaskSchedulerService.Interface).Serve(
            TaskSchedulerService.EnumTasks,
            (_, r) => (r.StartIndex + 1, (uint)Page, names, TaskSchedulerError.False)));
        await EndsAsync(new TaskSchedulerClient(rpc).GetTasksAsync());
    }

    /// <summary>A folder in each folder, or one that leads elsewhere.</summary>
    [Theory]
    [InlineData("A")]
    [InlineData("")]
    [InlineData(@"..\A")]
    public async Task Folders(string name)
    {
        await using var rpc = await TestServer.ConnectAsync(new RpcService(TaskSchedulerService.Interface)
            .Serve(TaskSchedulerService.EnumFolders, (_, _) => (1u, 1u, [name], 0u))
            .Serve(TaskSchedulerService.EnumTasks, (_, _) => (0u, 0u, null, 0u)));
        await EndsAsync(new TaskSchedulerClient(rpc).GetAllTasksAsync(new DateTime(2026, 12, 23)));
    }

    private static async Task EndsAsync(Task enumeration) =>
        await Assert.ThrowsAsync<WireFormatException>(() => enumeration.WaitAsync(Limit));
}
