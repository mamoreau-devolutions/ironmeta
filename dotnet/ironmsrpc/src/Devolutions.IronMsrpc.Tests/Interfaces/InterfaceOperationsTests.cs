using System.Collections.Concurrent;
using System.Reflection;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces;
using Devolutions.IronMsrpc.Interfaces.DfsNamespaces;
using Devolutions.IronMsrpc.Interfaces.DnsServer;
using Devolutions.IronMsrpc.Interfaces.EventLog;
using Devolutions.IronMsrpc.Interfaces.GroupKeys;
using Devolutions.IronMsrpc.Interfaces.Printing;
using Devolutions.IronMsrpc.Interfaces.Registry;
using Devolutions.IronMsrpc.Interfaces.RemoteShutdown;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Interfaces.Shares;
using Devolutions.IronMsrpc.Interfaces.WindowsEvents;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Proxy;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Proxy;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A proxy that lets clients read the interfaces of administration, and change nothing.</summary>
public class InterfaceOperationsTests
{
    private static readonly (InterfaceOperations Operations, Type[] Types)[] Interfaces =
    [
        (RemoteRegistry.Operations, [typeof(RemoteRegistry), typeof(RegistryShutdown)]),
        (ServiceControl.Operations, [typeof(ServiceControl)]),
        (ServerService.Operations, [typeof(ServerService)]),
        (EventLogService.Operations, [typeof(EventLogService)]),
        (WindowsEventService.Operations, [typeof(WindowsEventService)]),
        (PrintSystem.Operations, [typeof(PrintSystem)]),
        (GroupKeyDistribution.Operations, [typeof(GroupKeyDistribution)]),
        (DnsServerManagement.Operations, [typeof(DnsServerManagement)]),
        (DfsNamespaceManagement.Operations, [typeof(DfsNamespaceManagement)]),
    ];

    /// <summary>Each operation that is described here is either one that reads or one that acts.</summary>
    [Fact]
    public void SortsEveryOperation()
    {
        foreach (var (operations, types) in Interfaces)
        {
            Assert.Empty(operations.Reading.Intersect(operations.Acting));
            var described = types
                .SelectMany(t => t.GetFields(BindingFlags.Public | BindingFlags.Static))
                .Where(f => f.FieldType.IsGenericType
                    && f.FieldType.GetGenericTypeDefinition() == typeof(RpcOperation<,>))
                .Select(f => f.GetValue(null)!)
                .ToList();
            Assert.NotEmpty(described);
            Assert.All(described, o =>
            {
                Assert.Equal(operations.Interface, o.GetType().GetProperty("Interface")!.GetValue(o));
                Assert.Contains(
                    (ushort)o.GetType().GetProperty("Opnum")!.GetValue(o)!,
                    operations.Reading.Concat(operations.Acting));
            });
        }
    }

    /// <summary>With the proxy that authenticates the client, and with the one that relays.</summary>
    [Theory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task OnlyReads(bool terminates)
    {
        foreach (var (operations, _) in Interfaces)
        {
            var service = new Recorder(operations.Interface);
            await using var rpc = await ConnectAsync(service, operations, terminates);
            for (ushort opnum = 0; opnum < 130; opnum++)
            {
                if (operations.Reading.Contains(opnum))
                {
                    await rpc.CallAsync(operations.Interface, opnum, new byte[64]);
                }
                else
                {
                    // What acts, and what is not described.
                    var error = await Assert.ThrowsAsync<RpcException>(
                        () => rpc.CallAsync(operations.Interface, opnum, new byte[64]));
                    Assert.Equal((RpcError.Fault, RpcStatus.ErrorAccessDenied), (error.Error, error.Status));
                }
            }

            Assert.Equal(operations.Reading.Order(), service.Opnums);
        }
    }

    private static async Task<RpcClient> ConnectAsync(
        IRpcService service, InterfaceOperations operations, bool terminates)
    {
        var filter = new RpcPolicy().AllowOperations(operations.Interface, operations.Reading).CreateFilter();
        var server = new RpcServer([service]);
        var (client, proxy) = DuplexStream.Create();
        if (terminates)
        {
            var options = new RpcServerOptions
            {
                Accounts = [ProxyFixture.Bob],
                SecurityContextFactory = SspiSecurityContextFactory.Instance,
            };
            Run(RpcProxy.TerminateAsync(
                new StreamTransport(proxy),
                (_, bound, _) => TestServer.ConnectAsync(
                    server, new Devolutions.IronMsrpc.Connector.Binder(new BindConfig([.. bound]) { Ndr64 = false })),
                options,
                filter));
        }
        else
        {
            var (toServer, accepted) = DuplexStream.Create();
            Run(server.ServeAsync(new StreamTransport(accepted)));
            Run(RpcProxy.RelayAsync(new StreamTransport(proxy), new StreamTransport(toServer), new Relay(filter)));
        }

        var level = terminates ? AuthLevel.PacketPrivacy : AuthLevel.None;
        return await RpcClient
            .BindAsync(
                new StreamTransport(client), ProxyFixture.BinderFor(ProxyFixture.Bob, level, operations.Interface))
            .WaitAsync(EchoService.Limit);

        // They end with the connection, however it ends.
        static void Run(Task task) => task.ContinueWith(
            t => _ = t.Exception, CancellationToken.None, TaskContinuationOptions.None, TaskScheduler.Default);
    }

    /// <summary>Answers every operation with nothing, and remembers which it was.</summary>
    private sealed class Recorder(SyntaxId syntax) : IRpcService
    {
        public SyntaxId Interface => syntax;

        public ConcurrentQueue<ushort> Opnums { get; } = [];

        public ValueTask<byte[]> CallAsync(
            RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
        {
            Opnums.Enqueue(call.Opnum);
            return ValueTask.FromResult<byte[]>([]);
        }
    }
}
