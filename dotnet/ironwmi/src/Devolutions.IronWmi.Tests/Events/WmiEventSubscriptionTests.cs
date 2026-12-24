using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Events;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Events;

/// <summary>Subscriptions to WMI events of the test server, whose connections break.</summary>
public class WmiEventSubscriptionTests
{
    private const string Wql = "SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA 'Win32_Process'";

    private static readonly EventSubscriptionOptions Options = new()
    {
        FirstDelay = TimeSpan.FromMilliseconds(5),
        LongestDelay = TimeSpan.FromMilliseconds(50),
    };

    [Fact]
    public async Task ABreakIsALoss()
    {
        var repository = TestRepository.Create();
        await using var server = new TestServer(new WmiService(repository));
        var network = new BreakingNetwork(server);
        var connects = 0;
        var before = DateTimeOffset.UtcNow;
        var subscription = new WmiEventSubscription(
            _ =>
            {
                connects++;
                return Task.FromResult<IWmiRowClient>(new WinRmClient(server.Client() with { Connector = network }));
            },
            Wql,
            before,
            Options);
        await using var events = new EventReader<WmiEventItem>(subscription.ReadAllAsync);
        Assert.Equal(before, Assert.IsType<WmiEventItem.Lost>(await events.NextAsync()).Since);
        repository.RaiseEvent(TestRepository.Namespace, Created("first.exe"));
        Assert.Equal("first.exe", NameOf(await events.NextAsync()));

        var broken = DateTimeOffset.UtcNow;
        network.Cut();
        var loss = Assert.IsType<WmiEventItem.Lost>(await events.NextAsync());
        Assert.True(loss.Since <= broken && broken <= loss.Until, $"{loss}, {broken:O}");
        repository.RaiseEvent(TestRepository.Namespace, Created("second.exe"));
        Assert.Equal("second.exe", NameOf(await events.NextAsync()));
        Assert.Equal(2, connects);

        // A caller that gives up waiting, and comes back.
        await events.SilenceAsync();
        Assert.IsType<WmiEventItem.Lost>(await events.NextAsync());
        Assert.Equal(3, connects);
    }

    /// <summary>What came with the last item before the caller stops is first when it reads again.</summary>
    [Fact]
    public async Task ACallerThatStopsAmongEvents()
    {
        var repository = TestRepository.Create();
        await using var server = new TestServer(new WmiService(repository));
        var subscription = new WmiEventSubscription(
            _ => Task.FromResult<IWmiRowClient>(new WinRmClient(server.Client())), Wql, DateTimeOffset.UtcNow, Options);
        await using (var events = new EventReader<WmiEventItem>(subscription.ReadAllAsync))
        {
            Assert.IsType<WmiEventItem.Lost>(await events.NextAsync());
            foreach (var name in new[] { "1.exe", "2.exe", "3.exe" })
            {
                repository.RaiseEvent(TestRepository.Namespace, Created(name));
            }

            Assert.Equal("1.exe", NameOf(await events.NextAsync()));
        }

        await using (var events = new EventReader<WmiEventItem>(subscription.ReadAllAsync))
        {
            Assert.Equal("2.exe", NameOf(await events.NextAsync()));
            Assert.Equal("3.exe", NameOf(await events.NextAsync()));
            Assert.IsType<WmiEventItem.Lost>(await events.NextAsync());
        }
    }

    [Fact]
    public async Task AWrongPasswordIsTriedOnce()
    {
        await using var server = new TestServer(new WmiService(TestRepository.Create()));
        var connects = 0;
        var subscription = new WmiEventSubscription(
            _ =>
            {
                connects++;
                return Task.FromResult<IWmiRowClient>(new WinRmClient(server.Client(password: "wrong")));
            },
            Wql,
            options: Options);
        await using var events = new EventReader<WmiEventItem>(subscription.ReadAllAsync);
        var error = await Assert.ThrowsAnyAsync<Exception>(events.NextAsync);
        Assert.Equal(WmiError.AccessDenied, WmiError.HResultOf(error));
        Assert.Equal(1, connects);
    }

    private static Instance Created(string name) => Instance.New("__InstanceCreationEvent", "")
        .With("TargetInstance", new Value.InstanceValue(TestRepository.Process(name, "77")));

    private static string? NameOf(WmiEventItem item) =>
        Assert.IsType<WmiRow>(Assert.IsType<WmiEventItem.Event>(item).Value["TargetInstance"])["Name"] as string;

    /// <summary>Passes the connections to the server, until it ends them.</summary>
    private sealed class BreakingNetwork(TestServer server) : IStreamConnector
    {
        private readonly List<Stream> _streams = [];

        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            var far = (await server.ConnectAsync(host, port, cancellationToken)).Stream;
            var (client, near) = Duplex.Create();
            lock (_streams)
            {
                _streams.Add(near);
                _streams.Add(far);
            }

            _ = near.CopyToAsync(far, CancellationToken.None);
            _ = far.CopyToAsync(near, CancellationToken.None);
            return new ConnectedStream(client);
        }

        public void Cut()
        {
            lock (_streams)
            {
                _streams.ForEach(s => s.Dispose());
                _streams.Clear();
            }
        }
    }
}
