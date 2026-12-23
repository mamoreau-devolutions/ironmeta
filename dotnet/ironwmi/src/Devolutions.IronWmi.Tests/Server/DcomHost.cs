using System.Collections.Concurrent;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>A <see cref="WmiDcomServer"/> on a free port of the loopback interface, for the account of the Rust server.</summary>
internal sealed class DcomHost : IStreamConnector, IAsyncDisposable
{
    public const string Namespace = "root\\cimv2";

    public const string ProcessClass = """
        <CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
        <PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY NAME="Name" TYPE="string"></PROPERTY>
        <PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
        <PROPERTY NAME="CreationDate" TYPE="datetime"></PROPERTY>
        <METHOD NAME="GetOwner" TYPE="uint32">
        <PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD>
        <METHOD NAME="Create" TYPE="uint32">
        <QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD>
        </CLASS>
        """;

    public const string LinkClass = """
        <CLASS NAME="Test_Link">
        <PROPERTY NAME="Id" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY.REFERENCE NAME="Target" REFERENCECLASS="Win32_Process"></PROPERTY.REFERENCE>
        <PROPERTY NAME="Snapshot" TYPE="string"><QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>Win32_Process</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY.ARRAY NAME="Tags" TYPE="string"></PROPERTY.ARRAY>
        <METHOD NAME="Run" TYPE="uint32">
        <PARAMETER NAME="Argument" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER NAME="Count" TYPE="uint32"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER NAME="Result" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD>
        </CLASS>
        """;

    private readonly TcpListener _listener = new(IPAddress.Loopback, 0);
    private readonly CancellationTokenSource _stop = new();
    private readonly Task _running;
    private readonly ConcurrentBag<Task> _connections = [];

    /// <param name="repository">The data; <see cref="CreateRepository"/> by default.</param>
    /// <param name="maxObjects">The objects that clients may have.</param>
    /// <param name="kerberosKey">For clients of Kerberos.</param>
    /// <param name="account">The only account; <see cref="Account"/> by default.</param>
    public DcomHost(
        Repository? repository = null,
        int? maxObjects = null,
        KerberosServiceKey? kerberosKey = null,
        NetworkCredential? account = null)
    {
        var options = new RpcServerOptions
        {
            Accounts = [account ?? Account],
            KerberosKey = kerberosKey,
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketIntegrity,
        };
        repository ??= CreateRepository();
        Server = maxObjects is { } max
            ? new WmiDcomServer(repository, options) { MaxObjects = max }
            : new WmiDcomServer(repository, options);
        _listener.Start();
        _running = Server.ListenAsync(_listener, _stop.Token);
    }

    public static NetworkCredential Account { get; } = new("alice", "s3cret!", "TEST");

    public WmiDcomServer Server { get; }

    public Repository Repository => Server.Repository;

    public int Port => ((IPEndPoint)_listener.LocalEndpoint).Port;

    /// <summary>For a client of this server, which connects in memory.</summary>
    public WmiClientOptions Client => new()
    {
        ServerName = "testserver",
        Host = "127.0.0.1",
        ResolverPort = Port,
        Authentication = SecurityPackage.Ntlm,
        Credential = Account,
        Connector = this,
    };

    public ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken = default)
    {
        Assert.Equal(("127.0.0.1", Port), (host, port));
        var (client, server) = Duplex.Create();
        _connections.Add(ServeAsync(server));
        return ValueTask.FromResult(new ConnectedStream(client));
    }

    private async Task ServeAsync(Stream stream)
    {
        try
        {
            await Server.ServeAsync(new StreamTransport(stream), _stop.Token);
        }
        catch (Exception)
        {
            // As over TCP: a client that fails ends its own connection only.
        }
    }

    /// <summary>A client of the objects themselves, which connects in memory.</summary>
    public DcomClient CreateDcom() => new(
        "127.0.0.1",
        new RpcConnectionOptions
        {
            Credential = Account,
            Package = SecurityPackage.Ntlm,
            TargetName = "host/testserver",
            Connector = this,
        },
        Port);

    public static Instance Process(string name, int id) => Instance.New("Win32_Process", "")
        .With("Handle", Value.Text($"{id}"))
        .With("Name", Value.Text(name))
        .With("ProcessId", Value.Text($"{id}"))
        .With("CreationDate", new Value.DateTimeValue("2026-12-20T08:45:29.557429-05:00"));

    /// <summary>25 processes with their class and methods, a class of associations, and a namespace below.</summary>
    public static Repository CreateRepository()
    {
        var repository = new Repository();
        for (var i = 0; i < 25; i++)
        {
            repository.Add(Namespace, Process($"p{i}.exe", 1000 + i));
        }

        repository.AddClass(Namespace, ProcessClass);
        repository.AddClass(Namespace, LinkClass);
        repository.Add(
            "root\\cimv2\\security",
            Instance.New("Win32_Tpm", "").With("IsEnabled_InitialValue", Value.Text("true")));
        repository.OnMethod(Namespace, "Win32_Process", "GetOwner", call =>
            [("ReturnValue", Value.Text("0")), ("User", Value.Text($"owner-of-{call.Target!.Text("Name")}"))]);
        repository.OnMethod(Namespace, "Win32_Process", "Create", call =>
        [
            ("ReturnValue", Value.Text(call.Target is null ? "0" : "21")),
            ("ProcessId", Value.Text(call.Input.Text("CommandLine") == "notepad.exe" ? "4242" : "0")),
        ]);
        return repository;
    }

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        try
        {
            await Task.WhenAll([_running, .. _connections]).WaitAsync(TimeSpan.FromMinutes(1));
        }
        catch (OperationCanceledException)
        {
        }

        _listener.Dispose();
        _stop.Dispose();
    }
}
