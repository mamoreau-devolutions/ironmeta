using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.RemoteShutdown;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.Client;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The expected bytes are worked out from the IDL of MS-RSP 6. No test asks a real server to shut down.
/// </summary>
public class RemoteShutdownTests
{
    private const ShutdownReason PlannedInstallation =
        ShutdownReason.Planned | ShutdownReason.MajorApplication | ShutdownReason.MinorInstallation;

    private static readonly ShutdownOptions Options = new()
    {
        Message = "Hi",
        Delay = TimeSpan.FromSeconds(29.5),
        ForceApplicationsClosed = true,
        Restart = true,
        Reason = PlannedInstallation,
    };

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Fact]
    public void Interfaces()
    {
        // MS-RSP 2.1.
        Assert.Equal(new Guid("D95AFE70-A6D5-4259-822E-2C84DA1DDB0D"), WindowsShutdown.Interface.Uuid);
        Assert.Equal(new Guid("894DE0C0-0D55-11D3-A322-00C04FA321A1"), InitShutdown.Interface.Uuid);
        Assert.Equal(new Guid("338CD001-2244-31F1-AAAA-900038001003"), RegistryShutdown.Interface.Uuid);
        Assert.Equal((0, 1), (WindowsShutdown.InitiateShutdown.Opnum, WindowsShutdown.AbortShutdown.Opnum));
        Assert.Equal((2, 1), (InitShutdown.InitiateShutdownEx.Opnum, InitShutdown.AbortShutdown.Opnum));
        Assert.Equal(
            (30, 25), (RegistryShutdown.InitiateSystemShutdownEx.Opnum, RegistryShutdown.AbortSystemShutdown.Opnum));
        Assert.Equal(0x8004_0002, (uint)PlannedInstallation);
    }

    [Fact]
    public void WindowsShutdownRequests()
    {
        var initiate = WindowsShutdown.InitiateShutdown.Request;

        // The message (referent, Length, MaximumLength, referent, maximum count, offset, actual count, characters), the
        // delay, the flags, the reason and the client hint.
        Assert.Equal(
            [
                0, 0, 2, 0, 4, 0, 6, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'H', 0, (byte)'i', 0,
                30, 0, 0, 0, 5, 0, 0, 0, 2, 0, 4, 0x80, 0, 0, 0, 0,
            ],
            initiate.Encode(NdrSyntax.Ndr20, ("Hi", 30, 5, 0x8004_0002, null)));

        // Pointers and counts have 8 bytes in NDR64, and the last pointer is aligned.
        Assert.Equal(
            [
                0, 0, 2, 0, 0, 0, 0, 0, 4, 0, 6, 0, 0, 0, 0, 0, 4, 0, 2, 0, 0, 0, 0, 0,
                3, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, (byte)'H', 0, (byte)'i', 0,
                30, 0, 0, 0, 5, 0, 0, 0, 2, 0, 4, 0x80, 0, 0, 0, 0, 0, 0, 0, 0,
            ],
            initiate.Encode(NdrSyntax.Ndr64, ("Hi", 30, 5, 0x8004_0002, null)));

        // An empty string still has room for its terminator.
        var abort = WindowsShutdown.AbortShutdown.Request;
        Assert.Equal(
            [0, 0, 2, 0, 0, 0, 2, 0, 4, 0, 2, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
            abort.Encode(NdrSyntax.Ndr20, ""));
        Assert.Equal(new byte[4], abort.Encode(NdrSyntax.Ndr20, null));
        Assert.Equal(new byte[8], abort.Encode(NdrSyntax.Ndr64, null));
    }

    [Fact]
    public void NamedPipeRequests()
    {
        // The server name, the message, the delay, two one-byte Booleans, padding and the reason.
        byte[] expected =
        [
            0, 0, 0, 0, 0, 0, 2, 0, 4, 0, 6, 0, 4, 0, 2, 0, 3, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0,
            (byte)'H', 0, (byte)'i', 0, 30, 0, 0, 0, 1, 0, 0, 0, 2, 0, 4, 0x80,
        ];
        var request = ((ushort?)null, "Hi", 30u, true, false, 0x8004_0002u);
        Assert.Equal(expected, InitShutdown.InitiateShutdownEx.Request.Encode(NdrSyntax.Ndr20, request));
        Assert.Equal(expected, RegistryShutdown.InitiateSystemShutdownEx.Request.Encode(NdrSyntax.Ndr20, request));
        Assert.Equal(new byte[4], InitShutdown.AbortShutdown.Request.Encode(NdrSyntax.Ndr20, null));
        Assert.Equal(new byte[8], RegistryShutdown.AbortSystemShutdown.Request.Encode(NdrSyntax.Ndr64, null));

        // The server name is one character, not a string.
        Assert.Equal([0, 0, 2, 0, 0x5C, 0], InitShutdown.AbortShutdown.Request.Encode(NdrSyntax.Ndr20, '\\'));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void HostileRequests(NdrSyntax syntax)
    {
        var parameters = WindowsShutdown.InitiateShutdown.Request;
        var request = ("Restarting", 30u, 4u, 0u, "app.exe");
        var stub = parameters.Encode(syntax, request);
        Assert.Equal(request, parameters.Decode(syntax, stub));
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }

        // More characters than Length says.
        stub[syntax == NdrSyntax.Ndr20 ? 4 : 8] = 2;
        Assert.Throws<WireFormatException>(() => parameters.Decode(syntax, stub));
        var abort = WindowsShutdown.AbortShutdown.Request;
        Assert.Equal(new string('x', 32766), abort.Decode(syntax, abort.Encode(syntax, new string('x', 32766))));
        Assert.Throws<ArgumentException>(() => abort.Encode(syntax, new string('x', 32767)));
    }

    [Fact]
    public async Task OverWindowsShutdown()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(WindowsShutdown.Interface));
        await using var a = rpc;
        await using var b = server;
        var client = new RemoteShutdownClient(rpc) { ClientHint = "app.exe" };

        var restart = client.InitiateAsync(Options);
        Assert.Equal(
            ("Hi", 30u, 5u, 0x8004_0002u, "app.exe"), await AnswerAsync(server, WindowsShutdown.InitiateShutdown, 0));
        await restart;
        var powerOff = client.InitiateAsync(new ShutdownOptions());
        Assert.Equal((null, 0u, 8u, 0u, "app.exe"), await AnswerAsync(server, WindowsShutdown.InitiateShutdown, 0));
        await powerOff;

        var abort = client.AbortAsync();
        Assert.Equal(
            "app.exe", await AnswerAsync(server, WindowsShutdown.AbortShutdown, ShutdownStatus.NoShutdownInProgress));
        var error = await Assert.ThrowsAsync<RpcException>(() => abort);
        Assert.Equal((RpcError.Status, 0x45Cu), (error.Error, error.Status));

        // Nothing is sent for a delay that does not exist.
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.InitiateAsync(Options with { Delay = TimeSpan.FromSeconds(-1) }));
        await Assert.ThrowsAsync<ArgumentException>(
            () => client.InitiateAsync(Options with { Delay = TimeSpan.MaxValue }));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task OverNamedPipeInterfaces(bool registry)
    {
        var (initiate, abort) = registry
            ? (RegistryShutdown.InitiateSystemShutdownEx, RegistryShutdown.AbortSystemShutdown)
            : (InitShutdown.InitiateShutdownEx, InitShutdown.AbortShutdown);
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(initiate.Interface));
        await using var a = rpc;
        await using var b = server;
        var client = new RemoteShutdownClient(rpc);

        var restart = client.InitiateAsync(Options);
        Assert.Equal((null, "Hi", 30u, true, true, 0x8004_0002u), await AnswerAsync(server, initiate, 0));
        await restart;
        var aborting = client.AbortAsync();
        Assert.Null(await AnswerAsync(server, abort, ShutdownStatus.AccessDenied));
        Assert.Equal(ShutdownStatus.AccessDenied, (await Assert.ThrowsAsync<RpcException>(() => aborting)).Status);
    }

    private static async Task<TRequest> AnswerAsync<TRequest>(
        ScriptedServer server, RpcOperation<TRequest, uint> operation, uint status)
    {
        var pdu = await server.ReceiveAsync();
        var request = Assert.IsType<Request>(pdu.Body);
        Assert.Equal(operation.Opnum, request.Opnum);
        Assert.Equal(
            operation.Interface == WindowsShutdown.Interface ? WindowsShutdown.ObjectId : null, request.Object);
        await server.RespondAsync(pdu.CallId, operation.Response.Encode(NdrSyntax.Ndr64, status));
        return operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData);
    }
}
