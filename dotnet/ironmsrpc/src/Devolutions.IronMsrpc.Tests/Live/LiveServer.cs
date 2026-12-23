using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// The Windows server of the live tests, from the environment variables of the Rust ones: <c>IRONMSRPC_TEST_SERVER</c> (a
/// domain controller), <c>IRONMSRPC_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONMSRPC_TEST_PASSWORD</c>, of an administrator,
/// and <c>IRONMSRPC_TEST_KDC</c> (<c>tcp://dc:88</c>, or the URL of a KDC proxy) for Kerberos. See also
/// <see cref="TestGateway"/>.
/// </summary>
internal static class LiveServer
{
    public static string Host => Require("IRONMSRPC_TEST_SERVER");

    public static NetworkCredential Credential =>
        new(Require("IRONMSRPC_TEST_USER"), Require("IRONMSRPC_TEST_PASSWORD"));

    /// <summary>Authenticates with NTLM.</summary>
    public static RpcConnectionOptions Options => new()
    {
        Credential = Credential,
        Package = SecurityPackage.Ntlm,
        Connector = TestGateway.Connector,
    };

    /// <summary>The KDC, whose realm is the domain of the server.</summary>
    public static Uri Kdc => TestGateway.Kdc(new Uri(Require("IRONMSRPC_TEST_KDC")), Host[(Host.IndexOf('.') + 1)..]);

    /// <summary>Authenticates with <paramref name="package"/>, which needs a KDC unless it is NTLM.</summary>
    public static RpcConnectionOptions OptionsFor(SecurityPackage package) => Options with
    {
        Package = package,
        KdcUrl = package == SecurityPackage.Ntlm ? null : Kdc,
    };

    /// <summary>
    /// Connects to a named pipe, whose SMB session authenticates with <paramref name="package"/>; RPC does too, unless
    /// <paramref name="level"/> is <see cref="AuthLevel.None"/>.
    /// </summary>
    public static Task<RpcClient> ConnectPipeAsync(
        string pipe,
        SyntaxId syntax,
        AuthLevel level = AuthLevel.None,
        SecurityPackage package = SecurityPackage.Ntlm,
        params SyntaxId[] others)
    {
        if (level != AuthLevel.None)
        {
            TestGateway.SkipInjection("the gateway authenticates the SMB session, not RPC in its named pipes");
        }

        return PipeConnection.ConnectAsync(
            Host, pipe, syntax, OptionsFor(package) with { Bind = new BindConfig(others) { AuthLevel = level } });
    }

    /// <summary>The value of an environment variable; skips the test without it.</summary>
    public static string Require(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }
}
