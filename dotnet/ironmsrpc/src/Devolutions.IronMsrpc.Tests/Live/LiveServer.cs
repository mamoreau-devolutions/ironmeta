using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.NamedPipes;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronSmb.Connector;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// The Windows server of the live tests, from the environment variables of the Rust ones: <c>IRONMSRPC_TEST_SERVER</c> (a
/// domain controller), <c>IRONMSRPC_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONMSRPC_TEST_PASSWORD</c>, of an administrator,
/// and <c>IRONMSRPC_TEST_KDC</c> (<c>tcp://dc:88</c>, or the URL of a KDC proxy) for Kerberos. See also
/// <see cref="TestGateway"/>.
/// </summary>
/// <remarks>
/// With <c>IRONMSRPC_TEST_SSPI=system</c>, the tests that authenticate as this account do it with the SSPI of Windows, which finds
/// the KDC itself. On a machine outside of the domain, it needs <c>user@domain.example.com</c> for Kerberos.
/// </remarks>
internal static class LiveServer
{
    public static string Host => Require("IRONMSRPC_TEST_SERVER");

    public static NetworkCredential Credential =>
        new(Require("IRONMSRPC_TEST_USER"), Require("IRONMSRPC_TEST_PASSWORD"));

    public static SecurityBackend Backend => Environment.GetEnvironmentVariable("IRONMSRPC_TEST_SSPI") == "system"
        ? SecurityBackend.System
        : SecurityBackend.Portable;

    /// <summary>Authenticates with NTLM.</summary>
    public static RpcConnectionOptions Options => new()
    {
        Credential = Credential,
        Package = SecurityPackage.Ntlm,
        Backend = Backend,
        Connector = TestGateway.Connector,
    };

    /// <summary>The KDC, whose realm is the domain of the server.</summary>
    public static Uri Kdc => TestGateway.Kdc(new Uri(Require("IRONMSRPC_TEST_KDC")), Host[(Host.IndexOf('.') + 1)..]);

    /// <summary>Authenticates with <paramref name="package"/>, which needs a KDC unless it is NTLM.</summary>
    public static RpcConnectionOptions OptionsFor(SecurityPackage package) => Options with
    {
        Package = package,
        KdcUrl = package == SecurityPackage.Ntlm || Backend == SecurityBackend.System ? null : Kdc,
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
        return PipeConnection.ConnectAsync(
            Host, pipe, syntax, OptionsFor(package) with { Bind = new BindConfig(others) { AuthLevel = level } });
    }

    /// <summary>Connects to a named pipe in an SMB session that is encrypted, without RPC authentication.</summary>
    public static Task<RpcClient> ConnectEncryptedPipeAsync(string pipe, SyntaxId syntax) => PipeConnection.ConnectAsync(
        Host,
        pipe,
        syntax,
        Options with { Bind = new BindConfig { AuthLevel = AuthLevel.None } },
        new SmbClientOptions { Encryption = EncryptionMode.Required });

    /// <summary>The value of an environment variable; skips the test without it.</summary>
    public static string Require(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    /// <summary>Skips the test unless the environment variable is 1: for what changes the server.</summary>
    public static void RequireOne(string name) =>
        Skip.If(Environment.GetEnvironmentVariable(name) != "1", $"{name} is not 1");
}
