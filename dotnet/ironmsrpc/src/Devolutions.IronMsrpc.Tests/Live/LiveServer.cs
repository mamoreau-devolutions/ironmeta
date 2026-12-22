using System.Net;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// The Windows server of the live tests, from the environment variables of the Rust ones: <c>IRONMSRPC_TEST_SERVER</c> (a
/// domain controller), <c>IRONMSRPC_TEST_USER</c> (<c>DOMAIN\user</c>), <c>IRONMSRPC_TEST_PASSWORD</c>, of an administrator,
/// and <c>IRONMSRPC_TEST_KDC</c> (<c>tcp://dc:88</c>, or the URL of a KDC proxy) for Kerberos.
/// </summary>
internal static class LiveServer
{
    public static string Host => Require("IRONMSRPC_TEST_SERVER");

    public static NetworkCredential Credential =>
        new(Require("IRONMSRPC_TEST_USER"), Require("IRONMSRPC_TEST_PASSWORD"));

    /// <summary>Authenticates with NTLM.</summary>
    public static RpcConnectionOptions Options => new() { Credential = Credential, Package = SecurityPackage.Ntlm };

    /// <summary>Authenticates with <paramref name="package"/>, which needs a KDC unless it is NTLM.</summary>
    public static RpcConnectionOptions OptionsFor(SecurityPackage package) => Options with
    {
        Package = package,
        KdcUrl = package == SecurityPackage.Ntlm ? null : new Uri(Require("IRONMSRPC_TEST_KDC")),
    };

    /// <summary>The value of an environment variable; skips the test without it.</summary>
    public static string Require(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }
}
