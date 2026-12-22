using Xunit;

namespace Devolutions.IronSsh.Tests;

/// <summary>
/// The settings of the live tests, from the same environment variables as the Rust ones. A test is skipped when one that it
/// needs is not set.
/// </summary>
internal static class Live
{
    /// <summary>The server of <c>IRONSSH_TEST_SERVER</c>: <c>host</c> or <c>host:port</c>.</summary>
    public static (string Host, int Port) Server()
    {
        var server = Require("IRONSSH_TEST_SERVER");
        var colon = server.LastIndexOf(':');
        return colon < 0 ? (server, 22) : (server[..colon], int.Parse(server[(colon + 1)..]));
    }

    public static string Require(string variable)
    {
        var value = Environment.GetEnvironmentVariable(variable);
        Skip.If(string.IsNullOrEmpty(value), $"{variable} is not set");
        return value!;
    }
}
