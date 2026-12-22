using System.Net.WebSockets;
using System.Text;
using System.Text.Json.Nodes;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// Through a Devolutions Gateway at <c>IRONMETA_TEST_GATEWAY</c> (such as <c>ws://127.0.0.1:7171</c>) that validates no tokens
/// (<c>__debug__.disable_token_validation</c>), to the server of <see cref="LiveServer"/>.
/// </summary>
public sealed class GatewayTests
{
    [SkippableFact]
    public async Task ForwardsLdap()
    {
        var live = LiveServer.Get();
        var connected = await Connector().ConnectAsync(live.Host, 389);
        using var ldap = new LiveLdap(connected.Stream);
        using var context = SecurityContext.CreateClient(new ClientSecurityOptions
        {
            Credential = live.Credential,
            TargetName = $"ldap/{live.Host}",
            KdcUrl = live.KdcUrl,
        }.For(connected));
        Assert.Equal(0, await ldap.BindAsync(context));
        for (var round = 0; round < 3; round++)
        {
            Assert.EndsWith(
                $@"\{live.Credential.UserName}", await ldap.WhoAmIAsync(context), StringComparison.OrdinalIgnoreCase);
        }
    }

    [SkippableFact]
    public async Task ReportsATargetThatIsNotThere()
    {
        var connected = await Connector().ConnectAsync("127.0.0.1", 1);
        await using var stream = connected.Stream;
        var error = await Assert.ThrowsAsync<WebSocketTunnelException>(
            async () => await stream.ReadAsync(new byte[1]).AsTask().WaitAsync(TimeSpan.FromSeconds(60)));
        Assert.Equal((WebSocketCloseStatus)1014, error.CloseStatus);
    }

    [SkippableFact]
    public async Task ReportsATokenThatIsRefused()
    {
        var gateway = LiveServer.Variable("IRONMETA_TEST_GATEWAY");
        var connector = new WebSocketConnector((_, _, _) => new(new WebSocketTunnel
        {
            Url = new Uri($"{gateway}/jet/fwd/tcp/{Guid.NewGuid()}?token=not-a-token"),
        }));
        var error = await Assert.ThrowsAsync<WebSocketTunnelException>(
            async () => await connector.ConnectAsync("dc.example.com", 389));
        Assert.True((int?)error.StatusCode is 400 or 401 or 403, error.Message);
        Assert.DoesNotContain("not-a-token", error.ToString(), StringComparison.Ordinal);
    }

    /// <summary>The endpoint mapper, then the port of the key service, each with its token.</summary>
    [SkippableFact]
    public async Task ForwardsDpapi()
    {
        var gateway = LiveServer.Variable("IRONMETA_TEST_GATEWAY");
        var live = LiveServer.Get();
        var destinations = new List<Uri>();
        var options = new DpapiNgOptions
        {
            Server = live.Host,
            Credential = live.Credential,
            KdcUrl = live.KdcUrl,
            Proxy = new DpapiNgProxy
            {
                Url = new Uri($"{gateway}/jet/fwd/tcp"),
                GetToken = (session, destination, _) =>
                {
                    destinations.Add(destination);
                    return new(Token(session, destination.Host, destination.Port));
                },
            },
        };
        var secret = "through a tunnel"u8.ToArray();
        var blob = await DpapiNg.ProtectAsync(secret, LiveServer.Variable("IRONMETA_TEST_SID"), options);
        Assert.Equal(secret, await DpapiNg.UnprotectAsync(blob, options));
        Assert.Equal(4, destinations.Count);
        Assert.Equal(135, destinations[0].Port);
        Assert.NotEqual(135, destinations[1].Port);
    }

    private static WebSocketConnector Connector()
    {
        var gateway = LiveServer.Variable("IRONMETA_TEST_GATEWAY");
        return new WebSocketConnector((host, port, _) =>
        {
            var session = Guid.NewGuid();
            return new(new WebSocketTunnel
            {
                Url = new Uri($"{gateway}/jet/fwd/tcp/{session}?token={Token(session, host, port)}"),
            });
        });
    }

    /// <summary>An association token with a signature that means nothing.</summary>
    private static string Token(Guid session, string host, int port)
    {
        var header = new JsonObject { ["alg"] = "RS256", ["typ"] = "JWT", ["cty"] = "ASSOCIATION" };
        var claims = new JsonObject
        {
            ["dst_hst"] = $"{host}:{port}",
            ["exp"] = 9999999999,
            ["jet_aid"] = session.ToString(),
            ["jet_ap"] = "unknown",
            ["jet_cm"] = "fwd",
            ["jet_rec"] = "none",
            ["jti"] = Guid.NewGuid().ToString(),
            ["nbf"] = 0,
        };
        return $"{Encode(header)}.{Encode(claims)}.ZHVtbXk";

        static string Encode(JsonObject json) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(json.ToJsonString()))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
