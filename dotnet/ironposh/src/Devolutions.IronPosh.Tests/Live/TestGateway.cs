using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronPosh.Tests.Live;

/// <summary>
/// The Devolutions Gateway of <c>IRONPOSH_TEST_GATEWAY</c> (such as <c>ws://127.0.0.1:7171</c>), which must validate no tokens
/// (<c>__debug__.disable_token_validation</c>): a WebSocket and a token for each connection.
/// </summary>
internal static class TestGateway
{
    private static readonly HttpClient s_http = new();

    private static string Address
    {
        get
        {
            var url = Environment.GetEnvironmentVariable("IRONPOSH_TEST_GATEWAY");
            Skip.If(string.IsNullOrEmpty(url), "IRONPOSH_TEST_GATEWAY is not set");
            return url!;
        }
    }

    /// <summary>Relays the connections.</summary>
    /// <param name="isTls">The gateway runs TLS with the server, and the client none.</param>
    public static IStreamConnector Relay(bool isTls = false)
    {
        var address = Address;
        return new WebSocketConnector((host, port, _) => ValueTask.FromResult(
            new WebSocketTunnel { Url = new Uri(NewUrl(address, host, port, isTls)), IsTlsTerminated = isTls }));
    }

    /// <summary>The address of a tunnel for one connection, for a client in another program.</summary>
    public static string NewUrl(string host, int port) => NewUrl(Address, host, port, isTls: false);

    private static string NewUrl(string address, string host, int port, bool isTls)
    {
        var session = Guid.NewGuid();
        return Url(address, session, Association(session, Guid.NewGuid(), host, port, "unknown"), isTls);
    }

    /// <summary>
    /// The gateway signs in to the server with <paramref name="account"/>, and the client to the gateway, with an account made
    /// up for the connection.
    /// </summary>
    public static IStreamConnector Inject(NetworkCredential account)
    {
        var address = Address;
        return new WebSocketConnector(async (host, port, cancellationToken) =>
        {
            var (session, id) = (Guid.NewGuid(), Guid.NewGuid());
            var token = Association(session, id, host, port, "winrm-http");

            // A name with a realm, for the KDC that the gateway has for this session; it is good for NTLM too.
            var proxy = new NetworkCredential("proxy-user@PROXY.TEST", Guid.NewGuid().ToString());
            var user = account.Domain.Length > 0 ? $@"{account.Domain}\{account.UserName}" : account.UserName;
            var http = $"http{address["ws".Length..]}/jet";
            using var request = new HttpRequestMessage(HttpMethod.Post, $"{http}/preflight");
            request.Headers.Authorization = new AuthenticationHeaderValue(
                "Bearer", Token("SCOPE", Guid.NewGuid(), new() { ["scope"] = "gateway.preflight" }));
            request.Content = JsonContent.Create(new JsonArray(new JsonObject
            {
                ["id"] = Guid.NewGuid().ToString(),
                ["kind"] = "provision-credentials",
                ["token"] = token,
                ["proxy_credential"] = Credential(proxy.UserName, proxy.Password),
                ["target_credential"] = Credential(user, account.Password),
                ["time_to_live"] = 60,
            }));
            using var response = await s_http.SendAsync(request, cancellationToken);
            response.EnsureSuccessStatusCode();
            var outputs = await response.Content.ReadFromJsonAsync<JsonArray>(cancellationToken);
            Assert.All(outputs!, output => Assert.Equal("ack", (string?)output!["kind"]));
            var kdc = Token("KDC", Guid.NewGuid(), new() { ["jet_cred_id"] = id.ToString() });
            return new WebSocketTunnel
            {
                Url = new Uri(Url(address, session, token, isTls: false)),
                Credential = proxy,
                KdcUrl = new Uri($"{http}/KdcProxy/{kdc}"),
            };
        });

        static JsonObject Credential(string user, string password) => new()
        {
            ["kind"] = "username-password",
            ["username"] = user,
            ["password"] = password,
        };
    }

    private static string Url(string address, Guid session, string token, bool isTls) =>
        $"{address}/jet/fwd/{(isTls ? "tls" : "tcp")}/{session}?token={token}";

    private static string Association(Guid session, Guid id, string host, int port, string protocol) => Token("ASSOCIATION", id, new()
    {
        ["dst_hst"] = $"{host}:{port}",
        ["jet_aid"] = session.ToString(),
        ["jet_ap"] = protocol,
        ["jet_cm"] = "fwd",
        ["jet_rec"] = "none",
    });

    /// <summary>A token whose signature means nothing.</summary>
    private static string Token(string type, Guid id, JsonObject claims)
    {
        claims["exp"] = 9999999999;
        claims["nbf"] = 0;
        claims["jti"] = id.ToString();
        return $"{Encode(new() { ["alg"] = "RS256", ["typ"] = "JWT", ["cty"] = type })}.{Encode(claims)}.ZHVtbXk";

        static string Encode(JsonObject json) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(json.ToJsonString())).TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
