using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Devolutions.IronMeta.Core;
using Xunit;

namespace Devolutions.IronWmi.Tests.Live;

/// <summary>
/// The Devolutions Gateway of <c>IRONWMI_TEST_GATEWAY</c> (such as <c>ws://127.0.0.1:7171</c>), which must validate no tokens
/// (<c>__debug__.disable_token_validation</c>): a WebSocket for each connection.
/// </summary>
internal static class TestGateway
{
    private static readonly HttpClient Http = new();

    /// <summary>Connects through the gateway.</summary>
    /// <param name="protocol">The <c>jet_ap</c> of the tokens.</param>
    /// <param name="target">
    /// The account that the gateway injects: the client only gets one made up for each connection. Null to relay.
    /// </param>
    public static IStreamConnector Connector(string protocol, NetworkCredential? target = null)
    {
        var url = Environment.GetEnvironmentVariable("IRONWMI_TEST_GATEWAY");
        Skip.If(string.IsNullOrEmpty(url), "IRONWMI_TEST_GATEWAY is not set");
        return new WebSocketConnector((host, port, token) => OpenAsync(url!, protocol, target, host, port, token));
    }

    private static async ValueTask<WebSocketTunnel> OpenAsync(
        string url, string protocol, NetworkCredential? target, string host, int port, CancellationToken cancellationToken)
    {
        var (session, id) = (Guid.NewGuid(), Guid.NewGuid());
        var token = Token("ASSOCIATION", id, new()
        {
            ["dst_hst"] = $"{host}:{port}",
            ["jet_aid"] = session.ToString(),
            ["jet_ap"] = protocol,
            ["jet_cm"] = "fwd",
            ["jet_rec"] = "none",
        });

        // With `tls`, the gateway runs TLS with the server.
        var route = protocol == "winrm-https" ? "tls" : "tcp";
        var tunnel = new Uri($"{url}/jet/fwd/{route}/{session}?token={token}");
        if (target is null)
        {
            return new WebSocketTunnel { Url = tunnel };
        }

        // A name with a realm, for the KDC that the gateway has for this session; it is good for NTLM too.
        var proxy = new NetworkCredential("proxy-user@PROXY.TEST", Guid.NewGuid().ToString());
        var user = target.Domain.Length > 0 ? $@"{target.Domain}\{target.UserName}" : target.UserName;
        JsonNode[] operations =
        [
            new JsonObject
            {
                ["id"] = Guid.NewGuid().ToString(),
                ["kind"] = "provision-credentials",
                ["token"] = token,
                ["proxy_credential"] = Credential(proxy.UserName, proxy.Password),
                ["target_credential"] = Credential(user, target.Password),
                ["time_to_live"] = 60,
            },
        ];
        var http = $"http{url["ws".Length..]}/jet";
        using var request = new HttpRequestMessage(HttpMethod.Post, $"{http}/preflight");
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer", Token("SCOPE", Guid.NewGuid(), new() { ["scope"] = "gateway.preflight" }));
        request.Content = JsonContent.Create(operations);
        using var response = await Http.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var outputs = await response.Content.ReadFromJsonAsync<JsonArray>(cancellationToken);
        Assert.All(outputs!, output => Assert.Equal("ack", (string?)output!["kind"]));
        var kdc = Token("KDC", Guid.NewGuid(), new() { ["jet_cred_id"] = id.ToString() });
        return new WebSocketTunnel { Url = tunnel, Credential = proxy, KdcUrl = new Uri($"{http}/KdcProxy/{kdc}") };

        static JsonObject Credential(string user, string password) => new()
        {
            ["kind"] = "username-password",
            ["username"] = user,
            ["password"] = password,
        };
    }

    /// <summary>A token whose signature means nothing.</summary>
    private static string Token(string type, Guid id, JsonObject claims)
    {
        claims["exp"] = 9999999999;
        claims["nbf"] = 0;
        claims["jti"] = id.ToString();
        return $"{Encode(new() { ["alg"] = "RS256", ["typ"] = "JWT", ["cty"] = type })}.{Encode(claims)}.ZHVtbXk";

        static string Encode(JsonObject json) =>
            Convert.ToBase64String(Encoding.UTF8.GetBytes(json.ToJsonString()))
                .TrimEnd('=').Replace('+', '-').Replace('/', '_');
    }
}
