using System.Net;
using System.Net.Http.Headers;
using System.Net.Http.Json;
using System.Text;
using System.Text.Json.Nodes;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// With <c>IRONMSRPC_TEST_GATEWAY</c> (such as <c>ws://127.0.0.1:7171</c>), the live tests go through that Devolutions
/// Gateway, which must validate no tokens (<c>__debug__.disable_token_validation</c>): a WebSocket for each connection, and
/// its KDC proxy for Kerberos.
/// <para>
/// With <c>IRONMSRPC_TEST_GATEWAY_INJECTION=1</c> too, the gateway has the account of the tests, and the client only one made
/// up for each connection.
/// </para>
/// </summary>
internal static class TestGateway
{
    private const string ProxyUser = "proxy-user";

    private static readonly string? Url = Environment.GetEnvironmentVariable("IRONMSRPC_TEST_GATEWAY");
    private static readonly HttpClient Http = new();

    /// <summary>Whether the gateway knows the account of the tests, and the client does not.</summary>
    public static bool Injects { get; } =
        !string.IsNullOrEmpty(Url) && Environment.GetEnvironmentVariable("IRONMSRPC_TEST_GATEWAY_INJECTION") == "1";

    /// <summary>Skips a test when the gateway has the account, for a reason.</summary>
    public static void SkipInjection(string reason) => Skip.If(Injects, reason);

    /// <summary>
    /// How the tests connect: through the gateway, if there is one, with a token for each destination.
    /// </summary>
    public static IStreamConnector Connector { get; } = ConnectorFor(() => LiveServer.Credential);

    /// <summary>The same, with the account that the gateway gets when it injects.</summary>
    public static IStreamConnector ConnectorFor(Func<NetworkCredential> target) => string.IsNullOrEmpty(Url)
        ? TcpStreamConnector.Instance
        : new WebSocketConnector((host, port, cancellationToken) => OpenAsync(host, port, target, cancellationToken));

    /// <summary>The KDC of the tests, or what the gateway has in front of it.</summary>
    public static Uri Kdc(Uri kdc, string realm) =>
        string.IsNullOrEmpty(Url) || kdc.Scheme != "tcp"
            ? kdc
            : KdcProxy(new() { ["krb_realm"] = realm.ToLowerInvariant(), ["krb_kdc"] = kdc.GetLeftPart(UriPartial.Authority) });

    private static async ValueTask<WebSocketTunnel> OpenAsync(
        string host, int port, Func<NetworkCredential> target, CancellationToken cancellationToken)
    {
        var (session, id) = (Guid.NewGuid(), Guid.NewGuid());
        var token = Token("ASSOCIATION", id, new()
        {
            ["dst_hst"] = $"{host}:{port}",
            ["jet_aid"] = session.ToString(),
            ["jet_ap"] = port == 445 ? "smb" : "msrpc",
            ["jet_cm"] = "fwd",
            ["jet_rec"] = "none",
        });
        var tunnel = new Uri($"{Url}/jet/fwd/tcp/{session}?token={token}");
        if (!Injects)
        {
            return new WebSocketTunnel { Url = tunnel };
        }

        // A name with a realm, for the KDC that the gateway has for this session; it is good for NTLM too.
        var proxy = new NetworkCredential($"{ProxyUser}@PROXY.TEST", Guid.NewGuid().ToString());
        await ProvisionAsync(token, proxy, target(), cancellationToken);
        return new WebSocketTunnel
        {
            Url = tunnel,
            Credential = proxy,
            KdcUrl = KdcProxy(new() { ["jet_cred_id"] = id.ToString() }),
        };
    }

    private static async Task ProvisionAsync(
        string token, NetworkCredential proxy, NetworkCredential target, CancellationToken cancellationToken)
    {
        JsonNode[] operations =
        [
            new JsonObject
            {
                ["id"] = Guid.NewGuid().ToString(),
                ["kind"] = "provision-credentials",
                ["token"] = token,
                ["proxy_credential"] = Credential(proxy),
                ["target_credential"] = Credential(target),
                ["time_to_live"] = 60,
            },
        ];
        using var request = new HttpRequestMessage(HttpMethod.Post, HttpUrl("preflight"));
        request.Headers.Authorization = new AuthenticationHeaderValue(
            "Bearer", Token("SCOPE", Guid.NewGuid(), new() { ["scope"] = "gateway.preflight" }));
        request.Content = JsonContent.Create(operations);
        using var response = await Http.SendAsync(request, cancellationToken);
        response.EnsureSuccessStatusCode();
        var outputs = await response.Content.ReadFromJsonAsync<JsonArray>(cancellationToken);
        Assert.All(outputs!, output => Assert.Equal("ack", (string?)output!["kind"]));

        static JsonObject Credential(NetworkCredential credential) => new()
        {
            ["kind"] = "username-password",
            ["username"] = credential.UserName,
            ["password"] = credential.Password,
        };
    }

    private static Uri KdcProxy(JsonObject claims) => HttpUrl($"KdcProxy/{Token("KDC", Guid.NewGuid(), claims)}");

    private static Uri HttpUrl(string path) => new($"http{Url!["ws".Length..]}/jet/{path}");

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
