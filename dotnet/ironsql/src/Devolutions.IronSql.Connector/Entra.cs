using System.Security.Cryptography;
using System.Text;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>An <c>Authentication</c> method of SqlClient that gets a Microsoft Entra ID token.</summary>
public enum EntraMethod
{
    /// <summary>The user's name and password.</summary>
    Password,

    /// <summary>The signed-in Windows or domain identity.</summary>
    Integrated,

    /// <summary>A browser sign-in.</summary>
    Interactive,

    /// <summary>An application: its client id and secret.</summary>
    ServicePrincipal,

    /// <summary>A code the user enters on another device.</summary>
    DeviceCodeFlow,

    /// <summary>The identity of the Azure resource; the user id names a user-assigned identity.</summary>
    ManagedIdentity,

    /// <summary>The first credential of the environment that works.</summary>
    Default,

    /// <summary>A federated token from a file, as in Kubernetes.</summary>
    WorkloadIdentity,
}

/// <summary>Helpers for <see cref="EntraMethod"/>.</summary>
public static class EntraMethods
{
    /// <summary>Parses an <c>Authentication</c> value, spaces and case ignored; null when it is not of Entra ID.</summary>
    public static EntraMethod? FromKeyword(string value) =>
        string.Concat(value.Where(c => !char.IsWhiteSpace(c))).ToLowerInvariant() switch
        {
            "activedirectorypassword" => EntraMethod.Password,
            "activedirectoryintegrated" => EntraMethod.Integrated,
            "activedirectoryinteractive" => EntraMethod.Interactive,
            "activedirectoryserviceprincipal" => EntraMethod.ServicePrincipal,
            "activedirectorydevicecodeflow" => EntraMethod.DeviceCodeFlow,
            "activedirectorymanagedidentity" or "activedirectorymsi" => EntraMethod.ManagedIdentity,
            "activedirectorydefault" => EntraMethod.Default,
            "activedirectoryworkloadidentity" => EntraMethod.WorkloadIdentity,
            _ => null,
        };

    /// <summary>The workflow byte of the FEDAUTH feature extension, as SqlClient sends it.</summary>
    public static byte Workflow(this EntraMethod method) => method switch
    {
        EntraMethod.Password or EntraMethod.ServicePrincipal => FeatureExt.WorkflowUserPassword,
        EntraMethod.Integrated => FeatureExt.WorkflowIntegrated,
        _ => FeatureExt.WorkflowOther,
    };
}

/// <summary>What a token is asked for: SqlClient's <c>SqlAuthenticationParameters</c>.</summary>
public sealed class EntraTokenRequest
{
    public required EntraMethod Method { get; init; }

    /// <summary>
    /// The authority, such as <c>https://login.microsoftonline.com/&lt;tenant&gt;/</c>. The SQL Server names it: a
    /// provider must not send a secret there over <c>http://</c>, nor to a host it has no reason to trust.
    /// </summary>
    public required string Authority { get; init; }

    /// <summary>The resource, such as <c>https://database.windows.net/</c>.</summary>
    public required string Resource { get; init; }

    public string? UserId { get; init; }

    public string? Password { get; init; }

    public required string Server { get; init; }

    public string? Database { get; init; }

    /// <summary>The OAuth 2.0 scope of the resource: <c>&lt;resource&gt;/.default</c>.</summary>
    public string Scope => Resource.EndsWith("/.default", StringComparison.Ordinal)
        ? Resource
        : $"{Resource.TrimEnd('/')}/.default";

    /// <summary>The tenant: the last segment of the authority's path, <c>common</c> when there is none.</summary>
    public string Tenant
    {
        get
        {
            var authority = Authority.TrimEnd('/');
            var tenant = authority[(authority.LastIndexOf('/') + 1)..];
            return tenant.Length == 0 || tenant.Contains(':') ? "common" : tenant;
        }
    }

    /// <summary>The request for the FEDAUTHINFO of a server.</summary>
    public static EntraTokenRequest Create(EntraCredentials credentials, FedAuthInfoToken info, SqlConfig config) => new()
    {
        Method = credentials.Method,
        Authority = info.StsUrl ?? "",
        Resource = info.Spn ?? "",
        UserId = credentials.UserId,
        Password = credentials.Password,
        Server = config.Host,
        Database = config.Database,
    };

    public override string ToString() =>
        $"{Method} for {Resource} at {Authority}, user {UserId ?? "(none)"}, password {(Password is null ? "none" : "***")}";

    /// <summary>
    /// What a cached token is for. The secret is part of it, hashed: a token obtained with the right password is not for
    /// whoever gives the same user and another one.
    /// </summary>
    internal (EntraMethod, string, string, string?, string?) CacheKey => (
        Method,
        Authority,
        Resource,
        UserId,
        Password is null ? null : Convert.ToHexString(SHA256.HashData(Encoding.UTF8.GetBytes(Password))));
}

/// <summary>An access token and when it expires.</summary>
public sealed record EntraToken(string Token, DateTimeOffset ExpiresOn)
{
    public override string ToString() => $"*** until {ExpiresOn:u}";
}

/// <summary>
/// Tokens by authority, resource, method, user and secret, reused until they come close to expiry. No I/O: the caller
/// acquires them. Thread-safe.
/// </summary>
/// <param name="refreshMargin">Replaces tokens that come this close to expiry: 10 minutes by default.</param>
public sealed class EntraTokenCache(TimeSpan? refreshMargin = null)
{
    private readonly Dictionary<(EntraMethod, string, string, string?, string?), EntraToken> _tokens = [];
    private readonly TimeSpan _refreshMargin = refreshMargin ?? TimeSpan.FromMinutes(10);

    /// <summary>A cached token for the request that is still good at <paramref name="now"/>.</summary>
    public EntraToken? Get(EntraTokenRequest request, DateTimeOffset now)
    {
        lock (_tokens)
        {
            return _tokens.TryGetValue(request.CacheKey, out var token) && token.ExpiresOn - now > _refreshMargin
                ? token
                : null;
        }
    }

    public void Add(EntraTokenRequest request, EntraToken token)
    {
        lock (_tokens)
        {
            _tokens[request.CacheKey] = token;
        }
    }

    /// <summary>Forgets every token, after the server refused one, say.</summary>
    public void Clear()
    {
        lock (_tokens)
        {
            _tokens.Clear();
        }
    }
}
