using System.Net;
using System.Security.Cryptography;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronLdap.Tests.Adapter;

public enum BindMethod
{
    Default,
    Simple,
    Ntlm,
    SaslNegotiate,
    SaslKerberos,
    SaslNtlm,
}

internal sealed record Endpoint(string Host, int Port, bool UseTls);

/// <summary>Without a user name, the current user.</summary>
internal sealed record Authentication(
    string? UserName,
    string? Password,
    string Domain = "",
    BindMethod Method = BindMethod.Default);

internal class Result
{
    public uint ResultCode { get; init; }

    public string ErrorMessage { get; init; } = "";

    public string MatchedDn { get; init; } = "";
}

internal sealed class SearchResults : Result
{
    public IReadOnlyList<Entry> Entries { get; init; } = [];

    public IReadOnlyList<Control> Controls { get; init; } = [];
}

/// <summary>An entry whose missing attributes read as no value, never as null.</summary>
internal sealed class Entry(SearchResultEntry entry)
{
    public string DistinguishedName => entry.ObjectName;

    public Values this[string attribute] => new(entry.Attribute(attribute)?.Values ?? []);
}

internal sealed class Values(IReadOnlyList<byte[]> values)
{
    public IReadOnlyList<byte[]> Bytes => values;

    public IReadOnlyList<string> Strings => [.. values.Select(System.Text.Encoding.UTF8.GetString)];

    public string StringValue => Strings is [var first, ..] ? first : "";

    public int IntValue => int.TryParse(StringValue, out var value) ? value : 0;

    public string? SidValue => values is [var first, ..] ? ActiveDirectory.SidString(first) : null;

    public DateTimeOffset? DateValue =>
        ActiveDirectory.ParseGeneralizedTime(StringValue) ?? ActiveDirectory.ParseFileTime(StringValue);
}

/// <summary>
/// An example of how an application with a synchronous client of its own can move to this library: the calls block,
/// give result codes instead of exceptions, connect and bind as separate steps, and find a lost connection again. It is
/// what the applications of Devolutions expect, for the tests of <see cref="AdapterTests"/> to prove that the library
/// has all they need.
/// </summary>
/// <param name="createConnector">
/// How to reach the server, called for each connection; whether it is one again, for which a token must be renewed.
/// </param>
internal sealed class LdapConnection(Func<LdapConnection, bool, IStreamConnector> createConnector) : IDisposable
{
    public const uint Success = 0;
    public const uint ConnectFailed = 1001;
    public const uint ConnectException = 1003;
    public const uint SaslBindException = 1004;

    private readonly object _reconnecting = new();
    private LdapClient? _client;
    private CancellationToken _cancellationToken;
    private bool _isBound;

    public required Endpoint Endpoint { get; init; }

    public Authentication Authentication { get; init; } = new(null, null);

    public LdapTlsOptions TlsOptions { get; init; } = new();

    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(20);

    public bool AllowCrossHostReferrals { get; init; }

    /// <summary>
    /// To reach any controller of the domain that <see cref="Endpoint"/> names, instead of one server.
    /// </summary>
    public DomainControllerLocator? Locator { get; init; }

    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    public Func<LdapUrl, LdapClientOptions, CancellationToken, ValueTask<LdapClientOptions>>?
        ConfigureReferral
    { get; init; }

    public RootDse? RootDse { get; private set; }

    public string DefaultNamingContext => RootDse?.DefaultNamingContext ?? "";

    private LdapClient Client => _client ?? throw new InvalidOperationException("not connected");

    public Result Connect(CancellationToken cancellationToken = default)
    {
        _cancellationToken = cancellationToken;
        return Catch(() => Run(() => OpenAsync(isRefresh: false)));
    }

    public Result LoadRootDse() => Catch(() => RootDse = Run(() => Client.ReadRootDseAsync(_cancellationToken)));

    public Result Bind()
    {
        _isBound = false;
        var result = Run(BindAsync);
        _isBound = result.ResultCode == Success;
        return result;
    }

    public SearchResults Search(
        string baseDn,
        SearchScope scope,
        string filter,
        IReadOnlyList<Control>? controls = null,
        int limit = 0,
        params string[] attributes) => Search(
            new SearchRequest(baseDn, scope, Filter.ParseLenient(filter), attributes)
            { SizeLimit = limit, TimeLimit = 60 },
            (client, request) => client.SearchAsync(request, controls, _cancellationToken));

    public SearchResults SearchLoadAll(
        string baseDn, SearchScope scope, string filter, params string[] attributes) => Search(
        new SearchRequest(baseDn, scope, Filter.ParseLenient(filter), attributes),
        async (client, request) =>
        {
            using var search = client.SearchPaged(request, 1000);
            return await search.ToResultsAsync(_cancellationToken);
        });

    public Entry? GetEntry(string dn, params string[] attributes) =>
        Search(dn, SearchScope.BaseObject, "(objectClass=*)", null, 0, attributes).Entries.FirstOrDefault();

    /// <summary>All the values, however many the server gives at a time.</summary>
    public Values GetAllValues(string dn, string attribute) =>
        new(Read(client => client.ReadAllValuesAsync(dn, attribute, cancellationToken: _cancellationToken)));

    public Result AddEntry(string dn, params PartialAttribute[] attributes) =>
        Write(client => client.AddAsync(new AddRequest(dn, attributes), cancellationToken: _cancellationToken));

    public Result ModifyEntry(string dn, params Change[] changes) =>
        Write(client => client.ModifyAsync(new ModifyRequest(dn, changes), cancellationToken: _cancellationToken));

    public Result DeleteEntry(string dn) =>
        Write(client => client.DeleteAsync(dn, cancellationToken: _cancellationToken));

    public Result ModifyDn(string dn, string newRdn, string? newParent) => Write(
        client => client.ModifyDnAsync(
            new ModifyDnRequest(dn, newRdn, true, newParent), cancellationToken: _cancellationToken));

    /// <summary>Gives another common name to an entry where it is, whatever the characters of either.</summary>
    public Result Rename(string dn, string newName) =>
        ModifyDn(dn, $"CN={DistinguishedName.Escape(newName)}", null);

    public Result ResetPassword(string dn, string password) => Catch(() =>
    {
        Run(async () =>
        {
            await Client.ResetPasswordAsync(dn, password, _cancellationToken);
            await Client.ModifyAsync(
                new ModifyRequest(dn, [Change.Replace("lockoutTime", "0")]), cancellationToken: _cancellationToken);
            return true;
        });
    });

    /// <summary>The local administrator's password, from the attribute that has it.</summary>
    public LapsPassword? ReadLapsPassword(string computerDn, DpapiNgOptions options)
    {
        var entry = GetEntry(computerDn, LapsEncryptedPassword.AttributeName, LapsPassword.AttributeName);
        if (entry?[LapsEncryptedPassword.AttributeName].Bytes is [var encrypted, ..])
        {
            var plaintext = Run(() => DpapiNg.UnprotectAsync(
                LapsEncryptedPassword.Decode(encrypted).Blob, options, _cancellationToken));
            try
            {
                return LapsPassword.ParseDecrypted(plaintext);
            }
            finally
            {
                CryptographicOperations.ZeroMemory(plaintext);
            }
        }

        return entry?[LapsPassword.AttributeName].Bytes is [var clear, ..] ? LapsPassword.Parse(clear) : null;
    }

    public void Dispose()
    {
        if (_client is { } client)
        {
            Run(async () =>
            {
                await client.DisposeAsync();
                return true;
            });
        }
    }

    /// <summary>
    /// Waits for a task that never needs the caller's thread: safe where one thread runs everything, as in a user
    /// interface.
    /// </summary>
    private static T Run<T>(Func<Task<T>> operation) => Task.Run(operation).GetAwaiter().GetResult();

    private static Result FromLdap(LdapResult result) => new()
    {
        ResultCode = (uint)result.ResultCode.Value,
        ErrorMessage = result.DiagnosticMessage,
        MatchedDn = result.MatchedDn,
    };

    private Result FromError(Exception error)
    {
        _cancellationToken.ThrowIfCancellationRequested();
        return error switch
        {
            LdapResultException { Result: var result } => FromLdap(result),
            System.Net.Sockets.SocketException or TimeoutException =>
                new() { ResultCode = ConnectFailed, ErrorMessage = error.Message },
            _ => new() { ResultCode = ConnectException, ErrorMessage = error.Message },
        };
    }

    private Result Catch(Action operation)
    {
        try
        {
            operation();
            return new Result();
        }
        catch (Exception e)
        {
            return FromError(e);
        }
    }

    private LdapClientOptions Options(bool isRefresh) => new()
    {
        ServerName = Endpoint.Host,
        Port = Endpoint.Port,
        Tls = Endpoint.UseTls ? LdapTlsMode.Ldaps : LdapTlsMode.None,
        TlsOptions = TlsOptions,
        Connector = createConnector(this, isRefresh),
        ConnectTimeout = ConnectTimeout,
    };

    private async Task<LdapClient> OpenAsync(bool isRefresh)
    {
        var options = Options(isRefresh);
        return _client = Locator is null
            ? await LdapClient.ConnectAsync(options, _cancellationToken)
            : await Locator.ConnectAsync(options, _cancellationToken);
    }

    /// <summary>
    /// SASL, then what the application chose to try next: a simple bind over TLS when SASL is refused, NTLM without
    /// SASL when the security library fails.
    /// </summary>
    private async Task<Result> BindAsync()
    {
        try
        {
            if (Authentication.Method == BindMethod.Simple)
            {
                return await BindSimpleAsync();
            }

            var credentials = await CredentialsAsync();
            if (Authentication.Method == BindMethod.Ntlm)
            {
                await Client.BindAsync(LdapAuthentication.Sicily(credentials), _cancellationToken);
                return new Result();
            }

            try
            {
                await Client.BindAsync(LdapAuthentication.Sasl(credentials), _cancellationToken);
                return new Result();
            }
            catch (LdapResultException) when (
                Authentication is { Method: BindMethod.Default, UserName: not null } && Client.IsTls)
            {
                return await BindSimpleAsync();
            }
            catch (SecurityContextException e)
            {
                // Before the server saw the password, or not: only the application knows if one more try is worth it.
                return new Result { ResultCode = SaslBindException, ErrorMessage = e.Message };
            }
        }
        catch (Exception e)
        {
            return FromError(e);
        }
    }

    private async Task<Result> BindSimpleAsync()
    {
        var name = Authentication.UserName!;
        var qualified = Authentication.Domain.Length == 0 || name.IndexOfAny(['@', '\\', '=']) >= 0
            ? name
            : Authentication.Domain.Contains('.')
                ? $"{name}@{Authentication.Domain}" : $@"{Authentication.Domain}\{name}";
        await Client.BindAsync(LdapAuthentication.Simple(qualified, Authentication.Password!), _cancellationToken);
        return new Result();
    }

    private async Task<LdapCredentials> CredentialsAsync()
    {
        var domain = Authentication.Domain;
        if (domain.Length > 0 && !domain.Contains('.'))
        {
            // Kerberos needs the DNS name, which the controller of the domain knows.
            domain = (await Client.PingAsync(null, _cancellationToken))?.FindDnsDomain(domain) ?? domain;
        }

        return new LdapCredentials
        {
            Package = Authentication.Method switch
            {
                BindMethod.Ntlm or BindMethod.SaslNtlm => SecurityPackage.Ntlm,
                BindMethod.SaslKerberos => SecurityPackage.Kerberos,
                _ => SecurityPackage.Negotiate,
            },
            UseCurrentUser = Authentication.UserName is null,
            Credential = Authentication.UserName is { } user
                ? new NetworkCredential(user, Authentication.Password, domain)
                : null,
            SecurityContextFactory = SecurityContextFactory,
        };
    }

    /// <summary>
    /// The connection, opened and bound again if it was lost: nothing was sent on it, so this is always safe.
    /// </summary>
    private LdapClient Reopen()
    {
        lock (_reconnecting)
        {
            _cancellationToken.ThrowIfCancellationRequested();
            if (_isBound && Client.IsClosed)
            {
                Dispose();
                Run(() => OpenAsync(isRefresh: true));
                var bind = Run(BindAsync);
                if (bind.ResultCode != Success)
                {
                    throw new IOException($"cannot bind again: {bind.ErrorMessage}");
                }
            }

            return Client;
        }
    }

    /// <summary>A request that changes nothing is sent again when the connection was lost before its answer.</summary>
    private T Read<T>(Func<LdapClient, Task<T>> operation)
    {
        var client = Reopen();
        try
        {
            return Run(() => operation(client));
        }
        catch (Exception) when (_isBound && client.IsClosed && !_cancellationToken.IsCancellationRequested)
        {
            return Run(() => operation(Reopen()));
        }
    }

    /// <summary>A change is not: the server may have made it.</summary>
    private Result Write(Func<LdapClient, Task<LdapResponse>> operation) => Catch(() =>
    {
        var client = Reopen();
        Run(() => operation(client));
    });

    private SearchResults Search(
        SearchRequest request,
        Func<LdapClient, SearchRequest, Task<LdapSearchResults>> search)
    {
        try
        {
            return Convert(Read(client => search(client, request)));
        }
        catch (LdapSearchException e) when (AllowCrossHostReferrals && e.Referrals is [var url, ..])
        {
            try
            {
                return Convert(Run(() => FollowAsync(LdapUrl.Parse(url), request, search)));
            }
            catch (LdapSearchException followed)
            {
                return Convert(followed.Results);
            }
            catch (Exception failure)
            {
                return Convert(FromError(failure));
            }
        }
        catch (LdapSearchException e)
        {
            return Convert(e.Results);
        }
        catch (Exception e)
        {
            return Convert(FromError(e));
        }
    }

    private async Task<LdapSearchResults> FollowAsync(
        LdapUrl url,
        SearchRequest request,
        Func<LdapClient, SearchRequest, Task<LdapSearchResults>> search)
    {
        var template = Options(isRefresh: false) with
        {
            Authentication = LdapAuthentication.Sasl(await CredentialsAsync()),
        };
        await using var follower = new ReferralFollower(template) { Configure = ConfigureReferral, Locator = Locator };
        return await search(await follower.ConnectAsync(url, _cancellationToken), url.ContinueSearch(request));
    }

    private static SearchResults Convert(Result result) =>
        new() { ResultCode = result.ResultCode, ErrorMessage = result.ErrorMessage, MatchedDn = result.MatchedDn };

    private static SearchResults Convert(LdapSearchResults results) => new()
    {
        ResultCode = (uint)results.Result.ResultCode.Value,
        ErrorMessage = results.Result.DiagnosticMessage,
        MatchedDn = results.Result.MatchedDn,
        Entries = [.. results.Entries.Select(entry => new Entry(entry))],
        Controls = results.Controls,
    };
}

internal sealed record SessionOptions(Endpoint Endpoint)
{
    public Authentication Authentication { get; init; } = new(null, null);

    public IReadOnlyList<string> BaseDns { get; init; } = [];
}

internal sealed class SessionException(Result result)
    : Exception($"LDAP connection failed with result code {result.ResultCode}")
{
    public Result Result { get; } = result;
}

internal sealed class Session(LdapConnection connection, IReadOnlyList<string> baseDns) : IDisposable
{
    public LdapConnection Connection { get; } = connection;

    public IReadOnlyList<string> BaseDns { get; } = baseDns;

    public void Dispose() => Connection.Dispose();
}

internal interface ISessionFactory
{
    Session Open(SessionOptions options, CancellationToken cancellationToken = default);
}

/// <summary>Connects, reads the rootDSE and binds, and says which step failed.</summary>
internal sealed class SessionFactory(Func<LdapConnection, bool, IStreamConnector> createConnector) : ISessionFactory
{
    public LdapTlsOptions TlsOptions { get; init; } = new();

    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    public bool AllowCrossHostReferrals { get; init; }

    public DomainControllerLocator? Locator { get; init; }

    public Session Open(SessionOptions options, CancellationToken cancellationToken = default)
    {
        var connection = new LdapConnection(createConnector)
        {
            Endpoint = options.Endpoint,
            Authentication = options.Authentication,
            TlsOptions = TlsOptions,
            SecurityContextFactory = SecurityContextFactory,
            AllowCrossHostReferrals = AllowCrossHostReferrals,
            Locator = Locator,
        };
        try
        {
            EnsureSuccess(connection.Connect(cancellationToken));
            EnsureSuccess(connection.LoadRootDse());
            EnsureSuccess(connection.Bind());
            return new Session(
                connection,
                options.BaseDns.Count == 0 ? [connection.DefaultNamingContext] : options.BaseDns);
        }
        catch
        {
            connection.Dispose();
            throw;
        }
    }

    private static void EnsureSuccess(Result result)
    {
        if (result.ResultCode != LdapConnection.Success)
        {
            throw new SessionException(result);
        }
    }
}
