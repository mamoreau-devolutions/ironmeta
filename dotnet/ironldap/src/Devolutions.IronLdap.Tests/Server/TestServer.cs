using System.Net;
using System.Net.Sockets;
using System.Runtime.CompilerServices;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronLdap.Tests.Server;

/// <summary>The test server on a TCP port, and clients of it.</summary>
internal sealed class TestServer : IAsyncDisposable
{
    public const string Base = "DC=example,DC=com";
    public const string Users = $"CN=Users,{Base}";
    public const string Group = $"CN=Group,{Base}";
    public const string Admin = $"CN=Admin,{Users}";
    public const string Password = "P@ssw0rd";

    private readonly CancellationTokenSource _stop = new();
    private readonly List<TcpListener> _listeners = [];
    private readonly List<Task> _serving = [];

    private TestServer(LdapServer server) => Server = server;

    public LdapServer Server { get; }

    public int Port { get; private set; }

    public static LdapAuthentication Simple { get; } = LdapAuthentication.Simple(Admin, Password);

    public static LdapAuthentication Ntlm(string password = Password, string user = "Admin") =>
        LdapAuthentication.Sasl(Credentials(password, user));

    public static LdapCredentials Credentials(string password = Password, string user = "Admin") => new()
    {
        Credential = new NetworkCredential(user, password, "EXAMPLE"),
        Package = SecurityPackage.Ntlm,
        SecurityContextFactory = SspiSecurityContextFactory.Instance,
    };

    public static string User(int number) => $"CN=User{number},{Users}";

    /// <summary>A domain with an administrator, seven users and a group they are members of.</summary>
    public static LdapDirectory Directory()
    {
        var members = Enumerable.Range(0, 7).Select(User).ToArray();
        var directory = new LdapDirectory()
            .PutNamingContext(Base, new PartialAttribute("objectClass", "domain"))
            .Put(Users, new PartialAttribute("objectClass", "container"))
            .Put(
                Admin,
                new("objectClass", "user"),
                new("cn", "Admin"),
                new("sAMAccountName", "admin"),
                new("userPassword", Password),
                new("userAccountControl", "512"))
            .Put(Group, new("objectClass", "group"), new("member", members));
        for (var i = 0; i < members.Length; i++)
        {
            directory.Put(
                members[i],
                new("objectClass", "user"),
                new("cn", $"User{i}"),
                new("userAccountControl", i % 2 == 0 ? "514" : "512"));
        }

        return directory;
    }

    public static TestServer Start(LdapServerOptions? options = null, LdapDirectory? directory = null)
    {
        options ??= new LdapServerOptions();
        options = options with
        {
            SecurityContextFactory = options.SecurityContextFactory ?? SspiSecurityContextFactory.Instance,
        };
        var server = new TestServer(new LdapServer(directory ?? Directory(), options));
        server.Port = server.Listen();
        return server;
    }

    public static int Listen(Func<TcpListener, Task> serve, List<TcpListener> listeners, List<Task> serving)
    {
        var listener = new TcpListener(IPAddress.Loopback, 0);
        listener.Start();
        listeners.Add(listener);
        serving.Add(serve(listener));
        return ((IPEndPoint)listener.LocalEndpoint).Port;
    }

    public int Listen(bool isLdaps = false) =>
        Listen(listener => Server.ListenAsync(listener, isLdaps, _stop.Token), _listeners, _serving);

    public LdapClientOptions Options(LdapAuthentication? authentication = null) => new()
    {
        ServerName = "127.0.0.1",
        Port = Port,
        Authentication = authentication,
        AllowCleartextPassword = true,
        ConnectTimeout = TimeSpan.FromSeconds(20),
    };

    public Task<LdapClient> ConnectAsync(LdapAuthentication? authentication = null) =>
        LdapClient.ConnectAsync(Options(authentication));

    public LdapEntry? Entry(string dn) => Server.Access(directory => directory[dn]);

    public async ValueTask DisposeAsync()
    {
        await _stop.CancelAsync();
        foreach (var serving in _serving)
        {
            await Assert.ThrowsAnyAsync<OperationCanceledException>(
                () => serving.WaitAsync(TimeSpan.FromSeconds(20)));
        }

        _listeners.ForEach(listener => listener.Dispose());
        _stop.Dispose();
    }
}

/// <summary>What the tests of the server ask of a client.</summary>
internal static class ClientExtensions
{
    public static Task<LdapSearchResults> FindAsync(
        this LdapClient client,
        string dn,
        SearchScope scope,
        string filter,
        string[]? attributes = null,
        params Control[] controls) =>
        client.SearchAsync(new SearchRequest(dn, scope, Filter.Parse(filter), attributes ?? []), controls);

    /// <summary>An entry that exists.</summary>
    public static async Task<SearchResultEntry> ReadAsync(
        this LdapClient client,
        string dn,
        params string[] attributes) =>
        Assert.Single((await client.FindAsync(dn, SearchScope.BaseObject, "(objectClass=*)", attributes)).Entries);

    public static Task<LdapResponse> ModifyAsync(this LdapClient client, string dn, params Change[] changes) =>
        client.ModifyAsync(new ModifyRequest(dn, changes));

    public static Task<LdapResponse> AddAsync(
        this LdapClient client,
        string dn,
        params PartialAttribute[] attributes) =>
        client.AddAsync(new AddRequest(dn, attributes));

    /// <summary>All the responses to a request, whatever their result.</summary>
    public static async Task<List<LdapMessage>> RespondAsync(
        this LdapClient client,
        ProtocolOp operation,
        params Control[] controls)
    {
        using var exchange = client.Send(operation, controls);
        var messages = new List<LdapMessage>();
        while (await exchange.ReadAsync() is { } message)
        {
            messages.Add(message);
        }

        return messages;
    }

    public static async Task<ResultCode> CodeAsync(this Task task)
    {
        try
        {
            await task;
            return ResultCode.Success;
        }
        catch (LdapResultException e)
        {
            return e.ResultCode;
        }
    }

    public static async Task AssertFailsAsync(
        this Task task,
        ResultCode code,
        [CallerArgumentExpression(nameof(task))] string? what = null)
    {
        var actual = await task.CodeAsync();
        Assert.True(actual == code, $"{what}: {actual} instead of {code}");
    }

    public static string[] Names(this LdapSearchResults results) =>
        [.. results.Entries.Select(entry => entry.ObjectName).Order(StringComparer.Ordinal)];

    public static string[] Texts(this SearchResultEntry entry, string attribute) =>
        [.. (entry.Attribute(attribute)?.Values ?? []).Select(Encoding.UTF8.GetString)];

    public static string Text(this SearchResultEntry entry, string attribute) => Assert.Single(entry.Texts(attribute));

    public static bool Has(this SearchResultEntry entry, string attribute) => entry.Attribute(attribute) is not null;
}
