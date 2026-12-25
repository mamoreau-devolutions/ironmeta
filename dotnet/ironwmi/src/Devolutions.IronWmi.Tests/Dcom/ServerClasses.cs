using System.Collections.Concurrent;
using System.Net.Sockets;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>
/// The classes of a test server, written in short: <c>name:uint32</c>, <c>*name:string</c> for a key, <c>name:string[]</c> for
/// an array, <c>name:reference</c>, and <c>name:string&lt;Class&gt;</c> for an embedded object.
/// </summary>
internal sealed class ServerClasses(string ns, Repository? repository = null)
{
    public Repository Repository { get; } = repository ?? new();

    public ConcurrentQueue<string> Calls { get; } = [];

    public static string Method(string name, bool isStatic, string[] inputs, string[] outputs)
    {
        var parameters = string.Concat(
            [.. inputs.Select(p => Member("PARAMETER", p, Flag("In"))), .. outputs.Select(p => Member("PARAMETER", p, Flag("Out")))]);
        return $"""<METHOD NAME="{name}" TYPE="uint32">{(isStatic ? Flag("static") : "")}{parameters}</METHOD>""";
    }

    public void AddClass(string name, string[] properties, params string[] methods)
    {
        var members = string.Concat([.. properties.Select(p => Member("PROPERTY", p, "")), .. methods]);
        Repository.AddClass(ns, $"""<CLASS NAME="{name}">{members}</CLASS>""");
        Repository.SetKeys(ns, name, [.. properties.Where(p => p[0] == '*').Select(p => p[1..p.IndexOf(':')])]);
    }

    public void Add(string className, params (string Name, string Value)[] properties) =>
        Repository.Add(ns, New(className, properties));

    public static Instance New(string className, params (string Name, string Value)[] properties) =>
        properties.Aggregate(Instance.New(className, ""), (i, p) => i.With(p.Name, Value.Text(p.Value)));

    /// <summary>The texts of an array that a method got, or <c>-</c> for none.</summary>
    public static string Texts(Instance input, string name) => input.Get(name) switch
    {
        Value.ArrayValue array => string.Join('+', array.Items.Select(i => Assert.IsType<Value.TextValue>(i).Content)),
        Value.TextValue text => text.Content,
        _ => "-",
    };

    /// <summary>
    /// Writes a call down, as <c>name Method First=1 Second=a+b Third={Inner=2}</c>, without the arguments that have no value.
    /// </summary>
    public void Record(string name, string method, Instance input) =>
        Calls.Enqueue($"{name} {method} {Members(input)}".TrimEnd());

    /// <summary>A server of one transport, with a client on the namespace <c>root\cimv2</c>.</summary>
    public async Task<ServerHost> StartAsync(WmiTransport transport)
    {
        if (Repository.Class(@"root\cimv2", "Other") is null)
        {
            Repository.AddClass(@"root\cimv2", """<CLASS NAME="Other"></CLASS>""");
        }

        var winRm = new TestServer(new WmiService(Repository));
        var dcom = new DcomHost(Repository);
        var options = transport == WmiTransport.WinRm
            ? winRm.Client()
            : winRm.Client() with
            {
                Connector = new WmiQueryClientTests.Failing(new SocketException((int)SocketError.ConnectionRefused)),
            };
        var client = await WmiQueryClient.ConnectAsync(options, dcom.Client);
        Assert.Equal(transport, client.Transport);
        return new(winRm, dcom, client);
    }

    private static string Members(Instance value) => string.Join(' ', value.Properties
        .Where(p => p.Value is not Value.NullValue)
        .OrderBy(p => p.Name, StringComparer.Ordinal)
        .Select(p => $"{p.Name}={Written(p.Value)}"));

    private static string Written(Value value) => value switch
    {
        Value.TextValue text => text.Content,
        Value.ArrayValue array => string.Join('+', array.Items.Select(Written)),
        Value.InstanceValue instance => $"{{{Members(instance.Instance)}}}",
        _ => throw new ArgumentException($"{value}"),
    };

    private static string Flag(string name) =>
        $"""<QUALIFIER NAME="{name}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>""";

    private static string Member(string tag, string declaration, string qualifiers)
    {
        var (name, type) = declaration.Split(':') is [var n, var t] ? (n, t) : throw new ArgumentException(declaration);
        if (name[0] == '*')
        {
            name = name[1..];
            qualifiers += Flag("key");
        }

        if (type.EndsWith("[]", StringComparison.Ordinal))
        {
            type = type[..^2];
            tag += ".ARRAY";
        }

        if (type.IndexOf('<') is > 0 and var start)
        {
            qualifiers +=
                $"""<QUALIFIER NAME="EmbeddedInstance" TYPE="string"><VALUE>{type[(start + 1)..^1]}</VALUE></QUALIFIER>""";
            type = type[..start];
        }

        return type == "reference"
            ? $"""<{tag}.REFERENCE NAME="{name}">{qualifiers}</{tag}.REFERENCE>"""
            : $"""<{tag} NAME="{name}" TYPE="{type}">{qualifiers}</{tag}>""";
    }
}

internal sealed record ServerHost(TestServer WinRm, DcomHost Dcom, WmiQueryClient Client) : IAsyncDisposable
{
    public async ValueTask DisposeAsync()
    {
        await Client.DisposeAsync();
        await WinRm.DisposeAsync();
        await Dcom.DisposeAsync();
    }
}
