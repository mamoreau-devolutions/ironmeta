using System.Collections.Concurrent;
using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The roles and features of a server, as in Rust's <c>server_manager.rs</c>.</summary>
public class ServerFeatureTests
{
    private const string Tasks = "MSFT_ServerManagerDeploymentTasks";

    private readonly ServerClasses _server = new(ServerFeatureManager.Namespace);

    /// <summary>The first feature of each request, and how often the client asked for its state.</summary>
    private readonly ConcurrentDictionary<string, (string Feature, int Count)> _requests = [];

    /// <summary>A change takes two questions, and that of <c>Broken</c> fails.</summary>
    public ServerFeatureTests()
    {
        _server.AddClass("MSFT_ServerManagerRequestGuid", ["*HighHalf:uint64", "*LowHalf:uint64"]);
        _server.AddClass("MSFT_ServerManagerDeploymentError", ["ErrorId:string", "ErrorMessage:string"]);
        _server.AddClass(
            "MSFT_ServerManagerRequestState",
            [
                "RequestState:uint8", "ProgressTicks:uint32", "TotalTicks:uint32", "RestartRequired:boolean", "Warnings:string[]",
                "Error:string<MSFT_ServerManagerDeploymentError>",
            ]);
        _server.AddClass(
            "MSFT_ServerManagerServerComponent",
            [
                "UniqueName:string", "DisplayName:string", "Description:string", "FeatureType:uint8", "Installed:uint8",
                "ParentName:string", "SubFeatures:string[]", "NonAncestorDependencies:string[]",
                "InstallWithParentByDefault:boolean", "ConfigurationStatus:uint8",
                "Descriptor:string<MSFT_ServerManagerServerComponentDescriptor>",
            ]);
        foreach (var name in new[] { "Web", "Web_Pages", "Runtime", "Broken" })
        {
            _server.AddClass($"ServerComponent_{name}", []);
        }

        const string Id = "RequestGuid:string<MSFT_ServerManagerRequestGuid>";
        const string Descriptors = "ServerComponentDescriptors:string<MSFT_ServerManagerServerComponentDescriptor>[]";
        const string Components = "ServerComponents:string<MSFT_ServerManagerServerComponent>[]";
        const string Enumeration = "EnumerationState:string<MSFT_ServerManagerRequestState>";
        const string Alteration = "AlterationState:string<MSFT_ServerManagerRequestState>";
        _server.AddClass(
            Tasks,
            [],
            Method("GetServerComponentsAsync", true, [Id], [Enumeration, Components]),
            Method("GetEnumerationRequestState", true, [Id], [Enumeration, Components]),
            Method("AddServerComponentAsync", true, [Id, "ScanForUpdates:boolean", Descriptors, "Source:string[]"], [Alteration]),
            Method("RemoveServerComponentAsync", true, ["DeleteComponents:boolean", Id, Descriptors], [Alteration]),
            Method(
                "GetAlterationRequestState",
                true,
                ["KeepAlterationStateOnRestartRequired:boolean", Id],
                [Alteration, Components]));
        On("GetServerComponentsAsync", input =>
        {
            Assert.True(_requests.TryAdd(NumberOf(input), ("", 0)));
            return [("EnumerationState", State("0", "47"))];
        });
        On("GetEnumerationRequestState", input =>
        {
            Assert.Contains(NumberOf(input), _requests);
            return
            [
                ("EnumerationState", State("1", "200")),
                ("ServerComponents", new Value.ArrayValue(
                [
                    Feature("Web", "0", "1", "", ["Web-Pages"], []),
                    Feature("Web-Pages", "1", "0", "Web", [], ["Runtime"]),
                    Feature("Runtime", "2", "5", "", [], []),
                    Feature("Broken", "2", "1", "", [], ["Web"]),
                ])),
            ];
        });
        On("AddServerComponentAsync", input => Start("add", input, Texts(input, "Source")));
        On("RemoveServerComponentAsync", input => Start("remove", input, Texts(input, "DeleteComponents")));
        On("GetAlterationRequestState", input =>
        {
            var (feature, count) = _requests.AddOrUpdate(NumberOf(input), _ => throw new KeyNotFoundException(), (_, r) => (r.Feature, r.Count + 1));
            var error = New(
                "MSFT_ServerManagerDeploymentError",
                ("ErrorId", "DISMAPI_Error"),
                ("ErrorMessage", "The source files could not be found."));
            return
            [
                ("AlterationState", (count, feature) switch
                {
                    (1, _) => State("0", "100"),
                    (_, "ServerComponent_Broken") => State("2", "100", ("Error", new Value.InstanceValue(error))),
                    _ => State("1", "200", ("RestartRequired", Value.Text("true")), ("Warnings", List("Restart."))),
                }),
            ];
        });
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Features(WmiTransport transport)
    {
        await using var host = await _server.StartAsync(transport);
        var manager = new ServerFeatureManager(host.Client);
        var all = await manager.ListAsync();
        Assert.Equal(
            [
                ("Web", ServerFeatureKind.Role, ServerFeatureState.Installed),
                ("Web-Pages", ServerFeatureKind.RoleService, ServerFeatureState.Available),
                ("Runtime", ServerFeatureKind.Feature, ServerFeatureState.FilesRemoved),
                ("Broken", ServerFeatureKind.Feature, ServerFeatureState.Installed),
            ],
            all.Select(f => (f.Name, f.Kind, f.State)));
        Assert.Equal(["Web-Pages"], all[0].Parts);
        Assert.Null(all[0].Parent);
        Assert.True(all[0] is { IsConfigurationNeeded: true, IsDefault: true, DisplayName: "The Web" });

        var progress = new Progress();
        var change = await manager.AddAsync(ServerFeature.ToAdd(all, "web-pages"), [@"D:\sources"], progress);
        Assert.True(change.IsRestartNeeded);
        Assert.Equal(["Restart."], change.Warnings);
        Assert.Equal([50, 100], progress.Percents);

        // "Broken" needs it.
        Assert.True((await manager.RemoveAsync(ServerFeature.ToRemove(all, "Web"), deletesFiles: true)).IsRestartNeeded);
        Assert.Throws<ArgumentException>(() => ServerFeature.ToAdd(all, "Web", "Other"));
        var error = await Assert.ThrowsAsync<WmiJobException>(() => manager.RemoveAsync([all[3]]));
        Assert.Contains("could not be found", error.Message, StringComparison.Ordinal);
        Assert.Equal(
            [
                @"add ServerComponent_Web_Pages+ServerComponent_Runtime D:\sources",
                "remove ServerComponent_Web+ServerComponent_Broken true",
                "remove ServerComponent_Broken false",
            ],
            _server.Calls);
    }

    [Fact]
    public async Task TheLargestAnswer()
    {
        await using var host = await _server.StartAsync(WmiTransport.WinRm);
        host.Client.MaxEnvelopeSize = 8192;
        var error = await Assert.ThrowsAsync<Devolutions.IronWmi.WsMan.WsManFaultException>(() => new ServerFeatureManager(host.Client).ListAsync());
        Assert.EndsWith("EncodingLimit", error.Fault.Subcode, StringComparison.Ordinal);
    }

    private static Value.ArrayValue List(params string[] items) => new([.. items.Select(Value.Text)]);

    private static Value.InstanceValue Feature(
        string name, string kind, string installed, string parent, string[] parts, string[] needs) => new(New(
            "MSFT_ServerManagerServerComponent",
            ("UniqueName", name),
            ("DisplayName", $"The {name}"),
            ("Description", new string('x', 4096)),
            ("FeatureType", kind),
            ("Installed", installed),
            ("ParentName", parent),
            ("InstallWithParentByDefault", "true"),
            ("ConfigurationStatus", name == "Web" ? "1" : "3"))
            .With("SubFeatures", List(parts))
            .With("NonAncestorDependencies", List(needs))
            .With("Descriptor", new Value.InstanceValue(New($"ServerComponent_{name.Replace('-', '_')}"))));

    private static Value.InstanceValue State(string state, string done, params (string Name, Value Value)[] more) => new(more.Aggregate(
        New("MSFT_ServerManagerRequestState", ("RequestState", state), ("ProgressTicks", done), ("TotalTicks", "200")),
        (i, p) => i.With(p.Name, p.Value)));

    private static string NumberOf(Instance input)
    {
        var id = Assert.IsType<Value.InstanceValue>(input.Get("RequestGuid")).Instance;
        return $"{id.Text("HighHalf")} {id.Text("LowHalf")}";
    }

    private (string, Value)[] Start(string change, Instance input, string more)
    {
        var names = (input.Get("ServerComponentDescriptors") is Value.ArrayValue array
            ? array.Items
            : [input.Get("ServerComponentDescriptors")!]).Select(d => Assert.IsType<Value.InstanceValue>(d).Instance.ClassName!).ToList();
        _server.Calls.Enqueue($"{change} {string.Join('+', names)} {more}");
        Assert.True(_requests.TryAdd(NumberOf(input), (names[0], 0)));
        return [("AlterationState", State("0", "0"))];
    }

    private void On(string method, Func<Instance, (string, Value)[]> run) => _server.Repository.OnMethod(
        ServerFeatureManager.Namespace, Tasks, method, call => [("ReturnValue", Value.Text("0")), .. run(call.Input)]);

    private sealed class Progress : IProgress<ServerFeatureStatus>
    {
        public List<int> Percents { get; } = [];

        public void Report(ServerFeatureStatus value) => Percents.Add(value.PercentComplete);
    }
}
