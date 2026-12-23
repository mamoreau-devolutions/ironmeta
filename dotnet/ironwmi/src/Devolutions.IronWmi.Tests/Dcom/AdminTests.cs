using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>Restart, shutdown and the registry, as in Rust's <c>admin.rs</c>.</summary>
public class AdminTests
{
    private const RegistryHive Hive = RegistryHive.LocalMachine;
    private readonly List<string?> _flags = [];

    private static string Parameter(string name, string type, bool isOutput = false, bool isArray = false)
    {
        var element = isArray ? "PARAMETER.ARRAY" : "PARAMETER";
        return $"""
            <{element} NAME="{name}" TYPE="{type}"><QUALIFIER NAME="{(isOutput ? "Out" : "In")}" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></{element}>
            """;
    }

    private static string RegistryClass()
    {
        var names = Parameter("sNames", "string", true, true);
        return $"""
            <CLASS NAME="StdRegProv">
            {Method("EnumKey", names)}
            {Method("EnumValues", names + Parameter("Types", "sint32", true, true))}
            {Get("String", "sValue", "string")}
            {Get("ExpandedString", "sValue", "string")}
            {Get("Binary", "uValue", "uint8", true)}
            {Get("DWORD", "uValue", "uint32")}
            {Get("MultiString", "sValue", "string", true)}
            {Get("QWORD", "uValue", "uint64")}
            </CLASS>
            """;

        static string Get(string suffix, string name, string type, bool isArray = false) =>
            Method($"Get{suffix}Value", Parameter("sValueName", "string") + Parameter(name, type, true, isArray));

        static string Method(string name, string parameters) => $"""
            <METHOD NAME="{name}" TYPE="uint32"><QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
            {Parameter("hDefKey", "uint32")}{Parameter("sSubKeyName", "string")}{parameters}</METHOD>
            """;
    }

    private static Value List(params string[] values) => new Value.ArrayValue([.. values.Select(Value.Text)]);

    private Repository CreateRepository()
    {
        var repository = new Repository();
        repository.AddClass(DcomHost.Namespace, $"""
            <CLASS NAME="Win32_OperatingSystem">
            <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
            <METHOD NAME="Win32Shutdown" TYPE="uint32">{Parameter("Flags", "sint32")}{Parameter("Reserved", "sint32")}</METHOD>
            </CLASS>
            """);
        repository.AddClass(DcomHost.Namespace, RegistryClass());
        repository.Add(
            DcomHost.Namespace, Instance.New("Win32_OperatingSystem", "").With("Name", Value.Text("Windows|C:\\Windows")));
        repository.OnMethod(DcomHost.Namespace, "Win32_OperatingSystem", "Win32Shutdown", call =>
        {
            Assert.NotNull(call.Target);
            var flags = call.Input.Text("Flags");
            _flags.Add(flags);

            // ERROR_PRIVILEGE_NOT_HELD.
            return [("ReturnValue", Value.Text(flags == "0" ? "1314" : "0"))];
        });
        foreach (var (method, name, value) in new[]
        {
            ("GetStringValue", "sValue", Value.Text("text")),
            ("GetExpandedStringValue", "sValue", Value.Text("C:\\Windows")),
            ("GetBinaryValue", "uValue", List("1", "255")),
            ("GetDWORDValue", "uValue", Value.Text("4294967295")),
            ("GetMultiStringValue", "sValue", List("a", "", "b")),
            ("GetQWORDValue", "uValue", Value.Text("18446744073709551615")),
        })
        {
            repository.OnMethod(DcomHost.Namespace, "StdRegProv", method, call => call.Input.Text("sValueName") == "gone"
                ? [("ReturnValue", Value.Text("2"))]
                : [("ReturnValue", Value.Text("0")), (name, value)]);
        }

        repository.OnMethod(DcomHost.Namespace, "StdRegProv", "EnumKey", call =>
        {
            Assert.Equal("2147483650", call.Input.Text("hDefKey"));
            return call.Input.Text("sSubKeyName") switch
            {
                "Software" => [("ReturnValue", Value.Text("0")), ("sNames", List("Microsoft", "read"))],
                "Empty" => [("ReturnValue", Value.Text("0"))],
                _ => [("ReturnValue", Value.Text("2"))],
            };
        });
        repository.OnMethod(DcomHost.Namespace, "StdRegProv", "EnumValues", _ =>
        [
            ("ReturnValue", Value.Text("0")),
            ("sNames", List("", "e", "b", "d", "gone", "m", "q", "none")),
            ("Types", List("1", "2", "3", "4", "1", "7", "11", "0")),
        ]);
        return repository;
    }

    [Fact]
    public async Task ShutsDown()
    {
        await using var host = new DcomHost(CreateRepository());
        await using var client = await WmiClient.ConnectAsync(host.Client);
        await client.ShutDownAsync(WmiShutdown.Restart);
        await client.ShutDownAsync(WmiShutdown.Restart, isForced: true);
        await client.ShutDownAsync(WmiShutdown.ShutDown);
        await client.ShutDownAsync(WmiShutdown.PowerOff, isForced: true);
        var error = await Assert.ThrowsAsync<WmiMethodException>(() => client.ShutDownAsync(WmiShutdown.LogOff));
        Assert.Equal(1314u, error.Code);
        Assert.Equal(unchecked((int)0x8007_0522), WmiError.HResultOf(error));
        Assert.Equal(["2", "6", "1", "12", "0"], _flags);
    }

    [Fact]
    public async Task ReadsTheRegistry()
    {
        await using var host = new DcomHost(CreateRepository());
        await using var client = await WmiClient.ConnectAsync(host.Client);
        var registry = client.OpenRegistry();
        Assert.Equal(["Microsoft", "read"], await registry.GetKeysAsync(Hive, "Software"));
        Assert.Empty(await registry.GetKeysAsync(Hive, "Empty"));
        Assert.Equal(2u, (await Assert.ThrowsAsync<WmiMethodException>(() => registry.GetKeysAsync(Hive, "Nowhere"))).Code);
        var values = await registry.GetValuesAsync(Hive, "Software");
        Assert.Equal(["", "e", "b", "d", "m", "q", "none"], values.Select(v => v.Name));
        Assert.Equal(
            ["text", "C:\\Windows", new byte[] { 1, 255 }, uint.MaxValue, new[] { "a", "", "b" }, ulong.MaxValue, null],
            values.Select(v => v.Value));
    }
}
