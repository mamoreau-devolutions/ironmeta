using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>A root of the registry.</summary>
public enum RegistryHive : uint
{
    ClassesRoot = 0x8000_0000,

    /// <summary>The profile of the account of the connection.</summary>
    CurrentUser = 0x8000_0001,
    LocalMachine = 0x8000_0002,
    Users = 0x8000_0003,
    CurrentConfig = 0x8000_0005,
}

/// <summary>The type of a registry value: <c>REG_SZ</c> and the others.</summary>
public enum RegistryValueType
{
    None = 0,
    Text = 1,

    /// <summary><c>REG_EXPAND_SZ</c>, whose variables the server replaces.</summary>
    ExpandedText = 2,
    Binary = 3,
    Dword = 4,
    MultiText = 7,
    Qword = 11,
}

/// <summary>
/// Reads the registry of the server through <c>StdRegProv</c>: see <see cref="WmiClient.OpenRegistry"/>. The keys have <c>\</c>
/// between their names. What does not exist or is refused is a <see cref="WmiMethodException"/> with the code of Windows: 2
/// and 5.
/// </summary>
public sealed class WmiRegistry
{
    private const string ClassName = "StdRegProv";
    private readonly WmiClient _client;

    internal WmiRegistry(WmiClient client, int bits) => _client = client.WithContext(WbemContext.ForArchitecture(bits));

    /// <summary>The names of the keys under a key; <c>""</c> is the root itself.</summary>
    public async Task<IReadOnlyList<string>> GetKeysAsync(
        RegistryHive hive, string key, CancellationToken cancellationToken = default) =>
        Texts(await CallAsync("EnumKey", hive, key, null, cancellationToken).ConfigureAwait(false), "sNames");

    /// <summary>The names of the values of a key, with their types. The default value has the name <c>""</c>.</summary>
    public async Task<IReadOnlyList<(string Name, RegistryValueType Type)>> GetValueNamesAsync(
        RegistryHive hive, string key, CancellationToken cancellationToken = default)
    {
        var output = await CallAsync("EnumValues", hive, key, null, cancellationToken).ConfigureAwait(false);
        return [.. Texts(output, "sNames").Zip(output.GetArray<int>("Types"), (name, type) => (name, (RegistryValueType)type))];
    }

    /// <summary>
    /// All the values of a key: a call for each. One that is deleted meanwhile is left out. See <see cref="GetValueAsync"/>.
    /// </summary>
    public async Task<IReadOnlyList<(string Name, object? Value)>> GetValuesAsync(
        RegistryHive hive, string key, CancellationToken cancellationToken = default)
    {
        var values = new List<(string, object?)>();
        foreach (var (name, type) in await GetValueNamesAsync(hive, key, cancellationToken).ConfigureAwait(false))
        {
            try
            {
                values.Add((name, await GetValueAsync(hive, key, name, type, cancellationToken).ConfigureAwait(false)));
            }
            catch (WmiMethodException e) when (e.Code is 1 or 2)
            {
            }
        }

        return values;
    }

    /// <summary>
    /// A value: a <see cref="string"/>, a <c>byte[]</c>, a <see cref="uint"/>, a <c>string[]</c> or a <see cref="ulong"/>; null
    /// for a type that <c>StdRegProv</c> does not read.
    /// </summary>
    /// <param name="hive">The root.</param>
    /// <param name="key">The key.</param>
    /// <param name="name">The name of the value.</param>
    /// <param name="type">Its type, as <see cref="GetValueNamesAsync"/> gives it.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    public async Task<object?> GetValueAsync(
        RegistryHive hive, string key, string name, RegistryValueType type, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(name);
        var method = type switch
        {
            RegistryValueType.Text => "GetStringValue",
            RegistryValueType.ExpandedText => "GetExpandedStringValue",
            RegistryValueType.Binary => "GetBinaryValue",
            RegistryValueType.Dword => "GetDWORDValue",
            RegistryValueType.MultiText => "GetMultiStringValue",
            RegistryValueType.Qword => "GetQWORDValue",
            _ => null,
        };
        if (method is null)
        {
            return null;
        }

        var output = await CallAsync(method, hive, key, name, cancellationToken).ConfigureAwait(false);
        return type switch
        {
            RegistryValueType.Binary => output.GetArray<byte>("uValue").ToArray(),
            RegistryValueType.Dword => output.GetValue<uint>("uValue") ?? throw NoData(),
            RegistryValueType.Qword => output.GetValue<ulong>("uValue") ?? throw NoData(),
            RegistryValueType.MultiText => Texts(output, "sValue"),
            _ => output.GetString("sValue") ?? "",
        };
    }

    private static IronMeta.Core.WireFormatException NoData() => new("a registry value without data");

    private static string[] Texts(WmiRow output, string name) =>
        [.. output.GetArray<string?>(name).Select(text => text ?? "")];

    private async Task<WmiRow> CallAsync(
        string method, RegistryHive hive, string key, string? value, CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(key);
        List<(string, CimValue)> parameters =
            [("hDefKey", new CimValue.Uint32((uint)hive)), ("sSubKeyName", new CimValue.String(key))];
        if (value is not null)
        {
            parameters.Add(("sValueName", new CimValue.String(value)));
        }

        return WmiMethodException.Check(
            method, await _client.InvokeAsync(ClassName, method, parameters, cancellationToken).ConfigureAwait(false));
    }
}
