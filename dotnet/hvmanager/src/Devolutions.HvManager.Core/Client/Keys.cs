using System.Buffers.Binary;
using System.Collections;
using System.Globalization;
using Devolutions.IronWmi;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.HvManager.Core;

// Key protectors, and octet strings in general: the Rust client/keys.rs.
//
// A key protector is what lets a host start virtual machines with a TPM or with encrypted state.
//
// Octet strings are those for which WinRM and DCOM have different forms: base64 text there, and an array of octets that
// starts with its length, which counts itself, here. ironwmi only reads the second, hence the calls of this file.
public sealed partial class HyperVClient
{
    private const string GuardianNs = @"root\microsoft\windows\hgs";

    /// <summary>Guardian of the hosts that make their keys themselves.</summary>
    private const string LocalGuardian = "UntrustedGuardian";

    /// <summary>Give a virtual machine a key of the host, unless it has one already.</summary>
    internal async Task EnsureKeyProtectorAsync(string service, WmiRow security, CancellationToken cancellationToken)
    {
        var xml = await _wmi.ToCimXmlAsync(security, null, cancellationToken).ConfigureAwait(false);
        var settings = ("SecuritySettingData", (CimValue)new CimValue.String(xml));
        var current = await CallForOctetsAsync(service, "GetKeyProtector", [settings], ["KeyProtector"], cancellationToken)
            .ConfigureAwait(false);

        // A key taken for none would be replaced.
        if (current is null)
        {
            throw HvException.OperationFailed("GetKeyProtector", 0, "The host does not tell whether the virtual machine has a key.");
        }

        if (current.Length != 0)
        {
            return;
        }

        if (!await MakesLocalKeysAsync(cancellationToken).ConfigureAwait(false))
        {
            throw HvException.InvalidInput(
                "This host takes its keys from a Host Guardian Service: only that service can protect the virtual machine.");
        }

        var guardian = await LocalGuardianAsync(cancellationToken).ConfigureAwait(false);
        var owner = await EmbeddedObjectAsync(guardian, cancellationToken).ConfigureAwait(false);
        var key = await CallForOctetsAsync(
            $"{GuardianNs}:MSFT_HgsKeyProtector",
            "NewByGuardians",
            [("Owner", owner), ("AllowUntrustedRoot", new CimValue.Boolean(true))],
            ["cmdletOutput", "RawData"],
            cancellationToken).ConfigureAwait(false);
        if (key is not { Length: > 0 })
        {
            throw HvException.OperationFailed("NewByGuardians", 0, "The guardian service of the host gave no key.");
        }

        await SetKeyProtectorAsync(service, settings, key, cancellationToken).ConfigureAwait(false);
    }

    private async Task SetKeyProtectorAsync(
        string service, (string Name, CimValue Value) settings, byte[] key, CancellationToken cancellationToken)
    {
        const string Method = "SetKeyProtector";

        if (Transport == WmiTransport.Dcom)
        {
            var octets = new CimValue.Array([.. WithLength(key).Select(octet => (CimValue)new CimValue.Uint8(octet))])
            {
                ElementType = CimBaseType.Uint8,
            };
            await RunJobAsync(service, Method, [("KeyProtector", octets), (settings.Name, settings.Value)], cancellationToken)
                .ConfigureAwait(false);
            return;
        }

        var arguments = WinRmArguments(service, [settings]);
        arguments.Add(("KeyProtector", Value.Text(Convert.ToBase64String(key))));
        var output = await CallOverWinRmAsync(service, Method, arguments, cancellationToken).ConfigureAwait(false);
        var code = output.Get("ReturnValue");
        if (code is not Value.TextValue { Content: "0" })
        {
            throw HvException.OperationFailed(Method, 0, $"The host refused the key ({code?.ToString() ?? "None"}).");
        }
    }

    /// <summary>
    /// Call a method, and take the octet string at <paramref name="result"/>, a property or one of an embedded object, without
    /// its length.
    /// </summary>
    internal async Task<byte[]?> CallForOctetsAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, CimValue Value)> arguments,
        IReadOnlyList<string> result,
        CancellationToken cancellationToken)
    {
        if (result.Count == 0)
        {
            return null;
        }

        var (property, objects) = (result[^1], result.Take(result.Count - 1));
        if (Transport == WmiTransport.Dcom)
        {
            var output = await RunJobAsync(path, method, [.. arguments.Select(a => (a.Name, (object?)a.Value))], cancellationToken)
                .ConfigureAwait(false);
            WmiRow? row = output;
            foreach (var name in objects)
            {
                row = row?.GetObject(name);
            }

            return row is not null && row.TryGetValue(property, out var value) ? Octets(value) : null;
        }

        var converted = WinRmArguments(path, arguments);
        var answer = await CallOverWinRmAsync(path, method, converted, cancellationToken).ConfigureAwait(false);
        Instance? instance = answer;
        foreach (var name in objects)
        {
            instance = instance?.Get(name) is Value.InstanceValue inner ? inner.Instance : null;
        }

        return instance?.Get(property) is { } found ? WinRmOctets(found) : null;
    }

    /// <summary>Call a method on a connection of its own, for the values as WinRM gives them.</summary>
    private async Task<Instance> CallOverWinRmAsync(
        string path, string method, IReadOnlyList<(string Name, Value Value)> arguments, CancellationToken cancellationToken)
    {
        var parts = ParseWmiPath(path);
        var client = new WinRmClient(_config.ToWmiOptions().WinRm, NamespaceOf(parts));
        await using (client.ConfigureAwait(false))
        {
            return await client.InvokeAsync(parts.Class, parts.Keys, method, arguments, cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Whether the host makes its keys itself, rather than asking a Host Guardian Service.</summary>
    internal async Task<bool> MakesLocalKeysAsync(CancellationToken cancellationToken)
    {
        const ushort LocalMode = 1;

        var output = await _wmi.InvokeAsync($"{GuardianNs}:MSFT_HgsClientConfiguration", "Get", null, cancellationToken)
            .ConfigureAwait(false);
        return output.GetObject("cmdletOutput") is { } configuration && configuration.Number<ushort>("Mode") == LocalMode;
    }

    private async Task<WmiRow> LocalGuardianAsync(CancellationToken cancellationToken)
    {
        // The provider of this namespace does not filter.
        var guardians = await QueryInAsync(GuardianNs, "SELECT * FROM MSFT_HgsGuardian", cancellationToken).ConfigureAwait(false);
        if (guardians.Find(row => row.Text("Name") == LocalGuardian) is { } guardian)
        {
            return guardian;
        }

        var output = await _wmi.InvokeAsync(
            $"{GuardianNs}:MSFT_HgsGuardian",
            "NewByGenerateCertificates",
            [("Name", LocalGuardian), ("GenerateCertificates", true)],
            cancellationToken).ConfigureAwait(false);
        return output.GetObject("cmdletOutput")
            ?? throw HvException.OperationFailed("NewByGenerateCertificates", 0, "The guardian service of the host made no guardian.");
    }

    /// <summary>
    /// An object that a method returned, as an argument for another one. Unlike the Rust, which builds a class of its own from
    /// the values, this builds an instance of the class that the host defines.
    /// </summary>
    private Task<CimValue> EmbeddedObjectAsync(WmiRow row, CancellationToken cancellationToken)
    {
        List<(string Name, object? Value)> values = [.. row.Where(p => p.Value is not null).Select(p => (p.Key, p.Value))];
        return _wmi.InNamespace(row.Namespace ?? GuardianNs).NewObjectAsync(row.ClassName, values, cancellationToken);
    }

    private static PathParts ParseWmiPath(string path) =>
        PathParts.Parse(path) ?? throw HvException.InvalidInput($"Not a WMI path: {path}");

    private static string NamespaceOf(PathParts parts) => parts.Namespace ?? HypervNs;

    private static List<(string Name, Value Value)> WinRmArguments(string path, IReadOnlyList<(string Name, CimValue Value)> arguments)
    {
        var ns = NamespaceOf(ParseWmiPath(path));
        return
        [
            .. arguments.Select(argument => (argument.Name, Value.FromCimIn(argument.Value, ns)
                ?? throw HvException.InvalidInput($"{argument.Name} cannot be sent over WinRM."))),
        ];
    }

    /// <summary>The octets with their length before them, which counts itself, as DCOM takes them.</summary>
    internal static byte[] WithLength(byte[] octets)
    {
        var length = (uint)octets.Length + 4;
        var result = new byte[octets.Length + 4];
        BinaryPrimitives.WriteUInt32BigEndian(result, length);
        octets.CopyTo(result, 4);
        return result;
    }

    /// <summary>The octets of a CIM octet string, without its length; null when it is not one.</summary>
    internal static byte[]? Octets(object? value)
    {
        if (value is not Array items)
        {
            return null;
        }

        var octets = new List<byte>(items.Length);
        foreach (var item in (IEnumerable)items)
        {
            if (item is null or bool or string or char)
            {
                return null;
            }

            try
            {
                octets.Add(Convert.ToByte(item, CultureInfo.InvariantCulture));
            }
            catch (Exception e) when (e is OverflowException or InvalidCastException or FormatException)
            {
                return null;
            }
        }

        return octets.Count > 4 ? [.. octets.Skip(4)] : [];
    }

    /// <summary>As <see cref="Octets"/>, for WinRM: an array of numbers when the class does not say that it is an octet string.</summary>
    internal static byte[]? WinRmOctets(Value value)
    {
        switch (value)
        {
            case Value.TextValue text:
                var content = string.Concat(text.Content.Where(c => !char.IsWhiteSpace(c)));
                try
                {
                    return Convert.FromBase64String(content);
                }
                catch (FormatException)
                {
                    return null;
                }

            case Value.ArrayValue array:
                var octets = new List<byte>(array.Items.Count);
                foreach (var item in array.Items)
                {
                    if (item is not Value.TextValue number
                        || !byte.TryParse(number.Content.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var octet))
                    {
                        return null;
                    }

                    octets.Add(octet);
                }

                return octets.Count > 4 ? [.. octets.Skip(4)] : [];
            default:
                return null;
        }
    }
}
