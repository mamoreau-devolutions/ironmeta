using Devolutions.IronWmi;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.HvManager.Core;

// The settings of a virtual machine: the Rust client/settings.rs.
// TODO(wave2): rest of client/settings.rs (only its helpers that client.rs uses are here).
public sealed partial class HyperVClient
{
    /// <summary>An array with <paramref name="text"/>, or empty without text.</summary>
    internal static string[] StringArray(string text)
    {
        text = text.Trim();
        return text.Length == 0 ? [] : [text];
    }

    /// <summary>The <c>InstanceID</c> in the path of an instance; empty without one.</summary>
    internal static string InstanceId(string path) =>
        PathParts.Parse(path)?.Keys.FirstOrDefault(k => k.Name.Equals("InstanceID", StringComparison.OrdinalIgnoreCase)).Value
            ?? "";

    /// <summary>The identifier of the virtual machine or of the switch that a device with this <c>InstanceID</c> belongs to.</summary>
    internal static string OwnerId(string instance)
    {
        var id = instance.AsSpan();
        while (id.StartsWith("Microsoft:", StringComparison.Ordinal))
        {
            id = id["Microsoft:".Length..];
        }

        var slash = id.IndexOf('\\');
        return (slash >= 0 ? id[..slash] : id).ToString();
    }

    internal static string ParentInstanceId(WmiRow row) => InstanceId(row.Text("Parent"));

    /// <summary>The row whose <c>InstanceID</c> continues that of a device.</summary>
    internal static WmiRow? PartOf(IEnumerable<WmiRow> rows, string device) =>
        rows.FirstOrDefault(row =>
        {
            var id = row.Text("InstanceID");
            return id.Length > device.Length
                && id.StartsWith(device, StringComparison.OrdinalIgnoreCase)
                && id[device.Length] == '\\';
        });
}
