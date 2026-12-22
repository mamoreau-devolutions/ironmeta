using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Cli;

/// <summary>The standard output cannot be written to.</summary>
internal sealed class OutputException(IOException error) : Exception($"standard output: {error.Message}")
{
    /// <summary>Whether that is because nobody reads it any more.</summary>
    public bool IsClosed { get; } = StandardOutput.IsClosedPipe(error);
}

internal sealed partial class Tool
{
    private static readonly HashSet<string> Sids = new(StringComparer.OrdinalIgnoreCase)
    {
        "objectSid",
        "sIDHistory",
        "tokenGroups",
        "tokenGroupsGlobalAndUniversal",
        "tokenGroupsNoGCAcceptable",
        "securityIdentifier",
        "mS-DS-CreatorSID",
    };

    private static readonly HashSet<string> Guids = new(StringComparer.OrdinalIgnoreCase)
    {
        "objectGUID",
        "schemaIDGUID",
        "attributeSecurityGUID",
        "mS-DS-ConsistencyGuid",
        "invocationId",
        "netbootGUID",
    };

    private static readonly HashSet<string> SecurityDescriptors = new(StringComparer.OrdinalIgnoreCase)
    {
        "nTSecurityDescriptor",
        "msDS-AllowedToActOnBehalfOfOtherIdentity",
        "msDS-GroupMSAMembership",
        "fRSRootSecurity",
    };

    /// <summary>
    /// The value as text when it can go on an LDIF line as is: a SAFE-STRING of RFC 2849, which is ASCII only. With
    /// <paramref name="isUnicode"/>, for people rather than programs, other characters pass.
    /// </summary>
    internal static string? Printable(byte[] value, bool isUnicode)
    {
        string text;
        try
        {
            text = StrictUtf8.GetString(value);
        }
        catch (DecoderFallbackException)
        {
            return null;
        }

        return (isUnicode || Ascii.IsValid(text))
            && text is not ([' ' or ':' or '<', ..] or [.., ' '])
            && !text.Any(char.IsControl)
            ? text
            : null;
    }

    /// <summary>
    /// The text of a binary Active Directory value: a SID, GUID or security descriptor, by attribute.
    /// </summary>
    private static string? Decode(string attribute, byte[] value)
    {
        var name = attribute.Split(';')[0];
        return Sids.Contains(name) ? ActiveDirectory.SidString(value)
            : Guids.Contains(name) ? ActiveDirectory.GuidString(value)
            : SecurityDescriptors.Contains(name) ? Sddl.SecurityDescriptor(value)
            : null;
    }

    /// <summary>Writes a line of results.</summary>
    private void Print(string line)
    {
        try
        {
            Output.Write(line);
            Output.Write('\n');
        }
        catch (IOException e)
        {
            throw new OutputException(e);
        }
    }

    private async Task FlushAsync()
    {
        try
        {
            await Output.FlushAsync();
        }
        catch (IOException e)
        {
            throw new OutputException(e);
        }
    }

    /// <summary>
    /// Writes a line about something done, whose outcome does not depend on whether anybody reads it.
    /// </summary>
    private async Task ReportAsync(string line)
    {
        try
        {
            Print(line);
            await FlushAsync();
        }
        catch (OutputException)
        {
        }
    }

    private void Print(SearchResultEntry entry)
    {
        Print("dn", Encoding.UTF8.GetBytes(entry.ObjectName));
        foreach (var attribute in entry.Attributes)
        {
            foreach (var value in attribute.Values)
            {
                Print(attribute.AttributeType, value);
            }
        }

        Print("");
    }

    /// <summary>
    /// Writes an LDIF line (RFC 2849): the value as is when it is a safe string, else in base64 after <c>::</c>; with
    /// <c>--decode</c>, a SID, GUID or security descriptor as text, and other text as it reads.
    /// </summary>
    private void Print(string attribute, byte[] value)
    {
        var text = (_decodes ? Decode(attribute, value) : null) ?? Printable(value, _decodes);
        Print(text is null ? $"{attribute}:: {Convert.ToBase64String(value)}" : $"{attribute}: {text}");
    }

    /// <summary>
    /// Writes the statistics of a search as comments, named by the server or, from one that answers in the positional
    /// format, by MS-ADTS 3.1.1.3.4.1.6.
    /// </summary>
    private void Print(GetStatsResponse? response)
    {
        if (response is null)
        {
            Print("# stats: none returned");
            return;
        }

        foreach (var stat in response.Stats)
        {
            var name = stat.Name ?? stat.Tag switch
            {
                1 => "Thread count",
                3 => "Call time (in ms)",
                5 => "Entries Returned",
                6 => "Entries Visited",
                7 => "Used Filter",
                8 => "Used Indexes",
                9 => "Pages Referenced",
                10 => "Pages Read From Disk",
                11 => "Pages Pre-read From Disk",
                12 => "Clean Pages Modified",
                13 => "Dirty Pages Modified",
                14 => "Log Records Generated",
                15 => "Log Record Bytes Generated",
                var tag => $"statistic {tag}",
            };
            var value = stat.Text is { } text
                ? Encoding.UTF8.GetString(text).Trim('\0', ' ', '\t', '\r', '\n')
                : stat.Number.ToString(CultureInfo.InvariantCulture);
            Print($"# stats: {name}: {value}");
        }
    }
}
