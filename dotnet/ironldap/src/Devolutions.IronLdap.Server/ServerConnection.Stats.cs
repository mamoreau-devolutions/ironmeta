using System.Buffers.Binary;
using System.Diagnostics;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <content>What the server says of its own work.</content>
internal sealed partial class ServerConnection
{
    /// <summary>
    /// <c>statID</c>s of <c>LDAP_SERVER_UPDATE_STATS_OID</c>, which a domain controller ends with a NUL.
    /// </summary>
    private const string HighestUsnStat = "1.2.840.113556.1.4.2208\0";
    private const string InvocationIdStat = "1.2.840.113556.1.4.2209\0";

    /// <summary>The statistics after those of the search, all 0 here, by name; their tags start at 9.</summary>
    private static readonly string[] PageStatistics =
    [
        "Pages Referenced",
        "Pages Read From Disk",
        "Pages Pre-read From Disk",
        "Clean Pages Modified",
        "Dirty Pages Modified",
        "Log Records Generated",
        "Log Record Bytes Generated",
    ];

    /// <summary>
    /// <c>LDAP_SERVER_UPDATE_STATS_OID</c>, on any operation: the highest USN it allocated, 0 when it wrote nothing.
    /// </summary>
    private void AddUpdateStatistics(List<LdapMessage> responses, LdapMessage request, ulong usn)
    {
        var last = responses.FindLastIndex(m => m.MessageId == request.MessageId);
        if (last < 0 || !request.Controls.Any(c => c.ControlType == AdControlOids.UpdateStats))
        {
            return;
        }

        var after = _server.Access(directory => directory.HighestUsn);
        var allocated = new byte[sizeof(ulong)];
        BinaryPrimitives.WriteUInt64LittleEndian(allocated, after > usn ? after : 0);
        AddControl(responses, last, new UpdateStatsResponse(
            [
                new UpdateStat(InvocationIdStat, Options.InvocationId.ToByteArray()),
                new UpdateStat(HighestUsnStat, allocated),
            ]));
    }

    /// <summary>
    /// <c>LDAP_SERVER_GET_STATS_OID</c> on a search (MS-ADTS 3.1.1.3.4.1.6), as Windows Server 2008 and later answer
    /// it: the time, the entries returned and those in the scope, the filter; no figure on indexes, pages or logs.
    /// </summary>
    private void AddSearchStatistics(
        List<LdapMessage> responses,
        SearchRequest request,
        IReadOnlyList<Control> controls,
        Stopwatch clock)
    {
        if (FindOrNull<GetStats>(controls) is not { } asked)
        {
            return;
        }

        var flags = asked.Flags ?? GetStatsFlags.Stats;
        var (returned, visited) = (0, 0);
        if (flags.HasFlag(GetStatsFlags.OnlyOptimize))
        {
            responses.RemoveAll(m => m.ProtocolOp is SearchResultEntry or SearchResultReference);
        }
        else
        {
            returned = responses.Count(m => m.ProtocolOp is SearchResultEntry);
            visited = _server.Access(directory => CountScope(directory, request));
        }

        var done = responses.FindLastIndex(m => m.ProtocolOp is SearchResultDone);
        if (done < 0)
        {
            return;
        }

        // Without SO_STATS, a domain controller leaves the filter and the indexes empty: 0 in the positional format.
        var withFilter = flags.HasFlag(GetStatsFlags.Stats);
        List<Stat> stats;
        if (flags.HasFlag(GetStatsFlags.ExtendedFormat))
        {
            stats =
            [
                new Stat { Name = "Thread count", Number = 1 },
                new Stat { Name = "Call time (in ms)", Number = clock.ElapsedMilliseconds },
                new Stat { Name = "Entries Returned", Number = returned },
                new Stat { Name = "Entries Visited", Number = visited },
                new Stat { Name = "Used Filter", Text = withFilter ? Utf8($" {request.Filter} ") : [] },
                new Stat { Name = "Used Indexes", Text = [] },
                .. PageStatistics.Select(name => new Stat { Name = name }),
            ];
        }
        else
        {
            stats =
            [
                new Stat { Tag = 1, Number = 1 },
                new Stat { Tag = 3, Number = clock.ElapsedMilliseconds },
                new Stat { Tag = 5, Number = returned },
                new Stat { Tag = 6, Number = visited },
                new Stat { Tag = 7, Text = withFilter ? Utf8($" {request.Filter} \0") : null },
                new Stat { Tag = 8, Text = withFilter ? [0] : null },
                .. PageStatistics.Select((_, index) => new Stat { Tag = 9 + index }),
            ];
        }

        AddControl(responses, done, new GetStatsResponse(stats));
    }

    /// <summary>
    /// The constructed attributes of <c>CN=NTDS Quotas</c> under a naming context, when asked for by name (MS-ADTS
    /// 3.1.1.3.4.1.19): <c>msDS-QuotaUsed</c>, the objects that a SID owns (the user's, or the one of
    /// <c>LDAP_SERVER_QUOTA_CONTROL_OID</c>), and <c>msDS-QuotaEffective</c>, -1 as without a quota.
    /// </summary>
    private void AddQuota(List<LdapMessage> responses, SearchRequest request, IReadOnlyList<Control> controls)
    {
        const string Used = "msDS-QuotaUsed";
        const string Effective = "msDS-QuotaEffective";
        var asksUsed = request.Attributes.Contains(Used, StringComparer.OrdinalIgnoreCase);
        var asksEffective = request.Attributes.Contains(Effective, StringComparer.OrdinalIgnoreCase);
        if (!asksUsed && !asksEffective)
        {
            return;
        }

        _server.Access(directory =>
        {
            var quotas = NamingContexts(directory).Select(context => $"cn=ntds quotas,{context}").ToHashSet();
            var sid = FindOrNull<Quota>(controls)?.QuerySid
                ?? (_user is null ? null : directory[_user]?.Attribute("objectSid")?.FirstValue);
            for (var i = 0; i < responses.Count; i++)
            {
                if (responses[i].ProtocolOp is not SearchResultEntry entry
                    || DistinguishedName.Normalize(entry.ObjectName) is not { } key
                    || !quotas.Contains(key))
                {
                    continue;
                }

                List<PartialAttribute> attributes = [.. entry.Attributes];
                if (asksEffective)
                {
                    attributes.Add(new PartialAttribute(Effective, "-1"));
                }

                if (asksUsed)
                {
                    attributes.Add(new PartialAttribute(Used, $"{(sid is null ? 0 : directory.CountOwnedBy(sid))}"));
                }

                responses[i] = responses[i] with { ProtocolOp = entry with { Attributes = attributes } };
            }
        });
    }

    private static void AddControl<T>(List<LdapMessage> responses, int index, T value)
        where T : class, IControlValue<T> =>
        responses[index] = responses[index] with
        {
            Controls = [.. responses[index].Controls, Control.Create(value)],
        };

    /// <summary>The entries in a search's scope: what a domain controller visits without an index.</summary>
    private static int CountScope(LdapDirectory directory, SearchRequest request)
    {
        if (DistinguishedName.Normalize(request.BaseObject) is not { } key)
        {
            return 0;
        }

        return key.Length == 0 && request.Scope == SearchScope.BaseObject
            ? 1
            : directory.Subtree(key).Count(entry => IsInScope(entry.Key, key, request.Scope));
    }
}
