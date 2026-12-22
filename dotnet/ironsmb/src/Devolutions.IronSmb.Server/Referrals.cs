using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>The DFS referrals of the server ([MS-DFSC] 3.2.5.5).</summary>
internal static class Referrals
{
    private const ReferralHeaderFlags RootFlags =
        ReferralHeaderFlags.ReferralServers | ReferralHeaderFlags.StorageServers;

    /// <summary>
    /// A link referral, or a root referral to the share itself; null when <paramref name="path"/> is in no DFS root.
    /// </summary>
    public static DfsReferralResponse? OfShare(SmbServerOptions options, string[] path, ushort version)
    {
        if (path.Length < 2 || options.FindShare(path[1]) is not { IsDfs: true } share)
        {
            return null;
        }

        if (share.FindLink(path.AsSpan(2)) is not { } found)
        {
            return ForPath(
                Join(path.AsSpan(0, 2)),
                version,
                RootFlags,
                300,
                DfsReferral.ServerTypeRoot,
                [[$@"\{path[0]}\{share.Name}"]]);
        }

        var flags = ReferralHeaderFlags.StorageServers
            | (found.Link.TargetFailback ? ReferralHeaderFlags.TargetFailback : 0);
        return ForPath(
            Join(path.AsSpan(0, 2 + found.Depth)), version, flags, found.Link.TimeToLive, 0, found.Link.TargetSets);
    }

    /// <summary>
    /// Domain (3.2.5.5.1), DC (3.2.5.5.2) and domain root (3.2.5.5.3) referrals; null when the path is not about
    /// <paramref name="domain"/>.
    /// </summary>
    public static DfsReferralResponse? OfDomain(DfsDomain? domain, string[] path, ushort version)
    {
        if (domain is null || (path.Length != 0 && !domain.Is(path[0])))
        {
            return null;
        }

        if (path.Length == 0)
        {
            return new DfsReferralResponse
            {
                Referrals = [NameList(domain.NetBiosName, []), NameList(domain.Name, [])],
            };
        }

        if (path.Length == 1)
        {
            // The names of the controllers are in the form of the domain name of the request: NetBIOS or full.
            var full = path[0].Contains('.');
            return new DfsReferralResponse
            {
                Referrals =
                [
                    NameList(
                        path[0],
                        [.. domain.Controllers.Select(name => "\\" + (full ? name : name.Split('.')[0]))]),
                ],
            };
        }

        var targets = domain.Namespaces
            .FirstOrDefault(entry => entry.Key.Equals(path[1], StringComparison.OrdinalIgnoreCase)).Value
            ?? throw new StatusException(NtStatus.NotFound);
        return ForPath(
            Join(path.AsSpan(0, 2)),
            version,
            RootFlags,
            300,
            DfsReferral.ServerTypeRoot,
            [[.. targets.Select(target => "\\" + target.TrimStart('\\'))]]);
    }

    private static string Join(ReadOnlySpan<string> path) => "\\" + string.Join('\\', path.ToArray());

    private static DfsReferral NameList(string name, IReadOnlyList<string> expanded) => new()
    {
        Version = 3,
        Flags = ReferralEntryFlags.NameListReferral,
        TimeToLive = 600,
        DfsPath = "\\" + name,
        ExpandedNames = expanded,
    };

    private static DfsReferralResponse ForPath(
        string path,
        ushort version,
        ReferralHeaderFlags flags,
        uint timeToLive,
        ushort serverType,
        IReadOnlyList<IReadOnlyList<string>> targetSets) => new()
        {
            PathConsumed = (ushort)Math.Min(path.Length * 2, ushort.MaxValue - 1),
            HeaderFlags = flags,
            Referrals =
            [
                .. targetSets.SelectMany(set => set.Select((target, index) => new DfsReferral
                {
                    Version = version,
                    ServerType = serverType,

                    // The first target of each set ([MS-DFSC] 3.2.5.5.4), in V4 referrals.
                    Flags = version == 4 && index == 0 ? ReferralEntryFlags.TargetSetBoundary : 0,
                    TimeToLive = timeToLive,
                    DfsPath = path,
                    DfsAlternatePath = path,
                    NetworkAddress = target,
                })),
            ],
        };
}
