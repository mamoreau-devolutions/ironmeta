using System.Diagnostics;
using Devolutions.IronSmb.Connector;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb;

/// <summary>A target to try.</summary>
/// <param name="Unc">Its path.</param>
/// <param name="Prefix">The cache entry it comes from; null when it comes from none.</param>
/// <param name="Index">Its index in the entry.</param>
internal sealed record ReferralCandidate(UncPath Unc, string? Prefix = null, int Index = 0);

/// <summary>The targets of a referral response, name list referrals left out.</summary>
/// <param name="Targets"><c>server\share[\path]</c> of each target, in the order of the referral.</param>
/// <param name="Sets">
/// The target set of each target ([MS-DFSC] 2.2.5.4: <c>TargetSetBoundary</c>), 0 for the first; all 0 before V4.
/// </param>
/// <param name="TimeToLive">How long they are good for.</param>
/// <param name="Failback">On refresh, the hint goes back to the first target set.</param>
internal sealed record Referred(
    IReadOnlyList<string> Targets, IReadOnlyList<int> Sets, TimeSpan TimeToLive, bool Failback)
{
    /// <summary>Null when the response has no target.</summary>
    public static Referred? Of(DfsReferralResponse response)
    {
        var targets = new List<string>();
        var sets = new List<int>();
        var set = 0;
        foreach (var referral in response.Referrals)
        {
            var target = referral.NetworkAddress.Trim('\\');
            if ((referral.Flags & ReferralEntryFlags.NameListReferral) != 0 || target.Length == 0)
            {
                continue;
            }

            if ((referral.Flags & ReferralEntryFlags.TargetSetBoundary) != 0 && targets.Count != 0)
            {
                set++;
            }

            targets.Add(target);
            sets.Add(set);
        }

        return targets.Count == 0
            ? null
            : new Referred(
                targets,
                sets,
                TimeSpan.FromSeconds(response.Referrals[0].TimeToLive),
                (response.HeaderFlags & ReferralHeaderFlags.TargetFailback) != 0);
    }

    /// <summary>
    /// Whether the target sets are the same, whatever the order in each: such referrals are equivalent
    /// ([MS-DFSC] 3.1.5.4.3).
    /// </summary>
    public bool IsEquivalentTo(Referred other) =>
        Grouped().SequenceEqual(other.Grouped(), EqualityComparer<(int, string)>.Default);

    private IEnumerable<(int Set, string Target)> Grouped() => Targets
        .Select((target, i) => (Set: Sets[i], Target: target.ToUpperInvariant()))
        .OrderBy(t => t.Set)
        .ThenBy(t => t.Target, StringComparer.Ordinal);
}

/// <summary>
/// ReferralCache ([MS-DFSC] 3.1.1): the targets of each DFS path prefix (<c>\server\share\link</c>) referred so far,
/// kept for their time to live.
/// </summary>
internal sealed class ReferralCache(TimeProvider time)
{
    private readonly object _lock = new();
    private readonly Dictionary<string, Entry> _entries = new(StringComparer.OrdinalIgnoreCase);

    /// <summary>
    /// Keeps the targets of <paramref name="prefix"/>, and gives those of <paramref name="request"/>, a path under it.
    /// An entry that is there already is refreshed ([MS-DFSC] 3.1.5.4.3): its targets and hint stay when the referral
    /// is equivalent, the hint follows its target otherwise, and with <see cref="Referred.Failback"/> it goes back to
    /// the first target set.
    /// </summary>
    public IReadOnlyList<ReferralCandidate> Remember(string prefix, Referred referred, string request)
    {
        prefix = prefix.TrimEnd('\\');

        // [MS-DFSC] 2.2.4: PathConsumed is what the server resolved of the path. Less than a share would be for the paths
        // of others too.
        if (prefix.Split('\\', StringSplitOptions.RemoveEmptyEntries).Length < 2)
        {
            throw new SmbProtocolException("a DFS referral for less than a share");
        }

        lock (_lock)
        {
            var hint = 0;
            if (_entries.TryGetValue(prefix, out var old))
            {
                if (old.Referred.IsEquivalentTo(referred))
                {
                    hint = old.Hint;
                    referred = referred with { Targets = old.Referred.Targets, Sets = old.Referred.Sets };
                }
                else
                {
                    var hinted = old.Referred.Targets[old.Hint];
                    hint = Math.Max(0, referred.Targets.ToList().FindIndex(
                        t => t.Equals(hinted, StringComparison.OrdinalIgnoreCase)));
                }

                if (referred.Failback && referred.Sets[hint] != 0)
                {
                    hint = 0;
                }
            }

            var entry = new Entry(prefix, referred, time.GetTimestamp()) { Hint = hint };
            _entries[prefix] = entry;
            return entry.Candidates(request);
        }
    }

    /// <summary>
    /// The targets of the longest cached prefix of <paramref name="request"/>, the one that worked last first, each
    /// with the rest of the path; null when no live entry covers it.
    /// </summary>
    public IReadOnlyList<ReferralCandidate>? Find(string request)
    {
        lock (_lock)
        {
            // Expired entries stay until a referral refreshes them, keeping their hint.
            for (var length = request.Length; length > 0; length = request.LastIndexOf('\\', length - 1))
            {
                if (_entries.TryGetValue(request[..length], out var entry)
                    && time.GetElapsedTime(entry.Since) < entry.Referred.TimeToLive)
                {
                    return entry.Candidates(request);
                }
            }

            return null;
        }
    }

    /// <summary>TargetHint ([MS-DFSC] 3.1.5.1): the target that worked, to try first next time.</summary>
    public void SetHint(ReferralCandidate candidate)
    {
        lock (_lock)
        {
            if (candidate.Prefix is { } prefix
                && _entries.TryGetValue(prefix, out var entry)
                && candidate.Index < entry.Referred.Targets.Count)
            {
                entry.Hint = candidate.Index;
            }
        }
    }

    public void Clear()
    {
        lock (_lock)
        {
            _entries.Clear();
        }
    }

    private sealed record Entry(string Prefix, Referred Referred, long Since)
    {
        public int Hint { get; set; }

        public IReadOnlyList<ReferralCandidate> Candidates(string request)
        {
            Debug.Assert(request.StartsWith(Prefix, StringComparison.OrdinalIgnoreCase), "of another prefix");
            var remaining = request[Prefix.Length..];
            var targets = Referred.Targets;
            var candidates = new List<ReferralCandidate>(targets.Count);
            for (var i = 0; i < targets.Count; i++)
            {
                var index = (Hint + i) % targets.Count;

                // One that is not a path is passed over, as those that do not answer.
                if (UncPath.TryParse($@"\\{targets[index]}{remaining}", out var unc))
                {
                    candidates.Add(new ReferralCandidate(unc, Prefix, index));
                }
            }

            return candidates.Count != 0
                ? candidates
                : throw new SmbProtocolException("a DFS referral to targets that are not paths");
        }
    }
}
