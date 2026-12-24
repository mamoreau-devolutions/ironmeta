using Devolutions.IronMsrpc.Interfaces.SecurityPolicy;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Identities;

/// <summary>Something on a machine that runs as an account.</summary>
/// <param name="Kind">The <see cref="IIdentitySource.Kind"/> of its source.</param>
/// <param name="Place">What names it in its source, such as the name of a service or the path of a task.</param>
/// <param name="DisplayName">For people.</param>
/// <param name="Account">The account as it is written there.</param>
/// <param name="HasPassword">Whether the machine keeps the password of the account for it.</param>
public sealed record Identity(string Kind, string Place, string DisplayName, string Account, bool HasPassword);

/// <summary>Something that could not be read or written.</summary>
/// <param name="Kind">The <see cref="IIdentitySource.Kind"/> of the source.</param>
/// <param name="Place">The <see cref="Identity.Place"/>; empty for the source as a whole.</param>
/// <param name="Error">Why.</param>
public sealed record IdentityFailure(string Kind, string Place, Exception Error);

/// <summary>What runs as an account, or everything that a source has.</summary>
/// <param name="Identities">What was found.</param>
/// <param name="Failures">What could not be read, and may run as the account too.</param>
public sealed record IdentityList(IReadOnlyList<Identity> Identities, IReadOnlyList<IdentityFailure> Failures);

/// <summary>
/// A part of a machine that runs things as accounts and keeps their passwords: <see cref="ServiceIdentities"/>,
/// <see cref="TaskIdentities"/>, and what others add.
/// </summary>
public interface IIdentitySource
{
    /// <summary>What it has, such as <c>service</c>. No two sources of a call have the same.</summary>
    string Kind { get; }

    /// <summary>
    /// Everything that it runs, as whatever account. What the server refuses to show is a failure in the result.
    /// </summary>
    Task<IdentityList> GetIdentitiesAsync(CancellationToken cancellationToken = default);

    /// <summary>
    /// Gives <paramref name="identity"/>, one of its own, the new password of <paramref name="account"/>. It fails when
    /// that runs as another account by now.
    /// </summary>
    Task SetPasswordAsync(
        Identity identity, Account account, string password, CancellationToken cancellationToken = default);

    /// <summary>
    /// Called once after the passwords, if there was one: for a source that keeps changes back until it is told.
    /// </summary>
    Task SaveAsync(CancellationToken cancellationToken = default) => Task.CompletedTask;
}

/// <summary>What became of the password of one identity.</summary>
public enum PasswordOutcome
{
    /// <summary>Of a dry run.</summary>
    WouldChange,

    /// <summary>The machine has the new password. What runs keeps on until it is started again.</summary>
    Changed,

    /// <summary>The machine keeps no password for it, and needs none.</summary>
    NoPassword,

    /// <summary>
    /// The source took the password, and then failed to save its changes: see <see cref="PasswordReport.Failures"/>.
    /// </summary>
    NotSaved,

    /// <summary>See <see cref="PasswordResult.Error"/>.</summary>
    Failed,
}

/// <summary>An identity, and what became of its password.</summary>
/// <param name="Identity">The identity.</param>
/// <param name="Outcome">What became of its password.</param>
/// <param name="Error">Why it failed; null unless it did.</param>
public sealed record PasswordResult(Identity Identity, PasswordOutcome Outcome, Exception? Error = null);

/// <summary>What <see cref="AccountUse.SetPasswordAsync"/> did.</summary>
/// <param name="Results">One for each identity, in their order.</param>
/// <param name="Failures">The sources that could not save their changes.</param>
public sealed record PasswordReport(IReadOnlyList<PasswordResult> Results, IReadOnlyList<IdentityFailure> Failures);

/// <summary>Where a machine uses an account, and the new password for all of it.</summary>
public static class AccountUse
{
    /// <summary>
    /// Everything in <paramref name="sources"/> that runs as <paramref name="account"/>. A source that fails is a failure
    /// in the result, next to what the others have; so is a lookup of names, whose kind is <c>account</c>.
    /// </summary>
    /// <param name="sources">Where to look.</param>
    /// <param name="account">The account.</param>
    /// <param name="policy">
    /// A connection to the same machine, for names that are no known spelling of an account with a SID: that finds user
    /// principal names that have nothing of the account's name, and tells an account of the machine from one of the domain
    /// with the same name.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public static async Task<IdentityList> FindAsync(
        IReadOnlyCollection<IIdentitySource> sources,
        Account account,
        LsaClient? policy = null,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(account);
        var identities = new List<Identity>();
        var failures = new List<IdentityFailure>();
        foreach (var source in sources)
        {
            try
            {
                var found = await source.GetIdentitiesAsync(cancellationToken).ConfigureAwait(false);
                identities.AddRange(found.Identities);
                failures.AddRange(found.Failures);
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                failures.Add(new IdentityFailure(source.Kind, "", e));
            }
        }

        // The names that are no known spelling, and are the account.
        var others = new HashSet<string>(StringComparer.OrdinalIgnoreCase);
        if (policy is not null && account.Sid is { } sid)
        {
            var names = identities
                .Select(identity => identity.Account)
                .Where(name => !account.Is(name) && WindowsTypes.ParseSid(name) is null)
                .Distinct(StringComparer.OrdinalIgnoreCase)
                .ToArray();
            try
            {
                IReadOnlyList<RpcSid?> sids = names.Length == 0
                    ? []
                    : await Account.FindSidsAsync(policy, names, cancellationToken).ConfigureAwait(false);
                var text = sid.ToString();
                others.UnionWith(names.Zip(sids).Where(pair => pair.Second?.ToString() == text).Select(p => p.First));
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                failures.Add(new IdentityFailure("account", "", e));
            }
        }

        return new IdentityList(
            [.. identities.Where(identity => account.Is(identity.Account) || others.Contains(identity.Account))],
            failures);
    }

    /// <summary>
    /// Gives the <paramref name="identities"/> of an account, from <see cref="FindAsync"/>, its new password. This does not
    /// change the password of the account itself: do that first, because the task scheduler checks it. A failure does not
    /// stop the others.
    /// </summary>
    /// <param name="sources">The sources of the identities.</param>
    /// <param name="identities">What gets the password.</param>
    /// <param name="account">The account.</param>
    /// <param name="password">Its new password.</param>
    /// <param name="isDryRun">Whether to say what it would do, and send nothing.</param>
    /// <param name="cancellationToken">
    /// Cancels the calls. What was changed by then stays so, and what a source keeps back is not saved.
    /// </param>
    public static async Task<PasswordReport> SetPasswordAsync(
        IReadOnlyCollection<IIdentitySource> sources,
        IReadOnlyCollection<Identity> identities,
        Account account,
        string password,
        bool isDryRun,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(sources);
        ArgumentNullException.ThrowIfNull(identities);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(password);
        var results = new List<PasswordResult>();
        foreach (var identity in identities)
        {
            results.Add(await SetAsync(identity).ConfigureAwait(false));
        }

        var failures = new List<IdentityFailure>();
        foreach (var source in sources)
        {
            if (!results.Any(IsChanged))
            {
                continue;
            }

            try
            {
                await source.SaveAsync(cancellationToken).ConfigureAwait(false);
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                failures.Add(new IdentityFailure(source.Kind, "", e));
                results = [.. results.Select(r => IsChanged(r) ? r with { Outcome = PasswordOutcome.NotSaved } : r)];
            }

            bool IsChanged(PasswordResult result) =>
                result.Outcome == PasswordOutcome.Changed && result.Identity.Kind == source.Kind;
        }

        return new PasswordReport(results, failures);

        async Task<PasswordResult> SetAsync(Identity identity)
        {
            if (!identity.HasPassword)
            {
                return new PasswordResult(identity, PasswordOutcome.NoPassword);
            }

            var source = sources.FirstOrDefault(source => source.Kind == identity.Kind);
            if (source is null)
            {
                return new PasswordResult(
                    identity,
                    PasswordOutcome.Failed,
                    new ArgumentException($"no source of the kind {identity.Kind}", nameof(sources)));
            }

            if (isDryRun)
            {
                return new PasswordResult(identity, PasswordOutcome.WouldChange);
            }

            try
            {
                await source.SetPasswordAsync(identity, account, password, cancellationToken).ConfigureAwait(false);
                return new PasswordResult(identity, PasswordOutcome.Changed);
            }
            catch (Exception e) when (!cancellationToken.IsCancellationRequested)
            {
                return new PasswordResult(identity, PasswordOutcome.Failed, e);
            }
        }
    }

    /// <summary>The error for something that uses another account than when it was listed.</summary>
    internal static InvalidOperationException ChangedMeanwhile() => new("it runs as another account by now");
}
