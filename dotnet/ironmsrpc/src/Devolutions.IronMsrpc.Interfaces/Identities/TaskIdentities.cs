using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.TaskScheduler;

namespace Devolutions.IronMsrpc.Interfaces.Identities;

/// <summary>The scheduled tasks of a machine, hidden ones too. Their passwords need packet privacy.</summary>
/// <param name="client">The task scheduler.</param>
public sealed class TaskIdentities(TaskSchedulerClient client) : IIdentitySource
{
    private readonly TaskSchedulerClient _client = client ?? throw new ArgumentNullException(nameof(client));

    public string Kind => "task";

    /// <summary>The tasks that run as an account: not those of a group.</summary>
    public async Task<IdentityList> GetIdentitiesAsync(CancellationToken cancellationToken = default)
    {
        var (paths, refused) = await _client
            .GetAllTaskPathsAsync(includeHidden: true, cancellationToken: cancellationToken).ConfigureAwait(false);
        var identities = new List<Identity>();
        var failures = refused.Select(f => new IdentityFailure(Kind, f.Path, f.Error)).ToList();
        foreach (var path in paths)
        {
            try
            {
                var xml = await _client.GetTaskXmlAsync(path, cancellationToken).ConfigureAwait(false);
                if (ReadPrincipal(xml) is { } principal)
                {
                    // The password of a managed service account is not the task's.
                    var hasPassword = principal.LogonType is not null && !principal.Account.EndsWith('$');
                    var name = path[(path.LastIndexOf('\\') + 1)..];
                    identities.Add(new Identity(Kind, path, name, principal.Account, hasPassword));
                }
            }
            catch (Exception e) when (
                e is RpcException { Error: RpcError.Status or RpcError.Fault } or WireFormatException)
            {
                failures.Add(new IdentityFailure(Kind, path, e));
            }
        }

        return new IdentityList(identities, failures);
    }

    /// <summary>
    /// Registers the task again with its own definition, which starts nothing. The task scheduler checks the password.
    /// </summary>
    public async Task SetPasswordAsync(
        Identity identity, Account account, string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(password);
        var xml = await _client.GetTaskXmlAsync(identity.Place, cancellationToken).ConfigureAwait(false);
        if (ReadPrincipal(xml) is not ({ } written, { } logonType)
            || !string.Equals(written, identity.Account, StringComparison.OrdinalIgnoreCase))
        {
            throw AccountUse.ChangedMeanwhile();
        }

        // The definition may have a SID, which is no name to log on with.
        await _client.RegisterTaskAsync(
                identity.Place,
                xml,
                account.LogonName,
                password,
                TaskRegisterFlags.Update
                    | TaskRegisterFlags.DoNotAddPrincipalAce
                    | TaskRegisterFlags.IgnoreRegistrationTriggers,
                logonType,
                cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// The account of a task, and how to register it if the machine keeps the password; null for a task of a group.
    /// </summary>
    private static (string Account, TaskLogonType? LogonType)? ReadPrincipal(string xml)
    {
        var principal = TaskDefinition.Parse(xml).Principals.FirstOrDefault(p => p.UserId is not null);
        return principal?.UserId is not { } account
            ? null
            : (account, principal.LogonType switch
            {
                TaskPrincipalLogonType.Password => TaskLogonType.Password,
                TaskPrincipalLogonType.InteractiveTokenOrPassword => TaskLogonType.InteractiveTokenOrPassword,
                _ => null,
            });
    }
}
