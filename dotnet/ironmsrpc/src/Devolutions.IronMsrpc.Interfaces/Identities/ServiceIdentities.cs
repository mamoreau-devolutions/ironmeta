using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Services;

namespace Devolutions.IronMsrpc.Interfaces.Identities;

/// <summary>
/// The services of a machine. Their passwords need a connection as <see cref="RemoteService.ChangeConfigurationAsync"/>
/// does.
/// </summary>
/// <param name="client">The service control manager.</param>
public sealed class ServiceIdentities(ServiceControlClient client) : IIdentitySource
{
    private readonly ServiceControlClient _client = client ?? throw new ArgumentNullException(nameof(client));

    public string Kind => "service";

    public async Task<IdentityList> GetIdentitiesAsync(CancellationToken cancellationToken = default)
    {
        var identities = new List<Identity>();
        var failures = new List<IdentityFailure>();
        await using var manager = await _client.OpenManagerAsync(cancellationToken: cancellationToken)
            .ConfigureAwait(false);
        foreach (var entry in await manager.GetServicesAsync(cancellationToken: cancellationToken)
                     .ConfigureAwait(false))
        {
            try
            {
                await using var service = await manager
                    .OpenServiceAsync(entry.ServiceName, ServiceAccess.QueryConfiguration, cancellationToken)
                    .ConfigureAwait(false);
                var configuration = await service.GetConfigurationAsync(cancellationToken).ConfigureAwait(false);
                var account = configuration.AccountName ?? "";
                identities.Add(new Identity(Kind, entry.ServiceName, entry.DisplayName, account, HasPassword(account)));
            }
            catch (RpcException e) when (e.Error is RpcError.Status or RpcError.Fault)
            {
                failures.Add(new IdentityFailure(Kind, entry.ServiceName, e));
            }
        }

        return new IdentityList(identities, failures);
    }

    /// <summary>
    /// The service control manager does not check the password: a wrong one fails the next start of the service.
    /// </summary>
    public async Task SetPasswordAsync(
        Identity identity, Account account, string password, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(identity);
        ArgumentNullException.ThrowIfNull(password);
        await using var manager = await _client
            .OpenManagerAsync(ServiceManagerAccess.Connect, cancellationToken).ConfigureAwait(false);
        await using var service = await manager
            .OpenServiceAsync(
                identity.Place,
                ServiceAccess.QueryConfiguration | ServiceAccess.ChangeConfiguration,
                cancellationToken)
            .ConfigureAwait(false);
        var configuration = await service.GetConfigurationAsync(cancellationToken).ConfigureAwait(false);
        if (!string.Equals(configuration.AccountName, identity.Account, StringComparison.OrdinalIgnoreCase))
        {
            throw AccountUse.ChangedMeanwhile();
        }

        await service.ChangeConfigurationAsync(
                new ServiceConfigurationChange { AccountName = configuration.AccountName, Password = password },
                cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>
    /// Whether a service that runs as <paramref name="account"/> has a password: not the accounts of the system, those of
    /// services, and the managed service accounts, whose names end with <c>$</c>.
    /// </summary>
    private static bool HasPassword(string account) => account.Length != 0
        && !account.EndsWith('$')
        && !account.Equals("LocalSystem", StringComparison.OrdinalIgnoreCase)
        && !account.Equals(@".\LocalSystem", StringComparison.OrdinalIgnoreCase)
        && !account.StartsWith(@"NT AUTHORITY\", StringComparison.OrdinalIgnoreCase)
        && !account.StartsWith(@"NT SERVICE\", StringComparison.OrdinalIgnoreCase);
}
