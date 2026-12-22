using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi;

/// <summary>
/// Backs up and restores the CIM database of a server ([MS-WMI] 3.1.4.10, 3.1.4.11), for its administrators. The members fail
/// like those of <see cref="WmiClient"/>; a large database needs a longer <see cref="WmiClientOptions.RequestTimeout"/>.
/// </summary>
public sealed class WmiBackupRestore : IAsyncDisposable
{
    private readonly WmiConnection _connection;
    private readonly ComObject _object;

    private WmiBackupRestore(WmiConnection connection, ComObject target)
    {
        _connection = connection;
        _object = target;
    }

    /// <summary>Whether the server has <see cref="PauseAsync"/> and <see cref="ResumeAsync"/>.</summary>
    public bool CanPause => _object.Iid == WmiId.IidWbemBackupRestoreEx;

    /// <summary>
    /// Connects and authenticates. The options that are about a namespace are not used. It fails like
    /// <see cref="WmiClient.ConnectAsync"/>.
    /// </summary>
    public static async Task<WmiBackupRestore> ConnectAsync(
        WmiClientOptions options, CancellationToken cancellationToken = default)
    {
        var connection = new WmiConnection(options);
        try
        {
            return new WmiBackupRestore(
                connection, await connection.LoginAsync(ActivateAsync, cancellationToken).ConfigureAwait(false));
        }
        catch
        {
            await connection.DisposeAsync().ConfigureAwait(false);
            throw;
        }
    }

    private static async Task<ComObject> ActivateAsync(DcomClient dcom, CancellationToken cancellationToken)
    {
        var target = await dcom
            .ActivateAsync(WmiId.ClsidWbemBackupRestore, WmiId.IidWbemBackupRestore, cancellationToken)
            .ConfigureAwait(false);
        ComObject extended;
        try
        {
            extended = await target.QueryInterfaceAsync(WmiId.IidWbemBackupRestoreEx, cancellationToken)
                .ConfigureAwait(false);
        }
        catch (RpcException e) when (e.Error != RpcError.ConnectionClosed)
        {
            return target;
        }

        await WmiConnection.ReleaseAsync(target).ConfigureAwait(false);
        return extended;
    }

    /// <summary>Writes the database to <paramref name="file"/>, a path on the server.</summary>
    public Task BackupAsync(string file, CancellationToken cancellationToken = default) =>
        _connection.CallAsync(_object, BackupRestoreOperation.Backup(file), cancellationToken);

    /// <summary>
    /// Replaces the database from <paramref name="file"/>, a path on the server. The server disconnects its clients first.
    /// </summary>
    public Task RestoreAsync(string file, CancellationToken cancellationToken = default) =>
        _connection.CallAsync(_object, BackupRestoreOperation.Restore(file), cancellationToken);

    /// <summary>Blocks the calls of the other clients until <see cref="ResumeAsync"/>.</summary>
    /// <exception cref="WmiException">
    /// <see cref="WbemStatus.NotSupported"/>: the server cannot, see <see cref="CanPause"/>.
    /// </exception>
    public Task PauseAsync(CancellationToken cancellationToken = default) =>
        ExtendedAsync(BackupRestoreOperation.Pause(), cancellationToken);

    /// <summary>Ends <see cref="PauseAsync"/>.</summary>
    public Task ResumeAsync(CancellationToken cancellationToken = default) =>
        ExtendedAsync(BackupRestoreOperation.Resume(), cancellationToken);

    private Task ExtendedAsync(WmiOperation<WbemStatus> operation, CancellationToken cancellationToken) => CanPause
        ? _connection.CallAsync(_object, operation, cancellationToken)
        : Task.FromException(new WmiException(operation.Name, WbemStatus.NotSupported));

    public async ValueTask DisposeAsync()
    {
        await WmiConnection.ReleaseAsync(_object).ConfigureAwait(false);
        await _connection.DisposeAsync().ConfigureAwait(false);
    }
}
