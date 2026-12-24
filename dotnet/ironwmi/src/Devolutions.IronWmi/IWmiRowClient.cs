using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>
/// The objects of a namespace over DCOM or WinRM, the same by both: what <see cref="WmiJobs"/>, <see cref="HyperVManager"/> and
/// <see cref="SmbShareManager"/> work with. <see cref="WmiClient"/> and <see cref="WinRmClient"/> are one, and <see cref="WmiQueryClient.InNamespace"/> gives
/// one.
/// </summary>
public interface IWmiRowClient
{
    /// <summary>The objects that a WQL query gives.</summary>
    IAsyncEnumerable<WmiRow> QueryRowsAsync(string wql, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.GetRowAsync"/>
    Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.InvokeRowAsync"/>
    Task<WmiRow> InvokeRowAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.ToCimXmlAsync(WmiRow, IReadOnlyList{ValueTuple{string, object}}, CancellationToken)"/>
    Task<string> ToCimXmlAsync(
        WmiRow row,
        IReadOnlyList<(string Name, object? Value)>? changes = null,
        CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.NewObjectAsync"/>
    Task<CimValue> NewObjectAsync(
        string className, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.CreateRowAsync"/>
    Task<string> CreateRowAsync(
        string className, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.UpdateRowAsync"/>
    Task UpdateRowAsync(
        string path, IReadOnlyList<(string Name, object? Value)> properties, CancellationToken cancellationToken = default);

    /// <inheritdoc cref="WmiClient.DeleteRowAsync"/>
    Task DeleteRowAsync(string path, CancellationToken cancellationToken = default);

    /// <summary>
    /// The events of a WQL event query, such as
    /// <c>SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process'</c>, as they come, until the
    /// caller stops. Over WinRM, one can come twice, and the client waits for them: another client has to make the other calls.
    /// </summary>
    IAsyncEnumerable<WmiRow> WatchRowsAsync(string wql, CancellationToken cancellationToken = default);
}

/// <summary>A client that also tells when the server answers a subscription without events.</summary>
internal interface IWmiEventBatches
{
    /// <summary>The events of each answer: none in the first one, which is that the subscription is there.</summary>
    IAsyncEnumerable<IReadOnlyList<WmiRow>> WatchBatchesAsync(string wql, CancellationToken cancellationToken);
}
