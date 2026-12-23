using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;

namespace Devolutions.IronMsrpc.Interfaces.Printing;

/// <summary>
/// The print spooler of a server, on a connection bound to <see cref="PrintSystem.Interface"/>:
/// <code>
/// var client = new PrintClient(rpc);
/// foreach (var printer in await client.GetPrintersAsync())
/// {
///     Console.WriteLine($"{printer.Name} on {printer.PortName}: {printer.Status}, {printer.JobCount} jobs");
/// }
/// </code>
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class PrintClient(RpcClient rpc)
{
    /// <summary>The largest buffer that a server may ask for: the request carries one of that size.</summary>
    internal const uint MaxBuffer = 64 * 1024 * 1024;

    /// <summary>
    /// How many buffers a query tries. The size needed may grow between two calls, but a server could ask for a little
    /// more each time.
    /// </summary>
    internal const int MaxAttempts = 8;

    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>The printers, with their driver, port, share, status and number of jobs.</summary>
    /// <param name="which">Those of the server by default.</param>
    /// <param name="name">What <see cref="PrinterEnumeration.Name"/> selects, such as <c>\\server</c>.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<IReadOnlyList<PrinterInfo>> GetPrintersAsync(
        PrinterEnumeration which = PrinterEnumeration.Local,
        string? name = null,
        CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetPrintersAsync(which, name, 2, cancellationToken).ConfigureAwait(false);
        return PrinterInfo.DecodeAll(buffer, count);
    }

    /// <summary>
    /// The names, descriptions and comments of the printers, with the parameters of
    /// <see cref="GetPrintersAsync(PrinterEnumeration, string?, CancellationToken)"/>.
    /// </summary>
    public async Task<IReadOnlyList<PrinterSummary>> GetPrinterSummariesAsync(
        PrinterEnumeration which = PrinterEnumeration.Local,
        string? name = null,
        CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetPrintersAsync(which, name, 1, cancellationToken).ConfigureAwait(false);
        return PrinterSummary.DecodeAll(buffer, count);
    }

    /// <summary>
    /// The buffer of <c>RpcEnumPrinters</c> at any level (MS-RPRN 2.2.2.9), and its number of structures.
    /// </summary>
    public Task<(byte[] Buffer, uint Count)> GetPrintersAsync(
        PrinterEnumeration which, string? name, uint level, CancellationToken cancellationToken = default) =>
        Rpc.EnumerateAsync(
            PrintSystem.EnumPrinters,
            (buffer, size) => ((uint)which, name, level, buffer, size),
            cancellationToken);

    /// <summary>The drivers installed.</summary>
    /// <param name="environment">
    /// The systems they are for, such as <see cref="PrintSystem.EnvironmentX64"/>; that of the server if null. Windows
    /// takes <c>All</c> for the drivers of every environment.
    /// </param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<IReadOnlyList<PrinterDriver>> GetDriversAsync(
        string? environment = null, CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetDriversAsync(environment, 2, cancellationToken).ConfigureAwait(false);
        return PrinterDriver.DecodeAll(buffer, count);
    }

    /// <summary>
    /// The drivers installed, with their versions, dates and publishers, with the parameters of
    /// <see cref="GetDriversAsync(string?, CancellationToken)"/>.
    /// </summary>
    public async Task<IReadOnlyList<PrinterDriverDetails>> GetDriverDetailsAsync(
        string? environment = null, CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetDriversAsync(environment, 6, cancellationToken).ConfigureAwait(false);
        return PrinterDriverDetails.DecodeAll(buffer, count);
    }

    /// <summary>The names of the ports.</summary>
    public async Task<IReadOnlyList<string>> GetPortsAsync(CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetPortsAsync(1, cancellationToken).ConfigureAwait(false);
        return PrintSystem.DecodePorts(buffer, count);
    }

    /// <summary>The ports, with their monitors and descriptions.</summary>
    public async Task<IReadOnlyList<PrinterPort>> GetPortDetailsAsync(CancellationToken cancellationToken = default)
    {
        var (buffer, count) = await GetPortsAsync(2, cancellationToken).ConfigureAwait(false);
        return PrinterPort.DecodeAll(buffer, count);
    }

    /// <summary>Opens a printer, or the print server itself.</summary>
    /// <param name="printerName">
    /// <see cref="PrinterInfo.Name"/> or <c>\\server\printer</c>; null or <c>\\server</c> for the print server.
    /// </param>
    /// <param name="access">
    /// The access asked for: <see cref="PrintAccess.ServerEnumerate"/> is one for the print server.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<RemotePrinter> OpenPrinterAsync(
        string? printerName, PrintAccess access = PrintAccess.PrinterUse, CancellationToken cancellationToken = default)
    {
        var (handle, error) = await Rpc.CallAsync(
            PrintSystem.OpenPrinter,
            (printerName, null, new DeviceModeContainer(), (uint)access),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(PrintSystem.OpenPrinter.Name, error);
        return new RemotePrinter(Rpc, handle);
    }

    private Task<(byte[] Buffer, uint Count)> GetDriversAsync(
        string? environment, uint level, CancellationToken cancellationToken) =>
        Rpc.EnumerateAsync(
            PrintSystem.EnumPrinterDrivers,
            (buffer, size) => (null, environment, level, buffer, size),
            cancellationToken);

    private Task<(byte[] Buffer, uint Count)> GetPortsAsync(uint level, CancellationToken cancellationToken) =>
        Rpc.EnumerateAsync(
            PrintSystem.EnumPorts, (buffer, size) => (null, level, buffer, size), cancellationToken);
}

/// <summary>
/// An open printer: see <see cref="PrintClient.OpenPrinterAsync"/>. Disposing it closes the handle; the server also
/// closes those of a connection that ends.
/// </summary>
public sealed class RemotePrinter : IAsyncDisposable
{
    private readonly ContextHandle _handle;
    private int _isDisposed;

    internal RemotePrinter(RpcClient rpc, ContextHandle handle) => (Rpc, _handle) = (rpc, handle);

    public RpcClient Rpc { get; }

    /// <summary>The context handle, for the operations of <see cref="PrintSystem"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>The driver, port, share, status and number of jobs.</summary>
    public async Task<PrinterInfo> GetInfoAsync(CancellationToken cancellationToken = default) =>
        PrinterInfo.DecodeAll(await GetInfoAsync(2, cancellationToken).ConfigureAwait(false), 1)[0];

    /// <summary>The buffer of <c>RpcGetPrinter</c> at any level (MS-RPRN 2.2.2.9).</summary>
    public Task<byte[]> GetInfoAsync(uint level, CancellationToken cancellationToken = default) =>
        Rpc.QueryAsync(
            PrintSystem.GetPrinter, (buffer, size) => (Handle, level, buffer, size), cancellationToken);

    /// <summary>The jobs in the queue.</summary>
    /// <param name="first">The position of the first one to return, from 0.</param>
    /// <param name="count">The most jobs to return: all of them by default.</param>
    /// <param name="cancellationToken">Cancels the calls.</param>
    public async Task<IReadOnlyList<PrintJob>> GetJobsAsync(
        uint first = 0, uint count = uint.MaxValue, CancellationToken cancellationToken = default)
    {
        var (buffer, returned) = await GetJobsAsync(first, count, 1, cancellationToken).ConfigureAwait(false);
        return PrintJob.DecodeAll(buffer, returned);
    }

    /// <summary>
    /// The jobs in the queue, with their sizes and how they are printed, with the parameters of
    /// <see cref="GetJobsAsync(uint, uint, CancellationToken)"/>.
    /// </summary>
    public async Task<IReadOnlyList<PrintJobDetails>> GetJobDetailsAsync(
        uint first = 0, uint count = uint.MaxValue, CancellationToken cancellationToken = default)
    {
        var (buffer, returned) = await GetJobsAsync(first, count, PrintJobDetails.Level, cancellationToken)
            .ConfigureAwait(false);
        return PrintJobDetails.DecodeAll(buffer, returned);
    }

    /// <summary>
    /// One job. It fails with <see cref="PrintError.InvalidParameter"/> when the job is no longer in the queue.
    /// </summary>
    public async Task<PrintJobDetails> GetJobAsync(uint jobId, CancellationToken cancellationToken = default)
    {
        var buffer = await Rpc.QueryAsync(
            PrintSystem.GetJob,
            (buffer, size) => (Handle, jobId, PrintJobDetails.Level, buffer, size),
            cancellationToken).ConfigureAwait(false);
        return PrintJobDetails.DecodeAll(buffer, 1)[0];
    }

    /// <summary>
    /// Pauses, resumes, deletes or restarts a job. Users may do it with their own jobs; with those of others, only who
    /// manages the documents of the printer.
    /// </summary>
    public async Task ControlJobAsync(
        uint jobId, PrintJobCommand command, CancellationToken cancellationToken = default)
    {
        var request = new SetJobRequest { Printer = Handle, JobId = jobId, Command = command };
        var error = await Rpc.CallAsync(PrintSystem.SetJob, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(PrintSystem.SetJob.Name, error);
    }

    /// <summary>
    /// Pauses or resumes the printer, or deletes all its jobs. It takes <see cref="PrintAccess.PrinterAdminister"/>.
    /// </summary>
    public async Task ControlAsync(PrinterCommand command, CancellationToken cancellationToken = default)
    {
        var request = new SetPrinterRequest { Printer = Handle, Command = command };
        var error = await Rpc.CallAsync(PrintSystem.SetPrinter, request, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(PrintSystem.SetPrinter.Name, error);
    }

    /// <summary>
    /// Starts a document, and returns the ID of its job. It takes <see cref="PrintAccess.PrinterUse"/>. A printer with
    /// a version 4 driver or a port that asks for a file refuses it, with <see cref="PrintError.NotSupported"/>.
    /// </summary>
    public async Task<uint> StartDocumentAsync(PrintDocument document, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(document);
        var (jobId, error) = await Rpc.CallAsync(
            PrintSystem.StartDocument,
            (Handle, new DocumentInfo.Container(new DocumentInfo.Level1(document))),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(PrintSystem.StartDocument.Name, error);
        return jobId;
    }

    /// <summary>Deletes the job that <see cref="StartDocumentAsync"/> started on this handle.</summary>
    public async Task AbortDocumentAsync(CancellationToken cancellationToken = default)
    {
        var error = await Rpc.CallAsync(PrintSystem.AbortPrinter, Handle, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(PrintSystem.AbortPrinter.Name, error);
    }

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(PrintSystem.ClosePrinter, _handle).ConfigureAwait(false);
        }
    }

    private Task<(byte[] Buffer, uint Count)> GetJobsAsync(
        uint first, uint count, uint level, CancellationToken cancellationToken) =>
        Rpc.EnumerateAsync(
            PrintSystem.EnumJobs,
            (buffer, size) => (Handle, first, count, level, buffer, size),
            cancellationToken);
}

/// <summary>The buffers of the queries: a first call without one asks for the size.</summary>
internal static class PrintBuffers
{
    /// <summary>The buffer of a request; null without a size.</summary>
    public static byte[]? Create(uint size) => size == 0 ? null : new byte[size];

    /// <summary>Whether to call again, with a larger buffer. Throws if the call failed otherwise.</summary>
    public static bool Grow(string operation, uint error, uint needed, int attempt, ref uint size)
    {
        if (error == PrintError.InsufficientBuffer && needed > size && attempt < PrintClient.MaxAttempts)
        {
            size = needed <= PrintClient.MaxBuffer
                ? needed
                : throw new WireFormatException($"{operation} asks for a buffer of {needed} bytes");
            return true;
        }

        RpcException.ThrowIfFailed(operation, error);
        return false;
    }

    /// <summary>The buffer of a query for one structure.</summary>
    public static async Task<byte[]> QueryAsync<TRequest>(
        this RpcClient rpc,
        RpcOperation<TRequest, (byte[]? Buffer, uint Needed, uint Error)> operation,
        Func<byte[]?, uint, TRequest> request,
        CancellationToken cancellationToken)
    {
        var size = 0u;
        for (var attempt = 1; ; attempt++)
        {
            var (buffer, needed, error) = await rpc
                .CallAsync(operation, request(Create(size), size), cancellationToken).ConfigureAwait(false);
            if (!Grow(operation.Name, error, needed, attempt, ref size))
            {
                return buffer ?? [];
            }
        }
    }

    public static async Task<(byte[] Buffer, uint Count)> EnumerateAsync<TRequest>(
        this RpcClient rpc,
        RpcOperation<TRequest, (byte[]? Buffer, uint Needed, uint Count, uint Error)> operation,
        Func<byte[]?, uint, TRequest> request,
        CancellationToken cancellationToken)
    {
        var size = 0u;
        for (var attempt = 1; ; attempt++)
        {
            var (buffer, needed, count, error) = await rpc
                .CallAsync(operation, request(Create(size), size), cancellationToken).ConfigureAwait(false);
            if (!Grow(operation.Name, error, needed, attempt, ref size))
            {
                return (buffer ?? [], count);
            }
        }
    }
}
