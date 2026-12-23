using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Printing;

namespace Devolutions.IronMsrpc.Tests.Live;

/// <summary>
/// Over TCP, on a server whose spooler listens. They read; the one that starts a document does it only on the printer
/// of the Rust test, <c>ironmsrpc-test</c>, pauses and resumes that document only, and aborts it.
/// </summary>
public class PrintingLiveTests
{
    private const string TestPrinter = "ironmsrpc-test";

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm)]
    [InlineData(SecurityPackage.Kerberos)]
    public async Task ReadsPrinters(SecurityPackage package)
    {
        await using var rpc = await ConnectAsync(package);
        var client = new PrintClient(rpc);
        var summaries = await client.GetPrinterSummariesAsync();
        var printers = await client.GetPrintersAsync();
        Assert.Equal(summaries.Select(p => p.Name), printers.Select(p => p.Name));

        var drivers = await client.GetDriversAsync();
        var ports = await client.GetPortsAsync();
        Assert.All(drivers, d => Assert.NotNull(d.Environment));
        Assert.All(drivers, d => Assert.NotNull(d.DriverPath));
        var details = await client.GetDriverDetailsAsync();
        Assert.Equal(drivers.Select(d => (d.Name, d.Version)), details.Select(d => (d.Name, d.Version)));
        Assert.Contains(details, d => d.Date is not null && d.DriverVersion.Major > 0 && d.Provider is not null);
        var portDetails = await client.GetPortDetailsAsync();
        Assert.Equal(ports, portDetails.Select(p => p.Name));
        Assert.Contains(portDetails, p => p.MonitorName is not null);
        foreach (var printer in printers)
        {
            Assert.Contains(drivers, d => d.Name == printer.DriverName);
            Assert.Contains(printer.PortName, ports);
            await using var opened = await client.OpenPrinterAsync(printer.Name);
            var info = await opened.GetInfoAsync();
            Assert.Equal((printer.Name, printer.DriverName), (info.Name, info.DriverName));
            Assert.All(await opened.GetJobsAsync(), j => Assert.NotNull(j.Submitted));
        }

        await using var server = await client.OpenPrinterAsync(null, PrintAccess.ServerEnumerate);
        var error = await Assert.ThrowsAsync<RpcException>(
            () => client.OpenPrinterAsync($"no-such-printer-{Guid.NewGuid():N}"));
        Assert.Equal(PrintError.InvalidPrinterName, error.Status);
    }

    /// <summary>A document started, found among the jobs, then aborted: nothing is printed.</summary>
    [SkippableFact]
    public async Task StartsAndAbortsADocument()
    {
        await using var rpc = await ConnectAsync(SecurityPackage.Ntlm);
        var client = new PrintClient(rpc);
        var printers = await client.GetPrintersAsync();
        Skip.IfNot(printers.Any(p => p.Name == TestPrinter), $"the server has no printer {TestPrinter}");

        var printer = await client.OpenPrinterAsync(TestPrinter);
        var name = $"ironmsrpc-test-{Guid.NewGuid():N}";
        var id = await printer.StartDocumentAsync(new PrintDocument { Name = name });
        try
        {
            var job = Assert.Single(await printer.GetJobsAsync(), j => j.Id == id);
            Assert.Equal((name, TestPrinter), (job.DocumentName, job.PrinterName));
            Assert.InRange(job.Submitted!.Value, DateTime.UtcNow.AddHours(-1), DateTime.UtcNow.AddHours(1));

            // The same job at level 4, alone and in the list, then paused and resumed.
            var details = await printer.GetJobAsync(id);
            Assert.Equal((id, name, job.Submitted), (details.Id, details.DocumentName, details.Submitted));
            Assert.Single(await printer.GetJobDetailsAsync(), j => j.Id == id && j.DocumentName == name);
            await printer.ControlJobAsync(id, PrintJobCommand.Pause);
            Assert.True((await printer.GetJobAsync(id)).Status.HasFlag(PrintJobStatus.Paused));
            await printer.ControlJobAsync(id, PrintJobCommand.Resume);
            Assert.False((await printer.GetJobAsync(id)).Status.HasFlag(PrintJobStatus.Paused));
        }
        finally
        {
            await printer.AbortDocumentAsync();
            await printer.DisposeAsync();
        }

        // The spooler marks the job as deleting, then removes it on its own time.
        await using var queue = await client.OpenPrinterAsync(TestPrinter);
        PrintJob? left = null;
        for (var i = 0; i < 20; i++)
        {
            left = (await queue.GetJobsAsync()).FirstOrDefault(j => j.Id == id && j.DocumentName == name);
            if (left is null)
            {
                return;
            }

            await Task.Delay(500);
        }

        Assert.Fail($"job {id} ({name}) is still in the queue, {left!.Status}: remove it");
    }

    private static async Task<RpcClient> ConnectAsync(SecurityPackage package)
    {
        var (host, options) = (LiveServer.Host, LiveServer.OptionsFor(package));
        try
        {
            return await RpcConnection.ConnectAsync(host, PrintSystem.Interface, options);
        }
        catch (RpcException e) when (e.Error == RpcError.EndpointNotFound)
        {
            Skip.If(true, "the server has no TCP endpoint for the print spooler");
            throw;
        }
    }
}
