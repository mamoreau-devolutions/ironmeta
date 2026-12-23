using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Printing;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-rprn</c>: its unit tests, and its client against a spooler in memory.
/// </summary>
public class PrintingTests
{
    private const string Server = @"\\TESTSERVER";

    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]));
    private static readonly DateTime Submitted = new(2026, 12, 20, 23, 5, 9, 250, DateTimeKind.Utc);

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("EnumPrintersSize", PrintSystem.EnumPrinters, (2u, null, 1u, null, 0u));
        Check("EnumPrinters", PrintSystem.EnumPrinters, (8u, @"\\server", 2u, new byte[5], 5u));
        Check("EnumDriversSize", PrintSystem.EnumPrinterDrivers, (null, null, 2u, null, 0u));
        Check(
            "EnumDrivers", PrintSystem.EnumPrinterDrivers, (null, PrintSystem.EnvironmentX64, 2u, new byte[3], 3u));
        Check("EnumPortsSize", PrintSystem.EnumPorts, (null, 1u, null, 0u));
        Check("EnumPorts", PrintSystem.EnumPorts, (null, 1u, new byte[6], 6u));
        Check("Open", PrintSystem.OpenPrinter, (@"\\server\Office", null, new DeviceModeContainer(), 8u));
        Check("OpenServer", PrintSystem.OpenPrinter, (null, null, new DeviceModeContainer(), 2u));
        Check("Handle", PrintSystem.ClosePrinter, Handle);
        Check("Handle", PrintSystem.AbortPrinter, Handle);
        Check("GetPrinterSize", PrintSystem.GetPrinter, (Handle, 2u, null, 0u));
        Check("GetPrinter", PrintSystem.GetPrinter, (Handle, 2u, new byte[7], 7u));
        Check("EnumJobsSize", PrintSystem.EnumJobs, (Handle, 1u, 100u, 1u, null, 0u));
        Check("EnumJobs", PrintSystem.EnumJobs, (Handle, 1u, 100u, 1u, new byte[9], 9u));
        Check(
            "StartDocument",
            PrintSystem.StartDocument,
            (Handle, Document(new PrintDocument { Name = "Test page", DataType = "RAW" })));
        Check("StartUnnamed", PrintSystem.StartDocument, (Handle, Document(new PrintDocument())));

        static DocumentInfo.Container Document(PrintDocument document) => new(new DocumentInfo.Level1(document));

        void Check<TRequest, TResponse>(string name, RpcOperation<TRequest, TResponse> operation, TRequest request)
        {
            var stub = PrintingVectors.Get(name, syntax);
            Assert.Equal(stub, operation.Request.Encode(syntax, request));
            Assert.Equal(stub, operation.Request.Encode(syntax, operation.Request.Decode(syntax, stub)));
            CheckHostile(operation.Request, syntax, stub);
        }
    }

    /// <summary>
    /// The operations that the Rust crate had no vectors for: worked out from the IDL of MS-RPRN 6.
    /// </summary>
    [Fact]
    public void JobAndPrinterRequests()
    {
        Assert.Equal(
            (2, 3, 7), (PrintSystem.SetJob.Opnum, PrintSystem.GetJob.Opnum, PrintSystem.SetPrinter.Opnum));
        byte[] handle = [0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 3, 0, 4, 4, 4, 4, 4, 4, 4, 4];

        // The job, the level, no buffer, its size.
        Check(
            PrintSystem.GetJob,
            NdrSyntax.Ndr20,
            (Handle, 7u, 4u, null, 0u),
            [.. handle, 7, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0]);
        Check(
            PrintSystem.GetJob,
            NdrSyntax.Ndr64,
            (Handle, 7u, 4u, new byte[2], 2u),
            [
                .. handle, 7, 0, 0, 0, 4, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0,
                0, 0, 2, 0, 0, 0,
            ]);

        // The job, a null JOB_CONTAINER, the command.
        var setJob = new SetJobRequest { Printer = Handle, JobId = 7, Command = PrintJobCommand.Delete };
        Check(PrintSystem.SetJob, NdrSyntax.Ndr20, setJob, [.. handle, 7, 0, 0, 0, 0, 0, 0, 0, 5, 0, 0, 0]);
        Check(PrintSystem.SetJob, NdrSyntax.Ndr64, setJob, [.. handle, 7, 0, 0, 0, .. new byte[8], 5, 0, 0, 0]);

        // PRINTER_CONTAINER (the level, the same as the discriminant, a null pointer), DEVMODE_CONTAINER and
        // SECURITY_CONTAINER (a size, a null pointer), and the command.
        var setPrinter = new SetPrinterRequest { Printer = Handle, Command = PrinterCommand.Purge };
        Check(PrintSystem.SetPrinter, NdrSyntax.Ndr20, setPrinter, [.. handle, .. new byte[28], 3, 0, 0, 0]);
        Check(PrintSystem.SetPrinter, NdrSyntax.Ndr64, setPrinter, [.. handle, .. new byte[60], 3, 0, 0, 0]);

        // Settings of a job, and another level of a printer.
        Assert.Throws<WireFormatException>(() => PrintSystem.SetJob.Request.Decode(
            NdrSyntax.Ndr20, (byte[])[.. handle, 7, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0, 5, 0, 0, 0]));
        byte[] level2 = [.. handle, 2, 0, 0, 0, 2, 0, 0, 0, .. new byte[24]];
        Assert.Throws<WireFormatException>(() => PrintSystem.SetPrinter.Request.Decode(NdrSyntax.Ndr20, level2));

        static void Check<TRequest, TResponse>(
            RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax, TRequest request, byte[] expected)
        {
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(
                expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        var parameters = PrintSystem.EnumPrinters.Response;
        var stub = parameters.Encode(syntax, ([1, 2, 3], 3, 1, 0));
        var response = parameters.Decode(syntax, stub);
        Assert.Equal([1, 2, 3], response.Buffer!);
        Assert.Equal((3u, 1u, 0u), (response.Needed, response.Count, response.Error));
        CheckHostile(parameters, syntax, stub);
        Assert.Null(parameters.Decode(syntax, parameters.Encode(syntax, (null, 9, 0, 122))).Buffer);
    }

    [Fact]
    public void TheLevelOfADocumentIsThatOfItsUnion()
    {
        // The level, the discriminant of the union, then the referent of DOC_INFO_1.
        var stub = PrintingVectors.Get("StartDocument", NdrSyntax.Ndr20);
        Assert.Equal([1, 0, 0, 0, 1, 0, 0, 0, 0, 0, 2, 0], stub[20..32]);

        // NDR64 aligns the structure, the union and its pointer to 8.
        var stub64 = PrintingVectors.Get("StartDocument", NdrSyntax.Ndr64);
        Assert.Equal(
            [0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, 0, 0], stub64[20..48]);

        stub[20] = 3;
        Assert.Throws<WireFormatException>(
            () => PrintSystem.StartDocument.Request.Decode(NdrSyntax.Ndr20, stub));
    }

    [Fact]
    public void Printers()
    {
        var info = new Info(2, 16).Number(0, 0, 0x0080_0000).Text(0, 4, "Printer A,Driver,Here").Text(0, 8, "Printer A")
            .Text(1, 8, "Printer B").Text(1, 12, "Second");
        var summaries = PrinterSummary.DecodeAll(info.Buffer, 2);
        Assert.Equal(
            [
                new PrinterSummary { Flags = 0x0080_0000, Description = "Printer A,Driver,Here", Name = "Printer A" },
                new PrinterSummary { Name = "Printer B", Comment = "Second" },
            ],
            summaries);
        Assert.Throws<WireFormatException>(() => PrinterSummary.DecodeAll(info.Buffer[..20], 2));

        info = new Info(1, 84).Text(0, 4, "Microsoft Print to PDF").Number(0, 52, 0x40).Number(0, 72, 0x90)
            .Number(0, 76, 3);
        Assert.Equal(
            new PrinterInfo
            {
                Name = "Microsoft Print to PDF",
                Attributes = PrinterAttributes.Local,
                Status = PrinterStatus.PaperOut | PrinterStatus.Offline,
                JobCount = 3,
            },
            Assert.Single(PrinterInfo.DecodeAll(info.Buffer, 1)));
    }

    /// <summary>Every field is at its own place: the offsets of _PRINTER_INFO_2 (MS-RPRN 2.2.2.9.3).</summary>
    [Fact]
    public void FieldsOfAPrinter()
    {
        var info = new Info(1, 84);
        foreach (var field in new[] { 0, 4, 8, 12, 16, 20, 24, 32, 36, 40, 44 })
        {
            info.Text(0, field, $"text {field}");
        }

        foreach (var field in new[] { 52, 56, 60, 64, 68, 72, 76, 80 })
        {
            info.Number(0, field, (uint)field);
        }

        // The device mode and the security descriptor are not read, wherever they are.
        info.Number(0, 28, uint.MaxValue).Number(0, 48, uint.MaxValue);
        Assert.Equal(
            new PrinterInfo
            {
                ServerName = "text 0",
                Name = "text 4",
                ShareName = "text 8",
                PortName = "text 12",
                DriverName = "text 16",
                Comment = "text 20",
                Location = "text 24",
                SeparatorFile = "text 32",
                PrintProcessor = "text 36",
                DataType = "text 40",
                Parameters = "text 44",
                Attributes = (PrinterAttributes)52,
                Priority = 56,
                DefaultPriority = 60,
                StartTime = 64,
                UntilTime = 68,
                Status = (PrinterStatus)72,
                JobCount = 76,
                AveragePagesPerMinute = 80,
            },
            Assert.Single(PrinterInfo.DecodeAll(info.Buffer, 1)));
    }

    [Fact]
    public void DriversAndPorts()
    {
        var info = new Info(1, 24).Number(0, 0, 3).Text(0, 4, "Microsoft Print To PDF").Text(0, 8, "Windows x64");
        Assert.Equal(
            new PrinterDriver
            {
                Version = 3,
                Name = "Microsoft Print To PDF",
                Environment = PrintSystem.EnvironmentX64,
            },
            Assert.Single(PrinterDriver.DecodeAll(info.Buffer, 1)));

        info = new Info(2, 4).Text(0, 0, "LPT1:").Text(1, 0, "PORTPROMPT:");
        Assert.Equal(["LPT1:", "PORTPROMPT:"], PrintSystem.DecodePorts(info.Buffer, 2));
    }

    [Fact]
    public void Jobs()
    {
        var info = new Info(1, 64).Number(0, 0, 7).Number(0, 28, 8).Time(0, 48, Submitted).Text(0, 16, "doc");
        var expected = new PrintJob
        {
            Id = 7,
            DocumentName = "doc",
            Status = PrintJobStatus.Spooling,
            Submitted = Submitted,
        };
        var job = Assert.Single(PrintJob.DecodeAll(info.Buffer, 1));
        Assert.Equal(expected, job);
        Assert.Equal(DateTimeKind.Utc, job.Submitted!.Value.Kind);
        Assert.Throws<WireFormatException>(() => PrintJob.DecodeAll(info.Buffer[..60], 1));

        // A day of 31 in February, then a month of 0, then every part at its most.
        BinaryPrimitives.WriteUInt32LittleEndian(info.Buffer.AsSpan(48), 0x0002_07EA);
        BinaryPrimitives.WriteUInt16LittleEndian(info.Buffer.AsSpan(54), 31);
        Assert.Null(PrintJob.DecodeAll(info.Buffer, 1)[0].Submitted);
        info.Buffer[50] = 0;
        Assert.Null(PrintJob.DecodeAll(info.Buffer, 1)[0].Submitted);
        info.Buffer.AsSpan(48, 16).Fill(0xFF);
        Assert.Null(PrintJob.DecodeAll(info.Buffer, 1)[0].Submitted);
    }

    /// <summary>Every field is at its own place: the offsets of _DRIVER_INFO_6 (MS-RPRN 2.2.2.4.6).</summary>
    [Fact]
    public void FieldsOfADriver()
    {
        var info = new Info(1, 80).Number(0, 0, 4);
        foreach (var field in new[] { 4, 8, 12, 16, 20, 24, 32, 36, 64, 68, 72, 76 })
        {
            info.Text(0, field, $"text {field}");
        }

        // The other files and the previous names are not read.
        info.Number(0, 28, uint.MaxValue).Number(0, 40, uint.MaxValue);
        var date = new DateTime(2006, 6, 21, 0, 0, 0, DateTimeKind.Utc);
        BinaryPrimitives.WriteInt64LittleEndian(info.Buffer.AsSpan(44), date.ToFileTimeUtc());
        BinaryPrimitives.WriteUInt64LittleEndian(info.Buffer.AsSpan(56), 0x000A_0000_65F4_0001);
        Assert.Equal(
            new PrinterDriverDetails
            {
                Version = 4,
                Name = "text 4",
                Environment = "text 8",
                DriverPath = "text 12",
                DataFile = "text 16",
                ConfigurationFile = "text 20",
                HelpFile = "text 24",
                MonitorName = "text 32",
                DataType = "text 36",
                Date = date,
                DriverVersion = new Version(10, 0, 26100, 1),
                Manufacturer = "text 64",
                ManufacturerUrl = "text 68",
                HardwareId = "text 72",
                Provider = "text 76",
            },
            Assert.Single(PrinterDriverDetails.DecodeAll(info.Buffer, 1)));
        info.Buffer.AsSpan(44, 8).Fill(0xFF);
        Assert.Null(PrinterDriverDetails.DecodeAll(info.Buffer, 1)[0].Date);
        Assert.Throws<WireFormatException>(() => PrinterDriverDetails.DecodeAll(new byte[79], 1));
    }

    /// <summary>Every field is at its own place: the offsets of _JOB_INFO_4 (MS-RPRN 2.2.2.6.4).</summary>
    [Fact]
    public void FieldsOfAJob()
    {
        var info = new Info(1, 108).Time(0, 80, Submitted);
        foreach (var field in new[] { 4, 8, 12, 16, 20, 24, 28, 32, 36, 44 })
        {
            info.Text(0, field, $"text {field}");
        }

        foreach (var field in new[] { 0, 52, 56, 60, 64, 68, 72, 76, 96, 100, 104 })
        {
            info.Number(0, field, (uint)field + 1);
        }

        // The device mode and the security descriptor are not read, wherever they are.
        info.Number(0, 40, uint.MaxValue).Number(0, 48, uint.MaxValue);
        Assert.Equal(
            new PrintJobDetails
            {
                Id = 1,
                PrinterName = "text 4",
                MachineName = "text 8",
                UserName = "text 12",
                DocumentName = "text 16",
                NotifyName = "text 20",
                DataType = "text 24",
                PrintProcessor = "text 28",
                Parameters = "text 32",
                DriverName = "text 36",
                StatusText = "text 44",
                Status = (PrintJobStatus)53,
                Priority = 57,
                Position = 61,
                StartTime = 65,
                UntilTime = 69,
                TotalPages = 73,
                Size = 0x69_0000_004D,
                Submitted = Submitted,
                PrintingTime = TimeSpan.FromMilliseconds(97),
                PagesPrinted = 101,
            },
            Assert.Single(PrintJobDetails.DecodeAll(info.Buffer, 1)));
        Assert.Throws<WireFormatException>(() => PrintJobDetails.DecodeAll(new byte[107], 1));
    }

    [Fact]
    public void HostileBuffers()
    {
        // Counts that the buffer does not hold.
        Assert.Throws<WireFormatException>(() => PrintSystem.DecodePorts(new byte[8], 3));
        Assert.Throws<WireFormatException>(() => PrintSystem.DecodePorts(new byte[8], uint.MaxValue));
        Assert.Throws<WireFormatException>(() => PrinterInfo.DecodeAll([], 1));
        Assert.Empty(PrinterInfo.DecodeAll([], 0));

        // A string out of the buffer, one at its end, and one without a NUL, with half a character at the end.
        Assert.Throws<WireFormatException>(() => PrintSystem.DecodePorts([0xFF, 0xFF, 0xFF, 0xFF], 1));
        Assert.Throws<WireFormatException>(() => PrintSystem.DecodePorts([5, 0, 0, 0], 1));
        Assert.Equal([""], PrintSystem.DecodePorts([4, 0, 0, 0], 1));
        Assert.Equal(["A"], PrintSystem.DecodePorts([4, 0, 0, 0, 0x41, 0, 0x42], 1));

        // Every structure points to the same long string: a buffer of 1 MiB would make 64 GiB.
        var buffer = new byte[4096];
        for (var i = 0; i < 512; i++)
        {
            BinaryPrimitives.WriteInt32LittleEndian(buffer.AsSpan(4 * i), 2048 - (4 * i));
        }

        buffer.AsSpan(2048).Fill(0x41);
        Assert.Throws<WireFormatException>(() => PrintSystem.DecodePorts(buffer, 512));
        Assert.Equal(8, PrintSystem.DecodePorts(buffer, 8).Count);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ListsPrintersDriversAndPorts(NdrSyntax syntax)
    {
        var spooler = new Spooler();
        await using var rpc = await ConnectAsync(spooler, syntax);
        var client = new PrintClient(rpc);
        var summaries = await client.GetPrinterSummariesAsync();
        Assert.Equal(["Microsoft Print to PDF", "Office"], summaries.Select(p => p.Name));
        Assert.Equal("Office,HP Universal Printing PCL 6,Floor 2", summaries[1].Description);
        Assert.Equal("Color laser, second floor", summaries[1].Comment);
        await FailsAsync(
            PrintError.InvalidName, () => client.GetPrintersAsync(PrinterEnumeration.Name, @"\\ELSEWHERE"));
        await FailsAsync(
            PrintError.InvalidLevel, () => client.GetPrintersAsync(PrinterEnumeration.Local, Server, 7));

        var printers = await client.GetPrintersAsync(PrinterEnumeration.Local, Server);
        Assert.Null(printers[0].ShareName);
        Assert.Equal(
            new PrinterInfo
            {
                ServerName = Server,
                Name = "Office",
                ShareName = "office",
                PortName = "10.0.0.50",
                DriverName = "HP Universal Printing PCL 6",
                Comment = "Color laser, second floor",
                Location = "Floor 2",
                PrintProcessor = "winprint",
                DataType = "RAW",
                Attributes = PrinterAttributes.Shared | PrinterAttributes.Local,
                Priority = 1,
                Status = PrinterStatus.TonerLow,
                JobCount = 3,
            },
            printers[1]);

        var drivers = await client.GetDriversAsync();
        Assert.Equal(
            [("Microsoft Print To PDF", 4u), ("HP Universal Printing PCL 6", 3u)],
            drivers.Select(d => (d.Name!, d.Version)));
        var driver = Assert.Single(await client.GetDriversAsync("Windows NT x86"));
        Assert.EndsWith("unidrv.dll", driver.DriverPath);
        await FailsAsync(PrintError.InvalidEnvironment, () => client.GetDriversAsync("Windows ARM64"));
        Assert.Equal(Spooler.Ports, await client.GetPortsAsync());

        // With more about each.
        var details = await client.GetDriverDetailsAsync();
        Assert.Equal(drivers.Select(d => (d.Name, d.Version)), details.Select(d => (d.Name, d.Version)));
        Assert.All(details, d => Assert.Equal(("Contoso", new Version(1, 2, 3, 4)), (d.Provider, d.DriverVersion)));
        await FailsAsync(PrintError.InvalidEnvironment, () => client.GetDriverDetailsAsync("Windows ARM64"));
        var ports = await client.GetPortDetailsAsync();
        Assert.Equal(Spooler.Ports, ports.Select(p => p.Name));
        Assert.Equal(
            new PrinterPort
            {
                Name = "10.0.0.50",
                MonitorName = "Standard TCP/IP Port",
                Description = "Office floor 2",
                Types = PrinterPortTypes.Write | PrinterPortTypes.NetworkAttached,
            },
            ports[^1]);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task ControlsPrintersAndJobs(NdrSyntax syntax)
    {
        var spooler = new Spooler();
        await using var rpc = await ConnectAsync(spooler, syntax);
        var client = new PrintClient(rpc);
        await using var office = await client.OpenPrinterAsync("Office", PrintAccess.PrinterAdminister);
        var jobs = await office.GetJobDetailsAsync();
        Assert.Equal([2u, 3u, 5u], jobs.Select(j => j.Id));
        Assert.Equal(jobs[1], Assert.Single(await office.GetJobDetailsAsync(1, 1)));
        Assert.Equal(jobs[1], await office.GetJobAsync(3));
        Assert.Equal(
            ("bob", "HP Universal Printing PCL 6", 0x1_0000_0003ul),
            (jobs[1].UserName, jobs[1].DriverName, jobs[1].Size));
        await FailsAsync(PrintError.InvalidParameter, () => office.GetJobAsync(99));

        // A job.
        await office.ControlJobAsync(3, PrintJobCommand.Resume);
        Assert.Equal(PrintJobStatus.None, (await office.GetJobAsync(3)).Status);
        await office.ControlJobAsync(3, PrintJobCommand.Pause);
        Assert.Equal(PrintJobStatus.Paused, (await office.GetJobAsync(3)).Status);
        await office.ControlJobAsync(3, PrintJobCommand.Delete);
        await FailsAsync(
            PrintError.InvalidParameter, () => office.ControlJobAsync(3, PrintJobCommand.Restart));
        Assert.Equal([2u, 5u], (await office.GetJobsAsync()).Select(j => j.Id));

        // The printer.
        await office.ControlAsync(PrinterCommand.Pause);
        Assert.True((await office.GetInfoAsync()).Status.HasFlag(PrinterStatus.Paused));
        await office.ControlAsync(PrinterCommand.Resume);
        Assert.Equal(PrinterStatus.TonerLow, (await office.GetInfoAsync()).Status);
        await office.ControlAsync(PrinterCommand.Purge);
        Assert.Empty(await office.GetJobsAsync());

        await using var user = await client.OpenPrinterAsync("Office");
        await FailsAsync(PrintError.AccessDenied, () => user.ControlAsync(PrinterCommand.Pause));
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task OpensPrinters(NdrSyntax syntax)
    {
        var spooler = new Spooler();
        await using var rpc = await ConnectAsync(spooler, syntax);
        var client = new PrintClient(rpc);
        foreach (var name in new[] { null, Server })
        {
            await using var server = await client.OpenPrinterAsync(name, PrintAccess.ServerEnumerate);
            await FailsAsync(PrintError.InvalidHandle, () => server.GetInfoAsync());
        }

        await FailsAsync(PrintError.InvalidPrinterName, () => client.OpenPrinterAsync(Server + @"\Nope"));

        var document = new PrintDocument { Name = "Test page", DataType = "XPS_PASS" };
        await using (var office = await client.OpenPrinterAsync(Server + @"\Office"))
        {
            var info = await office.GetInfoAsync();
            Assert.Equal(("Office", "HP Universal Printing PCL 6"), (info.Name, info.DriverName));
            await FailsAsync(PrintError.InvalidLevel, () => office.GetInfoAsync(9));

            var jobs = await office.GetJobsAsync();
            Assert.Equal([2u, 3u, 5u], jobs.Select(j => j.Id));
            Assert.Equal(
                new PrintJob
                {
                    Id = 3,
                    PrinterName = "Office",
                    MachineName = @"\\LAPTOP-7",
                    UserName = "bob",
                    DocumentName = "Boarding pass.pdf",
                    DataType = "RAW",
                    Status = PrintJobStatus.Paused,
                    Priority = 1,
                    Position = 2,
                    TotalPages = 1,
                    Submitted = Submitted,
                },
                jobs[1]);
            Assert.Equal(jobs[1], Assert.Single(await office.GetJobsAsync(1, 1)));
            Assert.Empty(await office.GetJobsAsync(9, 5));

            // A document started, then aborted.
            await FailsAsync(PrintError.NoStartDocument, () => office.AbortDocumentAsync());
            var id = await office.StartDocumentAsync(document);
            var last = (await office.GetJobsAsync())[^1];
            Assert.Equal(
                (id, "Test page", "XPS_PASS", PrintJobStatus.Spooling),
                (last.Id, last.DocumentName, last.DataType, last.Status));
            await office.AbortDocumentAsync();
            Assert.Equal(jobs, await office.GetJobsAsync());
        }

        await using (var pdf = await client.OpenPrinterAsync("Microsoft Print to PDF", PrintAccess.None))
        {
            await FailsAsync(PrintError.AccessDenied, () => pdf.StartDocumentAsync(document));
        }

        Assert.Empty(spooler.Handles);
        var fault = await Assert.ThrowsAsync<RpcException>(
            () => rpc.CallAsync(PrintSystem.Interface, 200, ReadOnlyMemory<byte>.Empty));
        Assert.Equal((RpcError.Fault, RpcStatus.NcaSOpRngError), (fault.Error, fault.Status));
    }

    [Fact]
    public async Task ClosedHandles()
    {
        var spooler = new Spooler();
        await using var rpc = await ConnectAsync(spooler, NdrSyntax.Ndr64);
        var printer = await new PrintClient(rpc).OpenPrinterAsync("Office");
        var handle = printer.Handle;

        // The server forgets it: the client says so, and closing it does not fail.
        spooler.Handles.Clear();
        await FailsAsync(PrintError.InvalidHandle, () => printer.GetInfoAsync());
        await FailsAsync(PrintError.InvalidHandle, () => printer.GetJobsAsync());
        await FailsAsync(PrintError.InvalidHandle, () => printer.StartDocumentAsync(new PrintDocument()));
        await FailsAsync(PrintError.InvalidHandle, () => printer.AbortDocumentAsync());
        await printer.DisposeAsync();
        await printer.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => printer.GetInfoAsync());
        Assert.Equal(PrintError.InvalidHandle, (await rpc.CallAsync(PrintSystem.ClosePrinter, handle)).Error);
    }

    [Fact]
    public async Task HostileSizes()
    {
        // The client would send a buffer of the size that a server asks for: 4 GiB here.
        Assert.Equal(1, await RejectsAsync<WireFormatException>(_ => uint.MaxValue));
        Assert.Equal(1, await RejectsAsync<WireFormatException>(_ => PrintClient.MaxBuffer + 1));

        // A little more each time, and no more than before.
        Assert.Equal(8, await RejectsAsync<RpcException>(size => size + 1));
        Assert.Equal(1, await RejectsAsync<RpcException>(_ => 0));
        Assert.Equal(2, await RejectsAsync<RpcException>(_ => 100));

        static async Task<int> RejectsAsync<TException>(Func<uint, uint> needed)
            where TException : Exception
        {
            var calls = 0;
            var service = new RpcService(PrintSystem.Interface)
                .Serve(PrintSystem.OpenPrinter, (_, _) => (Handle, 0u))
                .Serve(PrintSystem.ClosePrinter, (_, _) => (default(ContextHandle), 0u))
                .Serve(PrintSystem.EnumPorts, (_, r) => (null, Next(r.BufferSize), 0u, PrintError.InsufficientBuffer))
                .Serve(PrintSystem.GetPrinter, (_, r) => (null, Next(r.BufferSize), PrintError.InsufficientBuffer))
                .Serve(PrintSystem.GetJob, (_, r) => (null, Next(r.BufferSize), PrintError.InsufficientBuffer));
            await using var rpc = await TestServer.ConnectAsync(service);
            var client = new PrintClient(rpc);
            await Assert.ThrowsAsync<TException>(() => client.GetPortsAsync());
            var enumerated = calls;
            calls = 0;
            await using var printer = await client.OpenPrinterAsync("Office");
            await Assert.ThrowsAsync<TException>(() => printer.GetInfoAsync());
            Assert.Equal(enumerated, calls);
            calls = 0;
            await Assert.ThrowsAsync<TException>(() => printer.GetJobAsync(1));
            Assert.Equal(enumerated, calls);
            return calls;

            uint Next(uint size)
            {
                calls++;
                return needed(size);
            }
        }
    }

    /// <summary>Servers that succeed, with a count or a buffer that do not go together.</summary>
    [Fact]
    public async Task HostileResults()
    {
        var service = new RpcService(PrintSystem.Interface)
            .Serve(PrintSystem.OpenPrinter, (_, _) => (Handle, 0u))
            .Serve(PrintSystem.ClosePrinter, (_, _) => (default(ContextHandle), 0u))
            .Serve(PrintSystem.EnumPrinters, (_, _) => (new byte[84], 84u, uint.MaxValue, 0u))
            .Serve(PrintSystem.EnumJobs, (_, _) => (null, 0u, 1u, 0u))
            .Serve(PrintSystem.GetPrinter, (_, _) => (null, 0u, 0u))
            .Serve(PrintSystem.GetJob, (_, _) => (null, 0u, 0u));
        await using var rpc = await TestServer.ConnectAsync(service);
        var client = new PrintClient(rpc);
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetPrintersAsync());
        await Assert.ThrowsAsync<WireFormatException>(() => client.GetPrinterSummariesAsync());
        await using var printer = await client.OpenPrinterAsync("Office");
        await Assert.ThrowsAsync<WireFormatException>(() => printer.GetJobsAsync());
        await Assert.ThrowsAsync<WireFormatException>(() => printer.GetInfoAsync());
        await Assert.ThrowsAsync<WireFormatException>(() => printer.GetJobAsync(1));
        await Assert.ThrowsAsync<WireFormatException>(() => printer.GetJobDetailsAsync());
    }

    /// <summary>With NTLM and packet privacy, as Windows wants.</summary>
    private static async Task<RpcClient> ConnectAsync(IRpcService service, NdrSyntax syntax)
    {
        var options = new RpcServerOptions
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
            MinimumAuthLevel = AuthLevel.PacketPrivacy,
        };
        var config = new BindConfig(service.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 };
        var rpc = await TestServer.ConnectAsync(new RpcServer([service], options), TestServer.Authenticated(config));
        Assert.Equal(syntax, rpc.Context(service.Interface).Syntax);
        return rpc;
    }

    private static async Task FailsAsync(uint status, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Truncated or changed, a stub throws nothing but a <see cref="WireFormatException"/>.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Try(stub[..i]);
            foreach (var value in new byte[] { 0, 1, 0x7F, 0xFF })
            {
                byte[] changed = [.. stub];
                changed[i] = value;
                Try(changed);
            }
        }

        void Try(byte[] bytes)
        {
            try
            {
                parameters.Decode(syntax, bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    /// <summary>
    /// A buffer of structures whose strings follow them, at offsets from the start of their structure.
    /// </summary>
    private sealed class Info(int count, int size)
    {
        public int Count => count;

        public byte[] Buffer { get; private set; } = new byte[count * size];

        public Info Number(int index, int field, uint value)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(Buffer.AsSpan((index * size) + field), value);
            return this;
        }

        public Info Text(int index, int field, string? text)
        {
            if (text is null)
            {
                return this;
            }

            Number(index, field, (uint)(Buffer.Length - (index * size)));
            Buffer = [.. Buffer, .. Encoding.Unicode.GetBytes(text + "\0")];
            return this;
        }

        public Info Time(int index, int field, DateTime time)
        {
            var parts = new[]
            {
                time.Year, time.Month, (int)time.DayOfWeek, time.Day, time.Hour, time.Minute, time.Second,
                time.Millisecond,
            };
            for (var i = 0; i < parts.Length; i++)
            {
                BinaryPrimitives.WriteUInt16LittleEndian(
                    Buffer.AsSpan((index * size) + field + (2 * i)), (ushort)parts[i]);
            }

            return this;
        }
    }

    /// <summary>
    /// A spooler in memory. As Windows, it answers a query without a buffer with the size needed, and fills the whole
    /// buffer that it gets.
    /// </summary>
    private sealed class Spooler : IRpcService
    {
        public static readonly string[] Ports = ["LPT1:", "COM1:", "PORTPROMPT:", "10.0.0.50"];

        private static readonly (string Name, string Environment, uint Version)[] Drivers =
        [
            ("Microsoft Print To PDF", PrintSystem.EnvironmentX64, 4),
            ("HP Universal Printing PCL 6", PrintSystem.EnvironmentX64, 3),
            ("HP Universal Printing PCL 6", "Windows NT x86", 3),
        ];

        private readonly RpcService _service;
        private readonly List<PrinterInfo> _printers =
        [
            new()
            {
                Name = "Microsoft Print to PDF",
                PortName = "PORTPROMPT:",
                DriverName = "Microsoft Print To PDF",
                Attributes = PrinterAttributes.Local,
            },
            new()
            {
                Name = "Office",
                ShareName = "office",
                PortName = "10.0.0.50",
                DriverName = "HP Universal Printing PCL 6",
                Comment = "Color laser, second floor",
                Location = "Floor 2",
                Attributes = PrinterAttributes.Shared | PrinterAttributes.Local,
                Status = PrinterStatus.TonerLow,
            },
        ];

        /// <summary>The jobs of the second printer.</summary>
        private readonly List<PrintJob> _jobs =
        [
            Job(2, "alice", "Quarterly report.docx", PrintJobStatus.Printing, 12),
            Job(3, "bob", "Boarding pass.pdf", PrintJobStatus.Paused, 1),
            Job(5, "alice", "Slides.pptx", PrintJobStatus.Spooling, 40),
        ];

        private readonly HashSet<PrinterInfo> _paused = [];
        private int _nextHandle = 1;
        private uint _nextJob = 6;

        public Spooler() => _service = new RpcService(PrintSystem.Interface)
            .Serve(PrintSystem.EnumPrinters, (_, r) => EnumPrinters(r.Name, r.Level, r.BufferSize))
            .Serve(PrintSystem.EnumPrinterDrivers, (_, r) => EnumDrivers(r.Environment, r.Level, r.BufferSize))
            .Serve(PrintSystem.EnumPorts, (_, r) => EnumPorts(r.Level, r.BufferSize))
            .Serve(PrintSystem.OpenPrinter, (_, r) => Open(r.PrinterName ?? "", r.Access))
            .Serve(PrintSystem.GetPrinter, (_, r) => GetPrinter(r.Printer, r.Level, r.BufferSize))
            .Serve(PrintSystem.ClosePrinter, (_, handle) => Handles.Remove(handle.Uuid)
                ? (default(ContextHandle), 0u)
                : (handle, PrintError.InvalidHandle))
            .Serve(PrintSystem.EnumJobs, (_, r) => EnumJobs(r.Printer, r.First, r.Count, r.Level, r.BufferSize))
            .Serve(PrintSystem.GetJob, (_, r) => GetJob(r.Printer, r.JobId, r.Level, r.BufferSize))
            .Serve(PrintSystem.SetJob, (_, r) => SetJob(r.Printer, r.JobId, r.Command))
            .Serve(PrintSystem.SetPrinter, (_, r) => SetPrinter(r.Printer, r.Command))
            .Serve(PrintSystem.StartDocument, (_, r) => Start(r.Printer, r.Document))
            .Serve(PrintSystem.AbortPrinter, (_, handle) => Abort(handle));

        public SyntaxId Interface => _service.Interface;

        public Dictionary<Guid, OpenPrinter> Handles { get; } = [];

        public ValueTask<byte[]> CallAsync(
            RpcCall call, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken) =>
            _service.CallAsync(call, stub, cancellationToken);

        private static PrintJob Job(uint id, string user, string document, PrintJobStatus status, uint pages) => new()
        {
            Id = id,
            UserName = user,
            DocumentName = document,
            DataType = "RAW",
            Status = status,
            TotalPages = pages,
        };

        private static (byte[]? Buffer, uint Needed, uint Count, uint Error) Enumeration(Info info, uint size)
        {
            var (buffer, needed, error) = Sized(info, size);
            return (buffer, needed, error == 0 ? (uint)info.Count : 0, error);
        }

        private static (byte[]? Buffer, uint Needed, uint Error) Sized(Info info, uint size)
        {
            var needed = (uint)info.Buffer.Length;
            if (needed > size)
            {
                return (size == 0 ? null : new byte[size], needed, PrintError.InsufficientBuffer);
            }

            var buffer = new byte[size];
            info.Buffer.CopyTo(buffer, 0);
            return (size == 0 ? null : buffer, needed, 0);
        }

        private static (byte[]? Buffer, uint Needed, uint Count, uint Error) EnumDrivers(
            string? environment, uint level, uint size)
        {
            var drivers = Drivers.Where(d => d.Environment == (environment ?? PrintSystem.EnvironmentX64)).ToArray();
            if (drivers.Length == 0)
            {
                return (null, 0, 0, PrintError.InvalidEnvironment);
            }

            var info = new Info(drivers.Length, level == 6 ? 80 : 24);
            for (var i = 0; i < drivers.Length; i++)
            {
                info.Number(i, 0, drivers[i].Version).Text(i, 4, drivers[i].Name).Text(i, 8, drivers[i].Environment)
                    .Text(i, 12, @"C:\Windows\System32\spool\DRIVERS\3\unidrv.dll");
                if (level == 6)
                {
                    info.Number(i, 56, 0x0003_0004).Number(i, 60, 0x0001_0002).Text(i, 76, "Contoso");
                }
            }

            return Enumeration(info, size);
        }

        private static (byte[]? Buffer, uint Needed, uint Count, uint Error) EnumPorts(uint level, uint size)
        {
            var info = new Info(Ports.Length, level == 2 ? 20 : 4);
            for (var i = 0; i < Ports.Length; i++)
            {
                info.Text(i, 0, Ports[i]);
            }

            if (level == 2)
            {
                info.Text(3, 4, "Standard TCP/IP Port").Text(3, 8, "Office floor 2").Number(3, 12, 9);
            }

            return Enumeration(info, size);
        }

        private Info? Describe(uint level, params PrinterInfo[] printers)
        {
            var info = new Info(printers.Length, level == 1 ? 16 : 84);
            for (var i = 0; i < printers.Length; i++)
            {
                var printer = printers[i];
                if (level == 1)
                {
                    info.Text(i, 4, $"{printer.Name},{printer.DriverName},{printer.Location}")
                        .Text(i, 8, printer.Name).Text(i, 12, printer.Comment);
                    continue;
                }

                var status = printer.Status | (_paused.Contains(printer) ? PrinterStatus.Paused : 0);
                info.Text(i, 0, Server).Text(i, 4, printer.Name).Text(i, 8, printer.ShareName)
                    .Text(i, 12, printer.PortName).Text(i, 16, printer.DriverName).Text(i, 20, printer.Comment)
                    .Text(i, 24, printer.Location).Text(i, 36, "winprint").Text(i, 40, "RAW")
                    .Number(i, 52, (uint)printer.Attributes).Number(i, 56, 1).Number(i, 72, (uint)status)
                    .Number(i, 76, printer == _printers[1] ? (uint)_jobs.Count : 0);
            }

            return level is 1 or 2 ? info : null;
        }

        private (byte[]? Buffer, uint Needed, uint Count, uint Error) EnumPrinters(string? name, uint level, uint size)
        {
            if (name is not (null or Server))
            {
                return (null, 0, 0, PrintError.InvalidName);
            }

            return Describe(level, [.. _printers]) is { } info
                ? Enumeration(info, size)
                : (null, 0, 0, PrintError.InvalidLevel);
        }

        private (ContextHandle Printer, uint Error) Open(string name, uint access)
        {
            var local = name.StartsWith(Server, StringComparison.OrdinalIgnoreCase)
                ? name[Server.Length..].TrimStart('\\')
                : name;
            var printer = _printers.Find(p => p.Name == local);
            if (printer is null && local.Length > 0)
            {
                return (default, PrintError.InvalidPrinterName);
            }

            var handle = new ContextHandle(0, new Guid(_nextHandle++, 0x5350, 0x4F4C, [0x80, 0, 0, 0, 0, 0, 0, 4]));
            Handles.Add(handle.Uuid, new OpenPrinter(printer, (PrintAccess)access));
            return (handle, 0);
        }

        private (byte[]? Buffer, uint Needed, uint Error) GetPrinter(ContextHandle handle, uint level, uint size)
        {
            if (Find(handle) is not { Printer: { } printer })
            {
                return (null, 0, PrintError.InvalidHandle);
            }

            return Describe(level, printer) is { } info ? Sized(info, size) : (null, 0, PrintError.InvalidLevel);
        }

        private (byte[]? Buffer, uint Needed, uint Count, uint Error) EnumJobs(
            ContextHandle handle, uint first, uint count, uint level, uint size)
        {
            if (Find(handle) is not { Printer: { } printer })
            {
                return (null, 0, 0, PrintError.InvalidHandle);
            }

            var jobs = _jobs.Select((job, i) => (Job: job, Position: (uint)i + 1))
                .Where(j => j.Position > first && j.Position - first <= count).ToArray();
            return Enumeration(Describe(level, printer, jobs), size);
        }

        private static Info Describe(uint level, PrinterInfo printer, (PrintJob Job, uint Position)[] jobs)
        {
            var info = new Info(jobs.Length, level == 4 ? 108 : 64);
            for (var i = 0; i < jobs.Length; i++)
            {
                var (job, position) = jobs[i];
                info.Number(i, 0, job.Id).Text(i, 4, printer.Name).Text(i, 8, @"\\LAPTOP-7").Text(i, 12, job.UserName)
                    .Text(i, 16, job.DocumentName);
                if (level == 4)
                {
                    info.Text(i, 24, job.DataType).Text(i, 36, printer.DriverName).Number(i, 52, (uint)job.Status)
                        .Number(i, 60, position).Number(i, 76, job.Id).Time(i, 80, Submitted).Number(i, 104, 1);
                    continue;
                }

                info.Text(i, 20, job.DataType).Number(i, 28, (uint)job.Status).Number(i, 32, 1)
                    .Number(i, 36, position).Number(i, 40, job.TotalPages).Time(i, 48, Submitted);
            }

            return info;
        }

        private (byte[]? Buffer, uint Needed, uint Error) GetJob(
            ContextHandle handle, uint id, uint level, uint size)
        {
            if (Find(handle) is not { Printer: { } printer })
            {
                return (null, 0, PrintError.InvalidHandle);
            }

            var index = _jobs.FindIndex(j => j.Id == id);
            return index < 0
                ? (null, 0, PrintError.InvalidParameter)
                : Sized(Describe(level, printer, [(_jobs[index], (uint)index + 1)]), size);
        }

        private uint SetJob(ContextHandle handle, uint id, PrintJobCommand command)
        {
            if (Find(handle) is not { Printer: not null })
            {
                return PrintError.InvalidHandle;
            }

            var index = _jobs.FindIndex(j => j.Id == id);
            if (index < 0)
            {
                return PrintError.InvalidParameter;
            }

            if (command is PrintJobCommand.Cancel or PrintJobCommand.Delete)
            {
                _jobs.RemoveAt(index);
                return 0;
            }

            _jobs[index] = _jobs[index] with
            {
                Status = command == PrintJobCommand.Pause ? PrintJobStatus.Paused : PrintJobStatus.None,
            };
            return 0;
        }

        private uint SetPrinter(ContextHandle handle, PrinterCommand command)
        {
            if (Find(handle) is not { Printer: { } printer } open)
            {
                return PrintError.InvalidHandle;
            }

            if (!open.Access.HasFlag(PrintAccess.PrinterAdminister))
            {
                return PrintError.AccessDenied;
            }

            switch (command)
            {
                case PrinterCommand.Pause:
                    _paused.Add(printer);
                    return 0;
                case PrinterCommand.Resume:
                    _paused.Remove(printer);
                    return 0;
                case PrinterCommand.Purge:
                    _jobs.Clear();
                    return 0;
                default:
                    return PrintError.InvalidParameter;
            }
        }

        private (uint JobId, uint Error) Start(ContextHandle handle, DocumentInfo.Container container)
        {
            if (Find(handle) is not { Printer: not null } open)
            {
                return (0, PrintError.InvalidHandle);
            }

            if (!open.Access.HasFlag(PrintAccess.PrinterUse))
            {
                return (0, PrintError.AccessDenied);
            }

            var document = Assert.IsType<DocumentInfo.Level1>(container.Info).Document!;
            var id = _nextJob++;
            _jobs.Add(Job(id, "alice", document.Name ?? "", PrintJobStatus.Spooling, 0) with
            {
                DataType = document.DataType ?? "RAW",
            });
            open.JobId = id;
            return (id, 0);
        }

        private uint Abort(ContextHandle handle)
        {
            if (Find(handle) is not { } open)
            {
                return PrintError.InvalidHandle;
            }

            if (open.JobId is not { } id)
            {
                return PrintError.NoStartDocument;
            }

            _jobs.RemoveAll(j => j.Id == id);
            open.JobId = null;
            return 0;
        }

        private OpenPrinter? Find(ContextHandle handle) => Handles.GetValueOrDefault(handle.Uuid);

        /// <summary>An open printer, or the print server without one.</summary>
        public sealed class OpenPrinter(PrinterInfo? printer, PrintAccess access)
        {
            public PrinterInfo? Printer => printer;

            public PrintAccess Access => access;

            public uint? JobId { get; set; }
        }
    }
}
