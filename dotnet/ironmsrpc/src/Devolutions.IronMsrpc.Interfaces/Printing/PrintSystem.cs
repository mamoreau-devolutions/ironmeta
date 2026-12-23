using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Printing;

/// <summary><c>DEVMODE_CONTAINER</c> (MS-RPRN 2.2.1.2.1): the settings of a device, or nothing.</summary>
public sealed record DeviceModeContainer
{
    internal static readonly NdrType<DeviceModeContainer> Ndr = Struct<DeviceModeContainer>()
        .Field(U32, c => c.Size, (c, v) => c.Size = v)
        .Field(Unique(ConformantBytes), c => c.DeviceMode, (c, v) => c.DeviceMode = v);

    /// <summary>The size of <see cref="DeviceMode"/>.</summary>
    public uint Size { get; set; }

    public byte[]? DeviceMode { get; set; }
}

/// <summary>A document to print (<c>DOC_INFO_1</c>, MS-RPRN 2.2.1.4).</summary>
public sealed record PrintDocument
{
    internal static readonly NdrType<PrintDocument> Ndr = Struct<PrintDocument>()
        .Field(Unique(WideString), d => d.Name, (d, v) => d.Name = v)
        .Field(Unique(WideString), d => d.OutputFile, (d, v) => d.OutputFile = v)
        .Field(Unique(WideString), d => d.DataType, (d, v) => d.DataType = v);

    public string? Name { get; set; }

    /// <summary>A file of the server to print to, instead of the port.</summary>
    public string? OutputFile { get; set; }

    /// <summary>The type of data, such as <c>RAW</c>; the default one of the printer if null.</summary>
    public string? DataType { get; set; }
}

/// <summary>The union of <c>DOC_INFO_CONTAINER</c> (MS-RPRN 2.2.1.2.2), whose only level is 1.</summary>
public abstract record DocumentInfo
{
    private static readonly NdrUnion<DocumentInfo> Arms = Union<DocumentInfo>(NdrDiscriminant.UInt32)
        .Arm<Level1, PrintDocument?>(1, Unique(PrintDocument.Ndr), a => a.Document, v => new(v));

    /// <summary><c>DOC_INFO_CONTAINER</c>: the level, then the union that it selects.</summary>
    internal static readonly NdrType<Container> Ndr = Struct<Container>()
        .Field(U32, c => Arms.DiscriminantOf(c.Info), (c, v) => c.Level = v)
        .Field(
            Arms,
            c => c.Info,
            (c, v) => c.Info = Arms.DiscriminantOf(v) == c.Level
                ? v
                : throw new WireFormatException("DOC_INFO_CONTAINER: the level is not that of the union"));

    private DocumentInfo()
    {
    }

    /// <summary><c>DOC_INFO_1</c>.</summary>
    public sealed record Level1(PrintDocument? Document) : DocumentInfo;

    /// <summary>The structure around the union.</summary>
    public sealed record Container
    {
        public Container()
        {
        }

        public Container(DocumentInfo info) => Info = info;

        public DocumentInfo Info { get; set; } = null!;

        internal uint Level { get; set; }
    }
}

/// <summary>A <see cref="PrintSystem.SetJob"/> that only gives a command, and changes no settings of the job.</summary>
public sealed class SetJobRequest
{
    internal static readonly NdrParameters<SetJobRequest> Ndr = ParametersOf<SetJobRequest>()
        .With(ContextHandle.Ndr, r => r.Printer, (r, v) => r.Printer = v)
        .With(U32, r => r.JobId, (r, v) => r.JobId = v)
        .With(PrinterSettings.NullPointer, _ => null, (_, _) => { })
        .With(U32, r => (uint)r.Command, (r, v) => r.Command = (PrintJobCommand)v);

    public ContextHandle Printer { get; set; }

    public uint JobId { get; set; }

    public PrintJobCommand Command { get; set; }
}

/// <summary>
/// A <see cref="PrintSystem.SetPrinter"/> that only gives a command, and changes no settings of the printer.
/// </summary>
public sealed class SetPrinterRequest
{
    // SECURITY_CONTAINER, after DEVMODE_CONTAINER, has the same layout.
    internal static readonly NdrParameters<SetPrinterRequest> Ndr = ParametersOf<SetPrinterRequest>()
        .With(ContextHandle.Ndr, r => r.Printer, (r, v) => r.Printer = v)
        .With(PrinterSettings.Ndr, _ => new PrinterSettings.Container(), (_, _) => { })
        .With(DeviceModeContainer.Ndr, _ => new DeviceModeContainer(), (_, _) => { })
        .With(DeviceModeContainer.Ndr, _ => new DeviceModeContainer(), (_, _) => { })
        .With(U32, r => (uint)r.Command, (r, v) => r.Command = (PrinterCommand)v);

    public ContextHandle Printer { get; set; }

    public PrinterCommand Command { get; set; }
}

/// <summary>
/// The union of <c>PRINTER_CONTAINER</c> (MS-RPRN 2.2.1.2.9), with the only level that a command goes with, 0, and no
/// settings.
/// </summary>
internal abstract record PrinterSettings
{
    /// <summary>A pointer that is always null, to settings that are not described.</summary>
    public static readonly NdrType<uint?> NullPointer = Map(
        UniqueValue(U32),
        (uint? _) => null,
        v => v is null ? v : throw new WireFormatException("the settings of a job or of a printer are not described"));

    private static readonly NdrUnion<PrinterSettings> Arms = Union<PrinterSettings>(NdrDiscriminant.UInt32)
        .Arm<None, uint?>(0, NullPointer, _ => null, _ => new None());

    /// <summary><c>PRINTER_CONTAINER</c>: the level, then the union that it selects.</summary>
    public static readonly NdrType<Container> Ndr = Struct<Container>()
        .Field(
            U32,
            _ => 0u,
            (_, v) =>
            {
                if (v != 0)
                {
                    throw new WireFormatException($"PRINTER_CONTAINER: level {v} is not described");
                }
            })
        .Field(Arms, c => c.Settings, (c, v) => c.Settings = v);

    private PrinterSettings()
    {
    }

    /// <summary>A null <c>PRINTER_INFO_STRESS</c>.</summary>
    public sealed record None : PrinterSettings;

    /// <summary>The structure around the union.</summary>
    public sealed class Container
    {
        public PrinterSettings Settings { get; set; } = new None();
    }
}

/// <summary>
/// The operations of the print spooler, <c>winspool</c> (MS-RPRN 3.1.4). They return a Win32 error
/// (<see cref="PrintError"/>).
/// </summary>
/// <remarks>
/// Windows serves them over TCP, with <see cref="AuthLevel.PacketPrivacy"/>. It opens the named pipe <see cref="Pipe"/>
/// to remote clients only with the policy "Allow Print Spooler to accept client connections".
/// <para>
/// The operations that fill a buffer take one of the size to fill, or null for a size of 0. When it is too small, they
/// fail with <see cref="PrintError.InsufficientBuffer"/> and tell the size needed.
/// </para>
/// </remarks>
public static class PrintSystem
{
    /// <summary>The named pipe.</summary>
    public const string Pipe = "spoolss";

    /// <summary>The environment of the drivers of 64-bit Windows.</summary>
    public const string EnvironmentX64 = "Windows x64";

    public static readonly SyntaxId Interface = new("12345678-1234-abcd-ef00-0123456789ab", 1, 0);

    /// <summary>
    /// <c>RpcEnumPrinters</c>: a buffer for <see cref="PrinterSummary.DecodeAll"/> at level 1 and
    /// <see cref="PrinterInfo.DecodeAll"/> at level 2.
    /// </summary>
    public static readonly RpcOperation<
        (uint Flags, string? Name, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumPrinters =
        new(
            Interface,
            0,
            "RpcEnumPrinters",
            Parameters(U32, Unique(WideString), U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

    /// <summary><c>RpcOpenPrinter</c>: a printer, or the print server for <c>\\server</c> or null.</summary>
    public static readonly RpcOperation<
        (string? PrinterName, string? DataType, DeviceModeContainer DeviceMode, uint Access),
        (ContextHandle Printer, uint Error)> OpenPrinter =
        new(
            Interface,
            1,
            "RpcOpenPrinter",
            Parameters(Unique(WideString), Unique(WideString), DeviceModeContainer.Ndr, U32),
            Parameters(ContextHandle.Ndr, U32));

    /// <summary><c>RpcSetJob</c>: gives a command about a job.</summary>
    public static readonly RpcOperation<SetJobRequest, uint> SetJob =
        new(Interface, 2, "RpcSetJob", SetJobRequest.Ndr, Parameters(U32));

    /// <summary><c>RpcGetJob</c>: at level 4, a buffer for <see cref="PrintJobDetails.DecodeAll"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Printer, uint JobId, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Error)> GetJob =
        new(
            Interface,
            3,
            "RpcGetJob",
            Parameters(ContextHandle.Ndr, U32, U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32));

    /// <summary>
    /// <c>RpcEnumJobs</c>: a buffer for <see cref="PrintJob.DecodeAll"/> at level 1 and
    /// <see cref="PrintJobDetails.DecodeAll"/> at level 4.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Printer, uint First, uint Count, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumJobs =
        new(
            Interface,
            4,
            "RpcEnumJobs",
            Parameters(ContextHandle.Ndr, U32, U32, U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

    /// <summary><c>RpcSetPrinter</c>: gives a command about a printer.</summary>
    public static readonly RpcOperation<SetPrinterRequest, uint> SetPrinter =
        new(Interface, 7, "RpcSetPrinter", SetPrinterRequest.Ndr, Parameters(U32));

    /// <summary><c>RpcGetPrinter</c>: at level 2, a buffer for <see cref="PrinterInfo.DecodeAll"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Printer, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Error)> GetPrinter =
        new(
            Interface,
            8,
            "RpcGetPrinter",
            Parameters(ContextHandle.Ndr, U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32));

    /// <summary>
    /// <c>RpcEnumPrinterDrivers</c>: a buffer for <see cref="PrinterDriver.DecodeAll"/> at level 2 and
    /// <see cref="PrinterDriverDetails.DecodeAll"/> at level 6.
    /// </summary>
    public static readonly RpcOperation<
        (string? ServerName, string? Environment, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumPrinterDrivers =
        new(
            Interface,
            10,
            "RpcEnumPrinterDrivers",
            Parameters(Unique(WideString), Unique(WideString), U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

    /// <summary><c>RpcStartDocPrinter</c>: the ID of a new job.</summary>
    public static readonly RpcOperation<
        (ContextHandle Printer, DocumentInfo.Container Document), (uint JobId, uint Error)> StartDocument =
        new(
            Interface,
            17,
            "RpcStartDocPrinter",
            Parameters(ContextHandle.Ndr, DocumentInfo.Ndr),
            Parameters(U32, U32));

    /// <summary><c>RpcAbortPrinter</c>: deletes the job started on the handle.</summary>
    public static readonly RpcOperation<ContextHandle, uint> AbortPrinter =
        new(Interface, 21, "RpcAbortPrinter", Parameters(ContextHandle.Ndr), Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (ContextHandle Printer, uint Error)> ClosePrinter =
        new(Interface, 29, "RpcClosePrinter", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    /// <summary>
    /// <c>RpcEnumPorts</c>: a buffer for <see cref="DecodePorts"/> at level 1 and <see cref="PrinterPort.DecodeAll"/>
    /// at level 2.
    /// </summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumPorts =
        new(
            Interface,
            35,
            "RpcEnumPorts",
            Parameters(Unique(WideString), U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number.
    /// </summary>
    /// <remarks>
    /// The change notifications act: they have the server connect to a computer that the client names, which can be
    /// used to steal the authentication of the server.
    /// </remarks>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            EnumPrinters.Opnum,
            OpenPrinter.Opnum,
            GetJob.Opnum,
            EnumJobs.Opnum,
            GetPrinter.Opnum,
            EnumPrinterDrivers.Opnum,
            11, // RpcGetPrinterDriver
            12, // RpcGetPrinterDriverDirectory
            15, // RpcEnumPrintProcessors
            16, // RpcGetPrintProcessorDirectory
            26, // RpcGetPrinterData
            28, // RpcWaitForPrinterChange
            ClosePrinter.Opnum,
            32, // RpcGetForm
            34, // RpcEnumForms
            EnumPorts.Opnum,
            36, // RpcEnumMonitors
            40, // RpcCreatePrinterIC
            42, // RpcDeletePrinterIC
            51, // RpcEnumPrintProcessorDatatypes
            53, // RpcGetPrinterDriver2
            69, // RpcOpenPrinterEx
            72, // RpcEnumPrinterData
            78, // RpcGetPrinterDataEx
            79, // RpcEnumPrinterDataEx
            80, // RpcEnumPrinterKey
            87, // RpcEnumPerMachineConnections
            102, // RpcGetCorePrinterDrivers
            104, // RpcGetPrinterDriverPackagePath
            110, // RpcGetJobNamedPropertyValue
            113, // RpcEnumJobNamedProperties
            120, // RpcIppGetJobAttributes
            122, // RpcIppGetPrinterAttributes
        ],
        [
            SetJob.Opnum,
            5, // RpcAddPrinter
            6, // RpcDeletePrinter
            SetPrinter.Opnum,
            9, // RpcAddPrinterDriver
            13, // RpcDeletePrinterDriver
            14, // RpcAddPrintProcessor
            StartDocument.Opnum,
            18, // RpcStartPagePrinter
            19, // RpcWritePrinter
            20, // RpcEndPagePrinter
            AbortPrinter.Opnum,
            22, // RpcReadPrinter, which gives the contents of the documents
            23, // RpcEndDocPrinter
            24, // RpcAddJob
            25, // RpcScheduleJob
            27, // RpcSetPrinterData
            30, // RpcAddForm
            31, // RpcDeleteForm
            33, // RpcSetForm
            39, // RpcDeletePort
            41, // RpcPlayGdiScriptOnPrinterIC
            46, // RpcAddMonitor
            47, // RpcDeleteMonitor
            48, // RpcDeletePrintProcessor
            52, // RpcResetPrinter
            56, // RpcFindClosePrinterChangeNotification
            58, // RpcReplyOpenPrinter
            59, // RpcRouterReplyPrinter
            60, // RpcReplyClosePrinter
            61, // RpcAddPortEx
            62, // RpcRemoteFindFirstPrinterChangeNotification
            65, // RpcRemoteFindFirstPrinterChangeNotificationEx
            66, // RpcRouterReplyPrinterEx
            67, // RpcRouterRefreshPrinterChangeNotification
            70, // RpcAddPrinterEx
            71, // RpcSetPort
            73, // RpcDeletePrinterData
            77, // RpcSetPrinterDataEx
            81, // RpcDeletePrinterDataEx
            82, // RpcDeletePrinterKey
            84, // RpcDeletePrinterDriverEx
            85, // RpcAddPerMachineConnection
            86, // RpcDeletePerMachineConnection
            88, // RpcXcvData
            89, // RpcAddPrinterDriverEx
            96, // RpcFlushPrinter
            97, // RpcSendRecvBidiData
            111, // RpcSetJobNamedProperty
            112, // RpcDeleteJobNamedProperty
            116, // RpcLogJobInfoForBranchOffice
            117, // RpcRegeneratePrintDeviceCapabilities
            119, // RpcIppCreateJobOnPrinter
            121, // RpcIppSetJobAttributes
            123, // RpcIppSetPrinterAttributes
        ]);

    /// <summary>Decodes the buffer of <see cref="EnumPorts"/> at level 1 (<c>_PORT_INFO_1</c>).</summary>
    public static IReadOnlyList<string> DecodePorts(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, 4, info => info.Text(0) ?? "");
}
