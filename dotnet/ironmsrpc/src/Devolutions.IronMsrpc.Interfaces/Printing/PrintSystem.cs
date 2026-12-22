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

    /// <summary><c>RpcEnumJobs</c>: a buffer for <see cref="PrintJob.DecodeAll"/> at level 1.</summary>
    public static readonly RpcOperation<
        (ContextHandle Printer, uint First, uint Count, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumJobs =
        new(
            Interface,
            4,
            "RpcEnumJobs",
            Parameters(ContextHandle.Ndr, U32, U32, U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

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
    /// <c>RpcEnumPrinterDrivers</c>: a buffer for <see cref="PrinterDriver.DecodeAll"/> at level 2.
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

    /// <summary><c>RpcEnumPorts</c>: at level 1, a buffer of names.</summary>
    public static readonly RpcOperation<
        (string? ServerName, uint Level, byte[]? Buffer, uint BufferSize),
        (byte[]? Buffer, uint Needed, uint Count, uint Error)> EnumPorts =
        new(
            Interface,
            35,
            "RpcEnumPorts",
            Parameters(Unique(WideString), U32, Unique(ConformantBytes), U32),
            Parameters(Unique(ConformantBytes), U32, U32, U32));

    /// <summary>Decodes the buffer of <see cref="EnumPorts"/> at level 1 (<c>_PORT_INFO_1</c>).</summary>
    public static IReadOnlyList<string> DecodePorts(byte[] buffer, uint count) =>
        InfoBuffer.DecodeAll(buffer, count, 4, info => info.Text(0) ?? "");
}
