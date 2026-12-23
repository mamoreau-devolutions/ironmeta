using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>TS_ALL_PROCESSES_INFO_NT6</c>: a process of the server, with its user.</summary>
public sealed record ServerProcess
{
    internal static readonly NdrType<ServerProcess> Ndr = Create(ProcessInformation.Ndr);

    /// <summary><c>TS_ALL_PROCESSES_INFO</c>, of the older <c>RpcWinStationGetAllProcesses</c>.</summary>
    internal static readonly NdrType<ServerProcess> LegacyNdr = Create(ProcessInformation.LegacyNdr);

    private static NdrType<ServerProcess> Create(NdrType<ProcessInformation> information) => Struct<ServerProcess>()
        .Field(Unique(information), p => p.Information, (p, v) => p.Information = v)
        .Field(U32, p => (uint)(p.UserSid?.Length ?? 0), (_, _) => { })
        .Field(Unique(ConformantBytes), p => p.UserSid, (p, v) => p.UserSid = v);

    public ProcessInformation? Information { get; set; }

    /// <summary>The SID of its user, in its binary form, to look up through the LSA; null if there is none.</summary>
    public byte[]? UserSid { get; set; }
}

/// <summary><c>TS_SYS_PROCESS_INFORMATION_NT6</c>: what a process is and uses. The sizes are in bytes.</summary>
public sealed record ProcessInformation
{
    internal static readonly NdrType<ProcessInformation> Ndr = Create(UnicodeString);

    /// <summary><c>TS_SYS_PROCESS_INFORMATION</c>, which only differs in the counts of the name.</summary>
    internal static readonly NdrType<ProcessInformation> LegacyNdr = Create(new ByteCountedText());

    private static NdrType<ProcessInformation> Create(NdrType<string?> name) => Struct<ProcessInformation>()
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(U32, p => p.ThreadCount, (p, v) => p.ThreadCount = v)
        .Field(Fixed(I64, 3), _ => new long[3], (_, _) => { })
        .Field(WindowsTypes.FileTime, p => p.StartTime, (p, v) => p.StartTime = v)
        .Field(TimeSpanNdr, p => p.UserTime, (p, v) => p.UserTime = v)
        .Field(TimeSpanNdr, p => p.KernelTime, (p, v) => p.KernelTime = v)
        .Field(name, p => p.ImageName, (p, v) => p.ImageName = v?.TrimEnd('\0'))
        .Field(I32, p => p.BasePriority, (p, v) => p.BasePriority = v)
        .Field(U32, p => p.ProcessId, (p, v) => p.ProcessId = v)
        .Field(U32, p => p.ParentProcessId, (p, v) => p.ParentProcessId = v)
        .Field(U32, p => p.HandleCount, (p, v) => p.HandleCount = v)
        .Field(I32, p => p.SessionId, (p, v) => p.SessionId = v)
        .Field(U32, _ => 0u, (_, _) => { })
        .Field(WindowsTypes.UIntPtr, p => p.PeakVirtualSize, (p, v) => p.PeakVirtualSize = v)
        .Field(WindowsTypes.UIntPtr, p => p.VirtualSize, (p, v) => p.VirtualSize = v)
        .Field(U32, p => p.PageFaultCount, (p, v) => p.PageFaultCount = v)
        .Field(U32, p => p.PeakWorkingSetSize, (p, v) => p.PeakWorkingSetSize = v)
        .Field(U32, p => p.WorkingSetSize, (p, v) => p.WorkingSetSize = v)
        .Field(Fixed(WindowsTypes.UIntPtr, 4), p => p.PoolQuotas, (p, v) => p.PoolQuotas = v)
        .Field(WindowsTypes.UIntPtr, p => p.PageFileUsage, (p, v) => p.PageFileUsage = v)
        .Field(WindowsTypes.UIntPtr, p => p.PeakPageFileUsage, (p, v) => p.PeakPageFileUsage = v)
        .Field(WindowsTypes.UIntPtr, p => p.PrivatePageCount, (p, v) => p.PrivatePageCount = v);

    /// <summary>
    /// The name of its image, without a path; null for the idle process. Windows counts the NUL that ends it, which
    /// is not kept.
    /// </summary>
    public string? ImageName { get; set; }

    public uint ProcessId { get; set; }

    public uint ParentProcessId { get; set; }

    public int SessionId { get; set; }

    /// <summary>In UTC.</summary>
    public DateTime? StartTime { get; set; }

    public TimeSpan UserTime { get; set; }

    public TimeSpan KernelTime { get; set; }

    public int BasePriority { get; set; }

    public uint ThreadCount { get; set; }

    public uint HandleCount { get; set; }

    public ulong PeakVirtualSize { get; set; }

    public ulong VirtualSize { get; set; }

    public uint PageFaultCount { get; set; }

    public uint PeakWorkingSetSize { get; set; }

    public uint WorkingSetSize { get; set; }

    /// <summary>The peak and current quotas of the paged pool, then of the non-paged one.</summary>
    public ulong[] PoolQuotas { get; set; } = new ulong[4];

    public ulong PageFileUsage { get; set; }

    public ulong PeakPageFileUsage { get; set; }

    public ulong PrivatePageCount { get; set; }

    private static NdrType<TimeSpan> TimeSpanNdr => Map(I64, (TimeSpan v) => v.Ticks, v => new TimeSpan(v));

    /// <summary>
    /// <c>TS_UNICODE_STRING</c>. Its lengths are in bytes, as those of an <c>RPC_UNICODE_STRING</c>, but the IDL
    /// forgets to halve them (<c>[size_is(MaximumLength), length_is(Length)] PWSTR Buffer</c>): the array has twice
    /// as many characters as the text, and what follows the text is whatever the server had there.
    /// </summary>
    private sealed class ByteCountedText : NdrType<string?>
    {
        private static readonly NdrType<ConformantVaryingArray<ushort>> Buffer = ConformantVarying(U16);

        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, string? value)
        {
            var length = checked((ushort)((value?.Length ?? 0) * 2));
            encoder.Align(Alignment(encoder.Syntax));
            encoder.WriteUInt16(length);
            encoder.WriteUInt16(length);
            encoder.WritePointer(value is not null);
        }

        public override void EncodeDeferred(NdrEncoder encoder, string? value)
        {
            if (value is not null)
            {
                var units = new ushort[value.Length * 2];
                value.AsSpan().CopyTo(MemoryMarshal.Cast<ushort, char>(units.AsSpan()));
                encoder.WriteValue(Buffer, units);
            }
        }

        public override string? DecodeInline(NdrDecoder decoder)
        {
            decoder.Align(Alignment(decoder.Syntax));
            var length = decoder.ReadUInt16();
            var maximum = decoder.ReadUInt16();
            if (length > maximum)
            {
                throw new WireFormatException($"TS_UNICODE_STRING: Length {length} is above MaximumLength {maximum}");
            }

            decoder.Defer(decoder.ReadPointer() != 0 ? (1ul << 32) | ((uint)maximum << 16) | length : 0);
            return null;
        }

        public override void DecodeDeferred(NdrDecoder decoder, ref string? value)
        {
            var state = decoder.TakeDeferred();
            if (state == 0)
            {
                return;
            }

            var buffer = decoder.ReadValue(Buffer);
            var length = (ushort)state;
            if (buffer.MaximumCount != (ushort)(state >> 16) || buffer.Items.Length != length || buffer.Offset != 0)
            {
                throw new WireFormatException(
                    $"TS_UNICODE_STRING: {buffer.Items.Length} of {buffer.MaximumCount} characters, "
                    + $"for lengths of {length} of "
                    + $"{(ushort)(state >> 16)}");
            }

            value = new string(MemoryMarshal.Cast<ushort, char>(buffer.Items.AsSpan(0, length / 2)));
        }
    }
}
