using System.Buffers.Binary;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Ndr;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Registry;

/// <summary>The predefined keys (MS-RRP 3.1.1.7).</summary>
public enum RegistryRoot
{
    /// <summary><c>HKEY_CLASSES_ROOT</c>.</summary>
    ClassesRoot,

    /// <summary><c>HKEY_CURRENT_USER</c>, of the user who makes the call.</summary>
    CurrentUser,

    /// <summary><c>HKEY_LOCAL_MACHINE</c>.</summary>
    LocalMachine,

    /// <summary><c>HKEY_PERFORMANCE_DATA</c>. The performance keys only have values, and take no access.</summary>
    PerformanceData,

    /// <summary><c>HKEY_USERS</c>.</summary>
    Users,

    /// <summary><c>HKEY_CURRENT_CONFIG</c>.</summary>
    CurrentConfig,

    /// <summary><c>HKEY_PERFORMANCE_TEXT</c>.</summary>
    PerformanceText,

    /// <summary><c>HKEY_PERFORMANCE_NLSTEXT</c>.</summary>
    PerformanceNlsText,
}

/// <summary><c>REGSAM</c>: what a handle to a key allows (MS-RRP 2.2.3).</summary>
[Flags]
public enum RegistryAccess : uint
{
    None = 0,
    QueryValue = 0x0000_0001,

    /// <summary>Create, set and delete values.</summary>
    SetValue = 0x0000_0002,
    CreateSubKey = 0x0000_0004,
    EnumerateSubKeys = 0x0000_0008,
    Notify = 0x0000_0010,
    CreateLink = 0x0000_0020,

    /// <summary>Use the 64-bit view of the registry, the default of a 64-bit server.</summary>
    Wow64Key64 = 0x0000_0100,

    /// <summary>Use the 32-bit view (<c>WOW6432Node</c>) of a 64-bit server.</summary>
    Wow64Key32 = 0x0000_0200,
    Delete = 0x0001_0000,

    /// <summary>Read the security descriptor.</summary>
    ReadControl = 0x0002_0000,
    WriteDacl = 0x0004_0000,
    WriteOwner = 0x0008_0000,

    /// <summary>Read the audit list of the security descriptor. Needs a privilege.</summary>
    AccessSystemSecurity = 0x0100_0000,
    MaximumAllowed = 0x0200_0000,

    /// <summary><c>KEY_READ</c>.</summary>
    Read = ReadControl | QueryValue | EnumerateSubKeys | Notify,

    /// <summary><c>KEY_WRITE</c>.</summary>
    Write = ReadControl | SetValue | CreateSubKey,

    /// <summary><c>KEY_ALL_ACCESS</c>.</summary>
    AllAccess = Read | Write | CreateLink | Delete | WriteDacl | WriteOwner,
}

/// <summary>How a key is created (MS-RRP 3.1.1.2 and 3.1.5.7).</summary>
[Flags]
public enum RegistryKeyOptions : uint
{
    /// <summary>The key and its values are kept on disk.</summary>
    None = 0,

    /// <summary>The key is lost when the server restarts. Its subkeys must be volatile too.</summary>
    Volatile = 0x01,

    /// <summary>The key is a symbolic link.</summary>
    CreateLink = 0x02,

    /// <summary>Use the backup and restore privileges of the caller, rather than the access asked for.</summary>
    BackupRestore = 0x04,

    /// <summary>Open a symbolic link itself, not its target.</summary>
    OpenLink = 0x08,
}

/// <summary><c>SECURITY_INFORMATION</c>: the parts of a security descriptor (MS-RRP 2.2.9).</summary>
[Flags]
public enum RegistrySecurityParts : uint
{
    None = 0,
    Owner = 0x1,
    Group = 0x2,
    Dacl = 0x4,

    /// <summary>Needs <see cref="RegistryAccess.AccessSystemSecurity"/>.</summary>
    Sacl = 0x8,
}

/// <summary>The Win32 errors that the operations return most.</summary>
public static class RegistryStatus
{
    public const uint Success = 0;

    /// <summary>There is no such key or value.</summary>
    public const uint FileNotFound = 2;

    /// <summary>Also for deleting a key that has subkeys.</summary>
    public const uint AccessDenied = 5;
    public const uint InvalidParameter = 87;
    public const uint InsufficientBuffer = 122;

    /// <summary><c>ERROR_ALREADY_EXISTS</c>.</summary>
    public const uint AlreadyExists = 183;
    public const uint MoreData = 234;
    public const uint NoMoreItems = 259;

    /// <summary><c>ERROR_KEY_DELETED</c>: the key was deleted while the handle was open.</summary>
    public const uint KeyDeleted = 1018;

    /// <summary><c>ERROR_CHILD_MUST_BE_VOLATILE</c>.</summary>
    public const uint ChildMustBeVolatile = 1021;
}

/// <summary><c>REG_VALUE_TYPE</c> (MS-RRP 3.1.1.5).</summary>
public enum RegistryValueType : uint
{
    None = 0,

    /// <summary><c>REG_SZ</c>.</summary>
    String = 1,

    /// <summary><c>REG_EXPAND_SZ</c>: a string with references to environment variables.</summary>
    ExpandString = 2,
    Binary = 3,

    /// <summary><c>REG_DWORD</c>.</summary>
    UInt32 = 4,

    /// <summary><c>REG_DWORD_BIG_ENDIAN</c>.</summary>
    UInt32BigEndian = 5,

    /// <summary><c>REG_LINK</c>: the target of a symbolic link.</summary>
    Link = 6,

    /// <summary><c>REG_MULTI_SZ</c>.</summary>
    MultiString = 7,
    ResourceList = 8,
    FullResourceDescriptor = 9,
    ResourceRequirementsList = 10,

    /// <summary><c>REG_QWORD</c>.</summary>
    UInt64 = 11,
}

/// <summary>
/// The type and the data of a value. Nothing holds the data to the type: the conversions return null for a value of
/// another type, or malformed.
/// </summary>
public sealed class RegistryValue(RegistryValueType type, byte[] data)
{
    public RegistryValueType Type { get; } = type;

    public byte[] Data { get; } = data ?? throw new ArgumentNullException(nameof(data));

    public static RegistryValue FromString(string text) => new(RegistryValueType.String, Terminated(text));

    /// <summary>A string with references to environment variables, such as <c>%TEMP%</c>.</summary>
    public static RegistryValue FromExpandString(string text) => new(RegistryValueType.ExpandString, Terminated(text));

    /// <summary>A list of strings. An empty one would end the list early for its readers.</summary>
    public static RegistryValue FromStrings(IEnumerable<string> strings)
    {
        ArgumentNullException.ThrowIfNull(strings);
        return new(RegistryValueType.MultiString, [.. strings.SelectMany(Terminated), 0, 0]);
    }

    public static RegistryValue FromUInt32(uint value)
    {
        var data = new byte[4];
        BinaryPrimitives.WriteUInt32LittleEndian(data, value);
        return new(RegistryValueType.UInt32, data);
    }

    public static RegistryValue FromUInt64(ulong value)
    {
        var data = new byte[8];
        BinaryPrimitives.WriteUInt64LittleEndian(data, value);
        return new(RegistryValueType.UInt64, data);
    }

    public static RegistryValue FromBinary(byte[] data) => new(RegistryValueType.Binary, data);

    /// <summary>
    /// The text of a <see cref="RegistryValueType.String"/> or a <see cref="RegistryValueType.ExpandString"/> (which is
    /// not expanded), up to its first NUL.
    /// </summary>
    public string? AsString() => Type is RegistryValueType.String or RegistryValueType.ExpandString
        ? WindowsTypes.Text(MemoryMarshal.Cast<byte, ushort>(Data))
        : null;

    /// <summary>The strings of a <see cref="RegistryValueType.MultiString"/>, without the empty ones.</summary>
    public IReadOnlyList<string>? AsStrings() => Type == RegistryValueType.MultiString
        ? new string(MemoryMarshal.Cast<byte, char>(Data)).Split('\0', StringSplitOptions.RemoveEmptyEntries)
        : null;

    public uint? AsUInt32() => Type == RegistryValueType.UInt32 && Data.Length == 4
        ? BinaryPrimitives.ReadUInt32LittleEndian(Data)
        : null;

    public ulong? AsUInt64() => Type == RegistryValueType.UInt64 && Data.Length == 8
        ? BinaryPrimitives.ReadUInt64LittleEndian(Data)
        : null;

    private static byte[] Terminated(string text)
    {
        ArgumentNullException.ThrowIfNull(text);
        return MemoryMarshal.AsBytes((text + '\0').AsSpan()).ToArray();
    }
}

/// <summary>A value of a key, with its name: empty for the default value.</summary>
public readonly record struct RegistryNamedValue(string Name, RegistryValue Value);

/// <summary>A subkey, from an enumeration.</summary>
/// <param name="Name">Its name under its parent.</param>
/// <param name="Class">Almost always empty.</param>
/// <param name="LastWriteTime">In UTC.</param>
public sealed record RegistrySubKey(string Name, string Class, DateTime? LastWriteTime);

/// <summary>What a key holds. Lengths are in characters, sizes in bytes.</summary>
public sealed record RegistryKeyInformation
{
    public string Class { get; set; } = "";

    public uint SubKeyCount { get; set; }

    public uint MaxSubKeyLength { get; set; }

    public uint MaxClassLength { get; set; }

    public uint ValueCount { get; set; }

    public uint MaxValueNameLength { get; set; }

    public uint MaxValueSize { get; set; }

    public uint SecurityDescriptorSize { get; set; }

    /// <summary>In UTC.</summary>
    public DateTime? LastWriteTime { get; set; }
}

/// <summary>
/// <c>RRP_UNICODE_STRING</c> (MS-RRP 2.2.4): a string whose <c>Length</c> counts its terminator, which is transmitted;
/// or no string, but room for the server to return one. Its default is the null string.
/// </summary>
public readonly record struct RrpString
{
    public static readonly NdrType<RrpString> Ndr = new StringType();

    /// <summary>A string, with room for <paramref name="capacity"/> characters if that is more than it needs.</summary>
    public RrpString(string? text, int capacity = 0)
    {
        ArgumentOutOfRangeException.ThrowIfNegative(capacity);
        Text = text;
        Capacity = Math.Max(capacity, text is null ? 0 : text.Length + 1);
    }

    /// <summary>The string without its terminator, or null.</summary>
    public string? Text { get; }

    /// <summary>The characters that the buffer has room for, the terminator included.</summary>
    public int Capacity { get; }

    public static implicit operator RrpString(string? text) => new(text);

    /// <summary>Room for <paramref name="capacity"/> characters, the terminator included.</summary>
    public static RrpString Room(int capacity) => new(null, capacity);

    public override string ToString() => Text ?? "";

    private sealed class StringType : NdrType<RrpString>
    {
        public override int Alignment(NdrSyntax syntax) => syntax.PointerSize();

        public override void EncodeInline(NdrEncoder encoder, RrpString value)
        {
            if (value.Capacity > ushort.MaxValue / 2)
            {
                throw new ArgumentException(
                    $"{value.Capacity} characters do not fit an RRP_UNICODE_STRING", nameof(value));
            }

            encoder.Align(Alignment(encoder.Syntax));
            encoder.WriteUInt16((ushort)(Count(value) * 2));
            encoder.WriteUInt16((ushort)(value.Capacity * 2));
            encoder.WritePointer(value.Capacity > 0);
        }

        public override void EncodeDeferred(NdrEncoder encoder, RrpString value)
        {
            if (value.Capacity == 0)
            {
                return;
            }

            encoder.WriteCount(value.Capacity);
            encoder.WriteCount(0);
            encoder.WriteCount(Count(value));
            if (value.Text is not null)
            {
                encoder.WriteBytes(MemoryMarshal.AsBytes((value.Text + '\0').AsSpan()));
            }
        }

        public override RrpString DecodeInline(NdrDecoder decoder)
        {
            decoder.Align(Alignment(decoder.Syntax));
            var length = decoder.ReadUInt16();
            var maximum = decoder.ReadUInt16();

            // The deferred phase holds the counts of the buffer to the lengths.
            decoder.Defer(decoder.ReadPointer() == 0 ? 0 : 1ul << 32 | (uint)(maximum / 2) << 16 | (uint)(length / 2));
            return default;
        }

        public override void DecodeDeferred(NdrDecoder decoder, ref RrpString value)
        {
            var state = decoder.TakeDeferred();
            if (state == 0)
            {
                return;
            }

            var (maximum, offset, count) = (decoder.ReadCount(), decoder.ReadCount(), decoder.ReadCount());
            if (offset != 0 || count > maximum || maximum != (ushort)(state >> 16) || count != (ushort)state)
            {
                throw new WireFormatException("RRP_UNICODE_STRING: the counts do not match the lengths");
            }

            // The units are kept as they are, except for the terminator: a name may hold a NUL or half a surrogate
            // pair, and must not pass for another.
            var text = MemoryMarshal.Cast<byte, char>(decoder.ReadBytes(count * 2));
            value = new RrpString(
                count == 0 ? null : new string(text[^1] == '\0' ? text[..^1] : text), (int)maximum);
        }

        private static int Count(RrpString value) => value.Text is null ? 0 : value.Text.Length + 1;
    }
}

/// <summary>
/// <c>RPC_SECURITY_DESCRIPTOR</c> (MS-RRP 2.2.8): a self-relative security descriptor, in a buffer of
/// <see cref="BufferSize"/> bytes.
/// </summary>
public sealed class RpcSecurityDescriptor
{
    public static readonly NdrType<RpcSecurityDescriptor> Ndr = Struct<RpcSecurityDescriptor>()
        .Field(Unique(ConformantVarying(U8)), d => d.Descriptor, (d, v) => d.Descriptor = v)
        .Field(U32, d => d.BufferSize, (d, v) => d.BufferSize = v)
        .Field(U32, d => d.Size, (d, v) => d.Size = v);

    public ConformantVaryingArray<byte>? Descriptor { get; set; }

    /// <summary>
    /// <c>cbInSecurityDescriptor</c>. With <see cref="RegistryStatus.InsufficientBuffer"/>, the size that the
    /// descriptor needs.
    /// </summary>
    public uint BufferSize { get; set; }

    /// <summary><c>cbOutSecurityDescriptor</c>: how much of the buffer is used.</summary>
    public uint Size { get; set; }
}

/// <summary><c>RPC_SECURITY_ATTRIBUTES</c> (MS-RRP 2.2.7): the security of a new key.</summary>
public sealed class RpcSecurityAttributes
{
    public static readonly NdrType<RpcSecurityAttributes> Ndr = Struct<RpcSecurityAttributes>()
        .Field(U32, a => a.Length, (a, v) => a.Length = v)
        .Field(RpcSecurityDescriptor.Ndr, a => a.Descriptor, (a, v) => a.Descriptor = v)
        .Field(Bool, a => a.InheritHandle, (a, v) => a.InheritHandle = v);

    public uint Length { get; set; }

    public RpcSecurityDescriptor Descriptor { get; set; } = new();

    public bool InheritHandle { get; set; }
}

/// <summary>
/// <c>FILETIME</c> as two 32-bit halves, so aligned to 4 bytes, unlike <see cref="WindowsTypes.FileTime"/>.
/// </summary>
internal sealed class FileTimeType : NdrType<long>
{
    public static readonly FileTimeType Instance = new();

    public override int Alignment(NdrSyntax syntax) => 4;

    public override void EncodeInline(NdrEncoder encoder, long value)
    {
        encoder.WriteUInt32((uint)value);
        encoder.WriteUInt32((uint)(value >> 32));
    }

    public override long DecodeInline(NdrDecoder decoder)
    {
        var low = decoder.ReadUInt32();
        return (long)decoder.ReadUInt32() << 32 | low;
    }
}
