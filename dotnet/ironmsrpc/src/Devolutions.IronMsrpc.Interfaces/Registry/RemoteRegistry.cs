using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Registry;

/// <summary>What <c>BaseRegQueryInfoKey</c> returns.</summary>
public sealed class QueryInfoKeyResponse
{
    internal static readonly NdrParameters<QueryInfoKeyResponse> Ndr = ParametersOf<QueryInfoKeyResponse>()
        .With(RrpString.Ndr, r => r.Information.Class, (r, v) => r.Information.Class = v.ToString())
        .With(U32, r => r.Information.SubKeyCount, (r, v) => r.Information.SubKeyCount = v)
        .With(U32, r => r.Information.MaxSubKeyLength, (r, v) => r.Information.MaxSubKeyLength = v)
        .With(U32, r => r.Information.MaxClassLength, (r, v) => r.Information.MaxClassLength = v)
        .With(U32, r => r.Information.ValueCount, (r, v) => r.Information.ValueCount = v)
        .With(U32, r => r.Information.MaxValueNameLength, (r, v) => r.Information.MaxValueNameLength = v)
        .With(U32, r => r.Information.MaxValueSize, (r, v) => r.Information.MaxValueSize = v)
        .With(U32, r => r.Information.SecurityDescriptorSize, (r, v) => r.Information.SecurityDescriptorSize = v)
        .With(
            FileTimeType.Instance,
            r => r.Information.LastWriteTime?.ToFileTimeUtc() ?? 0,
            (r, v) => r.Information.LastWriteTime = WindowsTypes.ToFileTime(v))
        .With(U32, r => r.Status, (r, v) => r.Status = v);

    public RegistryKeyInformation Information { get; set; } = new();

    public uint Status { get; set; }
}

/// <summary>
/// The operations of <c>winreg</c>, the remote registry (MS-RRP 3.1.5), on the named pipe <see cref="Pipe"/>, which the
/// service <c>RemoteRegistry</c> serves. The statuses are Win32 errors (<see cref="RegistryStatus"/>).
/// </summary>
public static class RemoteRegistry
{
    public const string Pipe = "winreg";

    /// <summary>The most data of a value that one call returns: the <c>range</c> of the IDL.</summary>
    public const uint MaxDataSize = 0x400_0000;

    /// <summary>The most levels of keys that Windows allows.</summary>
    public const int MaxDepth = 512;

    public static readonly SyntaxId Interface = new("338cd001-2244-31f1-aaaa-900038001003", 1, 0);

    /// <summary>
    /// The operations that open the predefined keys. The server name is a pointer to one character, which servers
    /// ignore.
    /// </summary>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenClassesRoot =
        OpenRootOperation(0, "OpenClassesRoot");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenCurrentUser =
        OpenRootOperation(1, "OpenCurrentUser");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenLocalMachine =
        OpenRootOperation(2, "OpenLocalMachine");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenPerformanceData =
        OpenRootOperation(3, "OpenPerformanceData");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenUsers =
        OpenRootOperation(4, "OpenUsers");

    public static readonly RpcOperation<ContextHandle, (ContextHandle Key, uint Status)> CloseKey =
        new(Interface, 5, "BaseRegCloseKey", KeyRequest, KeyResponse);

    /// <summary><c>BaseRegCreateKey</c>. The disposition is 1 for a new key, 2 for one that existed.</summary>
    public static readonly RpcOperation<
        (ContextHandle Key, RrpString SubKey, RrpString Class, uint Options, uint DesiredAccess,
            RpcSecurityAttributes? SecurityAttributes, uint? Disposition),
        (ContextHandle Key, uint? Disposition, uint Status)> CreateKey =
        new(
            Interface,
            6,
            "BaseRegCreateKey",
            Parameters(
                ContextHandle.Ndr,
                RrpString.Ndr,
                RrpString.Ndr,
                U32,
                U32,
                Unique(RpcSecurityAttributes.Ndr),
                UniqueValue(U32)),
            Parameters(ContextHandle.Ndr, UniqueValue(U32), U32));

    public static readonly RpcOperation<(ContextHandle Key, RrpString SubKey), uint> DeleteKey =
        new(Interface, 7, "BaseRegDeleteKey", Parameters(ContextHandle.Ndr, RrpString.Ndr), Parameters(U32));

    public static readonly RpcOperation<(ContextHandle Key, RrpString Name), uint> DeleteValue =
        new(Interface, 8, "BaseRegDeleteValue", Parameters(ContextHandle.Ndr, RrpString.Ndr), Parameters(U32));

    /// <summary><c>BaseRegEnumKey</c>. The strings of the request are room for those of the response.</summary>
    public static readonly RpcOperation<
        (ContextHandle Key, uint Index, RrpString Name, RrpString? Class, long? LastWriteTime),
        (RrpString Name, RrpString? Class, long? LastWriteTime, uint Status)> EnumKey =
        new(
            Interface,
            9,
            "BaseRegEnumKey",
            Parameters(
                ContextHandle.Ndr,
                U32,
                RrpString.Ndr,
                UniqueValue(RrpString.Ndr),
                UniqueValue(FileTimeType.Instance)),
            Parameters(RrpString.Ndr, UniqueValue(RrpString.Ndr), UniqueValue(FileTimeType.Instance), U32));

    /// <summary>
    /// <c>BaseRegEnumValue</c>. The request has room for the name and the data. <c>Size</c> is the size of the buffer,
    /// or what the data needs; <c>Length</c> is how much of it is transmitted.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Key, uint Index, RrpString Name, uint? Type, ConformantVaryingArray<byte>? Data, uint? Size,
            uint? Length),
        (RrpString Name, uint? Type, ConformantVaryingArray<byte>? Data, uint? Size, uint? Length, uint Status)>
        EnumValue =
        new(
            Interface,
            10,
            "BaseRegEnumValue",
            Parameters(
                ContextHandle.Ndr,
                U32,
                RrpString.Ndr,
                UniqueValue(U32),
                DataNdr,
                UniqueValue(U32),
                UniqueValue(U32)),
            Parameters(RrpString.Ndr, UniqueValue(U32), DataNdr, UniqueValue(U32), UniqueValue(U32), U32));

    public static readonly RpcOperation<ContextHandle, uint> FlushKey =
        new(Interface, 11, "BaseRegFlushKey", KeyRequest, Parameters(U32));

    /// <summary><c>BaseRegGetKeySecurity</c>. The descriptor of the request is room for that of the response.</summary>
    public static readonly RpcOperation<
        (ContextHandle Key, uint SecurityInformation, RpcSecurityDescriptor Descriptor),
        (RpcSecurityDescriptor Descriptor, uint Status)> GetKeySecurity =
        new(
            Interface,
            12,
            "BaseRegGetKeySecurity",
            Parameters(ContextHandle.Ndr, U32, RpcSecurityDescriptor.Ndr),
            Parameters(RpcSecurityDescriptor.Ndr, U32));

    public static readonly RpcOperation<
        (ContextHandle Key, RrpString SubKey, uint Options, uint DesiredAccess),
        (ContextHandle Key, uint Status)> OpenKey =
        new(Interface, 15, "BaseRegOpenKey", Parameters(ContextHandle.Ndr, RrpString.Ndr, U32, U32), KeyResponse);

    /// <summary><c>BaseRegQueryInfoKey</c>. The class of the request is room for that of the response.</summary>
    public static readonly RpcOperation<(ContextHandle Key, RrpString Class), QueryInfoKeyResponse> QueryInfoKey =
        new(
            Interface,
            16,
            "BaseRegQueryInfoKey",
            Parameters(ContextHandle.Ndr, RrpString.Ndr),
            QueryInfoKeyResponse.Ndr);

    /// <summary><c>BaseRegQueryValue</c>, with the buffer of <see cref="EnumValue"/>.</summary>
    public static readonly RpcOperation<
        (ContextHandle Key, RrpString Name, uint? Type, ConformantVaryingArray<byte>? Data, uint? Size, uint? Length),
        (uint? Type, ConformantVaryingArray<byte>? Data, uint? Size, uint? Length, uint Status)> QueryValue =
        new(
            Interface,
            17,
            "BaseRegQueryValue",
            Parameters(
                ContextHandle.Ndr, RrpString.Ndr, UniqueValue(U32), DataNdr, UniqueValue(U32), UniqueValue(U32)),
            Parameters(UniqueValue(U32), DataNdr, UniqueValue(U32), UniqueValue(U32), U32));

    /// <summary><c>BaseRegSetValue</c>. <c>Size</c> is the size of the data.</summary>
    public static readonly RpcOperation<
        (ContextHandle Key, RrpString Name, uint Type, byte[] Data, uint Size), uint> SetValue =
        new(
            Interface,
            22,
            "BaseRegSetValue",
            Parameters(ContextHandle.Ndr, RrpString.Ndr, U32, ConformantBytes, U32),
            Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (uint Version, uint Status)> GetVersion =
        new(Interface, 26, "BaseRegGetVersion", KeyRequest, Parameters(U32, U32));

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenCurrentConfig =
        OpenRootOperation(27, "OpenCurrentConfig");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenPerformanceText =
        OpenRootOperation(32, "OpenPerformanceText");

    /// <inheritdoc cref="OpenClassesRoot"/>
    public static readonly RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenPerformanceNlsText =
        OpenRootOperation(33, "OpenPerformanceNlsText");

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number, and so are the shutdowns of <see cref="RemoteShutdown.RegistryShutdown"/>, which is the same interface.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            OpenClassesRoot.Opnum,
            OpenCurrentUser.Opnum,
            OpenLocalMachine.Opnum,
            OpenPerformanceData.Opnum,
            OpenUsers.Opnum,
            CloseKey.Opnum,
            EnumKey.Opnum,
            EnumValue.Opnum,
            GetKeySecurity.Opnum,
            OpenKey.Opnum,
            QueryInfoKey.Opnum,
            QueryValue.Opnum,
            GetVersion.Opnum,
            OpenCurrentConfig.Opnum,
            29, // BaseRegQueryMultipleValues
            OpenPerformanceText.Opnum,
            OpenPerformanceNlsText.Opnum,
            34, // BaseRegQueryMultipleValues2
        ],
        [
            CreateKey.Opnum,
            DeleteKey.Opnum,
            DeleteValue.Opnum,
            FlushKey.Opnum,
            13, // BaseRegLoadKey
            18, // BaseRegReplaceKey
            19, // BaseRegRestoreKey
            20, // BaseRegSaveKey, which writes a file on the server
            21, // BaseRegSetKeySecurity
            SetValue.Opnum,
            23, // BaseRegUnLoadKey
            24, // BaseInitiateSystemShutdown
            RemoteShutdown.RegistryShutdown.AbortSystemShutdown.Opnum,
            RemoteShutdown.RegistryShutdown.InitiateSystemShutdownEx.Opnum,
            31, // BaseRegSaveKeyEx
            35, // BaseRegDeleteKeyEx
        ]);

    private static NdrParameters<ContextHandle> KeyRequest => Parameters(ContextHandle.Ndr);

    private static NdrParameters<(ContextHandle Key, uint Status)> KeyResponse => Parameters(ContextHandle.Ndr, U32);

    private static NdrType<ConformantVaryingArray<byte>?> DataNdr =>
        Ranged(Unique(ConformantVarying(U8)), 0, MaxDataSize);

    /// <summary>The operation that opens a predefined key.</summary>
    public static RpcOperation<(ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenRoot(
        RegistryRoot root) => root switch
        {
            RegistryRoot.ClassesRoot => OpenClassesRoot,
            RegistryRoot.CurrentUser => OpenCurrentUser,
            RegistryRoot.LocalMachine => OpenLocalMachine,
            RegistryRoot.PerformanceData => OpenPerformanceData,
            RegistryRoot.Users => OpenUsers,
            RegistryRoot.CurrentConfig => OpenCurrentConfig,
            RegistryRoot.PerformanceText => OpenPerformanceText,
            RegistryRoot.PerformanceNlsText => OpenPerformanceNlsText,
            _ => throw new ArgumentOutOfRangeException(nameof(root), root, null),
        };

    private static RpcOperation<
        (ushort? ServerName, uint DesiredAccess), (ContextHandle Key, uint Status)> OpenRootOperation(
        ushort opnum, string name) =>
        new(Interface, opnum, name, Parameters(UniqueValue(U16), U32), KeyResponse);
}
