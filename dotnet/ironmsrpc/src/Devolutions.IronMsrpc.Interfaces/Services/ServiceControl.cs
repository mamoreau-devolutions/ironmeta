using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.Services;

/// <summary>The parameters of <see cref="ServiceControl.CreateService"/>.</summary>
/// <remarks>Not a record, whose <c>ToString</c> would show the password.</remarks>
public sealed class CreateServiceRequest
{
    internal static readonly NdrParameters<CreateServiceRequest> Parameters = ParametersOf<CreateServiceRequest>()
        .With(ContextHandle.Ndr, r => r.Manager, (r, v) => r.Manager = v)
        .With(WideString, r => r.ServiceName, (r, v) => r.ServiceName = v)
        .With(Unique(WideString), r => r.DisplayName, (r, v) => r.DisplayName = v)
        .With(U32, r => (uint)r.DesiredAccess, (r, v) => r.DesiredAccess = (ServiceAccess)v)
        .With(U32, r => (uint)r.ServiceType, (r, v) => r.ServiceType = (ServiceType)v)
        .With(U32, r => (uint)r.StartType, (r, v) => r.StartType = (ServiceStartType)v)
        .With(U32, r => (uint)r.ErrorControl, (r, v) => r.ErrorControl = (ServiceErrorControl)v)
        .With(WideString, r => r.BinaryPath, (r, v) => r.BinaryPath = v)
        .With(Unique(WideString), r => r.LoadOrderGroup, (r, v) => r.LoadOrderGroup = v)
        .With(UniqueValue(U32), r => r.TagId, (r, v) => r.TagId = v)
        .With(Unique(ConformantBytes), r => r.Dependencies, (r, v) => r.Dependencies = v)
        .With(U32, r => (uint)(r.Dependencies?.Length ?? 0), (_, _) => { })
        .With(Unique(WideString), r => r.AccountName, (r, v) => r.AccountName = v)
        .With(Unique(ConformantBytes), r => r.Password, (r, v) => r.Password = v)
        .With(U32, r => (uint)(r.Password?.Length ?? 0), (_, _) => { });

    public ContextHandle Manager { get; set; }

    public string ServiceName { get; set; } = "";

    public string? DisplayName { get; set; }

    public ServiceAccess DesiredAccess { get; set; }

    public ServiceType ServiceType { get; set; }

    public ServiceStartType StartType { get; set; }

    public ServiceErrorControl ErrorControl { get; set; }

    public string BinaryPath { get; set; } = "";

    public string? LoadOrderGroup { get; set; }

    public uint? TagId { get; set; }

    /// <summary>UTF-16 names, each with its NUL, then another NUL.</summary>
    public byte[]? Dependencies { get; set; }

    public string? AccountName { get; set; }

    /// <summary>As in <see cref="ChangeServiceConfigRequest.Password"/>.</summary>
    public byte[]? Password { get; set; }
}

/// <summary>The parameters of <see cref="ServiceControl.ChangeServiceConfig"/>.</summary>
/// <remarks>Not a record, whose <c>ToString</c> would show the password.</remarks>
public sealed class ChangeServiceConfigRequest
{
    /// <summary><c>SERVICE_NO_CHANGE</c>: the type, start type or error control stays as it is.</summary>
    public const uint NoChange = 0xFFFF_FFFF;

    internal static readonly NdrParameters<ChangeServiceConfigRequest> Parameters =
        ParametersOf<ChangeServiceConfigRequest>()
            .With(ContextHandle.Ndr, r => r.Service, (r, v) => r.Service = v)
            .With(U32, r => r.ServiceType, (r, v) => r.ServiceType = v)
            .With(U32, r => r.StartType, (r, v) => r.StartType = v)
            .With(U32, r => r.ErrorControl, (r, v) => r.ErrorControl = v)
            .With(Unique(WideString), r => r.BinaryPath, (r, v) => r.BinaryPath = v)
            .With(Unique(WideString), r => r.LoadOrderGroup, (r, v) => r.LoadOrderGroup = v)
            .With(UniqueValue(U32), r => r.TagId, (r, v) => r.TagId = v)
            .With(Unique(ConformantBytes), r => r.Dependencies, (r, v) => r.Dependencies = v)
            .With(U32, r => (uint)(r.Dependencies?.Length ?? 0), (_, _) => { })
            .With(Unique(WideString), r => r.AccountName, (r, v) => r.AccountName = v)
            .With(Unique(ConformantBytes), r => r.Password, (r, v) => r.Password = v)
            .With(U32, r => (uint)(r.Password?.Length ?? 0), (_, _) => { })
            .With(Unique(WideString), r => r.DisplayName, (r, v) => r.DisplayName = v);

    public ContextHandle Service { get; set; }

    /// <summary>A <see cref="Services.ServiceType"/>, or <see cref="NoChange"/>.</summary>
    public uint ServiceType { get; set; } = NoChange;

    /// <summary>A <see cref="ServiceStartType"/>, or <see cref="NoChange"/>.</summary>
    public uint StartType { get; set; } = NoChange;

    /// <summary>A <see cref="ServiceErrorControl"/>, or <see cref="NoChange"/>.</summary>
    public uint ErrorControl { get; set; } = NoChange;

    public string? BinaryPath { get; set; }

    public string? LoadOrderGroup { get; set; }

    public uint? TagId { get; set; }

    /// <summary>UTF-16 names, each with its NUL, then another NUL.</summary>
    public byte[]? Dependencies { get; set; }

    public string? AccountName { get; set; }

    /// <summary>
    /// The password in UTF-16 with its NUL: in clear text over TCP, encrypted with the session key of SMB over a named
    /// pipe (MS-SCMR 3.1.4.12). Nothing checks here that the connection protects it:
    /// <see cref="RemoteService.ChangeConfigurationAsync"/> does.
    /// </summary>
    public byte[]? Password { get; set; }

    public string? DisplayName { get; set; }
}

/// <summary>
/// The union of <c>SC_RPC_CONFIG_INFOW</c> (MS-SCMR 2.2.22), with the arms that <see cref="RemoteService"/> writes.
/// </summary>
public abstract record ServiceConfigInfo
{
    private static readonly NdrUnion<ServiceConfigInfo> Arms = Union<ServiceConfigInfo>(NdrDiscriminant.UInt32)
        .Arm<Description, DescriptionValue?>(
            (uint)ServiceConfigurationLevel.Description, Unique(DescriptionValue.Ndr), a => a.Value, v => new(v))
        .Arm<DelayedAutoStart, DelayedAutoStartValue?>(
            (uint)ServiceConfigurationLevel.DelayedAutoStart,
            Unique(DelayedAutoStartValue.Ndr),
            a => a.Value,
            v => new(v));

    /// <summary><c>SC_RPC_CONFIG_INFOW</c>: the level, then the union that it selects.</summary>
    internal static readonly NdrType<LeveledInfo> Ndr = Struct<LeveledInfo>()
        .Field(U32, i => Arms.DiscriminantOf(i.Info), (i, v) => i.Level = v)
        .Field(
            Arms,
            i => i.Info,
            (i, v) => i.Info = Arms.DiscriminantOf(v) == i.Level
                ? v
                : throw new WireFormatException("SC_RPC_CONFIG_INFOW: the level is not that of the union"));

    private ServiceConfigInfo()
    {
    }

    /// <summary><c>SERVICE_DESCRIPTIONW</c>.</summary>
    public sealed record Description(DescriptionValue? Value) : ServiceConfigInfo;

    /// <summary><c>SERVICE_DELAYED_AUTO_START_INFO</c>.</summary>
    public sealed record DelayedAutoStart(DelayedAutoStartValue? Value) : ServiceConfigInfo;

    public sealed record DescriptionValue
    {
        internal static readonly NdrType<DescriptionValue> Ndr = Struct<DescriptionValue>()
            .Field(Unique(WideString), d => d.Text, (d, v) => d.Text = v);

        /// <summary>Empty to remove the description.</summary>
        public string? Text { get; set; }
    }

    public sealed record DelayedAutoStartValue
    {
        internal static readonly NdrType<DelayedAutoStartValue> Ndr = Struct<DelayedAutoStartValue>()
            .Field(Bool32, d => d.IsDelayed, (d, v) => d.IsDelayed = v);

        public bool IsDelayed { get; set; }
    }

    /// <summary>The structure around the union.</summary>
    public sealed record LeveledInfo
    {
        public LeveledInfo()
        {
        }

        public LeveledInfo(ServiceConfigInfo info) => Info = info;

        public ServiceConfigInfo Info { get; set; } = null!;

        internal uint Level { get; set; }
    }
}

/// <summary>
/// The operations of the service control manager, <c>svcctl</c> (MS-SCMR 3.1.4), over TCP or on the named pipe
/// <see cref="Pipe"/>. They return a Win32 error (<see cref="ServiceError"/>).
/// </summary>
public static class ServiceControl
{
    /// <summary>The named pipe.</summary>
    public const string Pipe = "svcctl";

    /// <summary>The largest buffer of <see cref="QueryServiceConfig"/> and <see cref="QueryServiceConfig2"/>.</summary>
    public const uint MaxConfigurationBuffer = 8 * 1024;

    /// <summary>The largest buffer of an enumeration.</summary>
    public const uint MaxEnumerationBuffer = 256 * 1024;

    /// <summary>The largest buffer of <see cref="QueryServiceObjectSecurity"/>.</summary>
    public const uint MaxSecurityBuffer = 256 * 1024;

    /// <summary>
    /// The most characters that <see cref="GetServiceDisplayName"/> and <see cref="GetServiceKeyName"/> return.
    /// </summary>
    public const uint MaxNameLength = 4 * 1024;

    /// <summary><c>SC_MAX_PWD_SIZE</c>: the most bytes of a password, with its NUL.</summary>
    public const int MaxPasswordSize = 514;

    public static readonly SyntaxId Interface = new("367abb81-9844-35f1-ad32-98f038001003", 2, 0);

    public static readonly RpcOperation<ContextHandle, (ContextHandle Handle, uint Error)> CloseServiceHandle = new(
        Interface, 0, "RCloseServiceHandle", Parameters(ContextHandle.Ndr), Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<(ContextHandle Service, uint Control), (ServiceStatus Status, uint Error)>
        ControlService = new(
            Interface, 1, "RControlService", Parameters(ContextHandle.Ndr, U32), Parameters(ServiceStatus.Ndr, U32));

    public static readonly RpcOperation<ContextHandle, uint> DeleteService =
        new(Interface, 2, "RDeleteService", Parameters(ContextHandle.Ndr), Parameters(U32));

    /// <summary><c>RQueryServiceObjectSecurity</c>: a self-relative security descriptor.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint SecurityInformation, uint BufferSize),
        (byte[] Buffer, uint Needed, uint Error)> QueryServiceObjectSecurity =
        new(
            Interface,
            4,
            "RQueryServiceObjectSecurity",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(ConformantBytes, U32, U32));

    /// <summary><c>RSetServiceObjectSecurity</c>: a self-relative security descriptor and its size.</summary>
    public static readonly RpcOperation<
        (ContextHandle Handle, uint SecurityInformation, byte[] Descriptor, uint Size), uint> SetServiceObjectSecurity =
        new(
            Interface,
            5,
            "RSetServiceObjectSecurity",
            Parameters(ContextHandle.Ndr, U32, ConformantBytes, U32),
            Parameters(U32));

    public static readonly RpcOperation<ContextHandle, (ServiceStatus Status, uint Error)> QueryServiceStatus =
        new(Interface, 6, "RQueryServiceStatus", Parameters(ContextHandle.Ndr), Parameters(ServiceStatus.Ndr, U32));

    public static readonly RpcOperation<ChangeServiceConfigRequest, (uint? TagId, uint Error)> ChangeServiceConfig =
        new(
            Interface,
            11,
            "RChangeServiceConfigW",
            ChangeServiceConfigRequest.Parameters,
            Parameters(UniqueValue(U32), U32));

    public static readonly RpcOperation<CreateServiceRequest, (uint? TagId, ContextHandle Service, uint Error)>
        CreateService = new(
            Interface,
            12,
            "RCreateServiceW",
            CreateServiceRequest.Parameters,
            Parameters(UniqueValue(U32), ContextHandle.Ndr, U32));

    /// <summary>
    /// <c>REnumDependentServicesW</c>: a buffer for <see cref="ServiceEntry.DecodeAll"/>;
    /// <see cref="ServiceError.MoreData"/> when it is too small.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Service, uint State, uint BufferSize),
        (byte[] Buffer, uint Needed, uint Count, uint Error)> EnumDependentServices =
        new(
            Interface,
            13,
            "REnumDependentServicesW",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(ConformantBytes, U32, U32, U32));

    /// <summary>
    /// <c>REnumServicesStatusW</c>: a buffer for <see cref="ServiceEntry.DecodeAll"/>;
    /// <see cref="ServiceError.MoreData"/> when more services follow from the resume index.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Manager, uint ServiceType, uint State, uint BufferSize, uint? ResumeIndex),
        (byte[] Buffer, uint Needed, uint Count, uint? ResumeIndex, uint Error)> EnumServicesStatus =
        new(
            Interface,
            14,
            "REnumServicesStatusW",
            Parameters(ContextHandle.Ndr, U32, U32, U32, UniqueValue(U32)),
            Parameters(ConformantBytes, U32, U32, UniqueValue(U32), U32));

    /// <summary><c>ROpenSCManagerW</c>. A null database is the active one.</summary>
    public static readonly RpcOperation<
        (string? MachineName, string? DatabaseName, uint DesiredAccess), (ContextHandle Manager, uint Error)>
        OpenManager = new(
            Interface,
            15,
            "ROpenSCManagerW",
            Parameters(Unique(WideString), Unique(WideString), U32),
            Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<
        (ContextHandle Manager, string ServiceName, uint DesiredAccess), (ContextHandle Service, uint Error)>
        OpenService = new(
            Interface,
            16,
            "ROpenServiceW",
            Parameters(ContextHandle.Ndr, WideString, U32),
            Parameters(ContextHandle.Ndr, U32));

    public static readonly RpcOperation<
        (ContextHandle Service, uint BufferSize), (ServiceConfiguration Configuration, uint Needed, uint Error)>
        QueryServiceConfig = new(
            Interface,
            17,
            "RQueryServiceConfigW",
            Parameters(ContextHandle.Ndr, U32),
            Parameters(ServiceConfiguration.Ndr, U32, U32));

    /// <summary><c>RStartServiceW</c>, with a null array for no argument.</summary>
    public static readonly RpcOperation<(ContextHandle Service, uint Count, string?[]? Arguments), uint> StartService =
        new(
            Interface,
            19,
            "RStartServiceW",
            Parameters(ContextHandle.Ndr, U32, Unique(Conformant(Unique(WideString)))),
            Parameters(U32));

    public static readonly RpcOperation<
        (ContextHandle Manager, string ServiceName, uint Length), (string DisplayName, uint Length, uint Error)>
        GetServiceDisplayName = new(
            Interface,
            20,
            "RGetServiceDisplayNameW",
            Parameters(ContextHandle.Ndr, WideString, U32),
            Parameters(WideString, U32, U32));

    public static readonly RpcOperation<
        (ContextHandle Manager, string DisplayName, uint Length), (string ServiceName, uint Length, uint Error)>
        GetServiceKeyName = new(
            Interface,
            21,
            "RGetServiceKeyNameW",
            Parameters(ContextHandle.Ndr, WideString, U32),
            Parameters(WideString, U32, U32));

    public static readonly RpcOperation<(ContextHandle Service, ServiceConfigInfo.LeveledInfo Info), uint>
        ChangeServiceConfig2 = new(
            Interface,
            37,
            "RChangeServiceConfig2W",
            Parameters(ContextHandle.Ndr, ServiceConfigInfo.Ndr),
            Parameters(U32));

    public static readonly RpcOperation<
        (ContextHandle Service, uint Level, uint BufferSize), (byte[] Buffer, uint Needed, uint Error)>
        QueryServiceConfig2 = new(
            Interface,
            39,
            "RQueryServiceConfig2W",
            Parameters(ContextHandle.Ndr, U32, U32),
            Parameters(ConformantBytes, U32, U32));

    /// <summary>
    /// <c>RQueryServiceStatusEx</c>: at level 0 (<c>SC_STATUS_PROCESS_INFO</c>), a <see cref="ServiceProcessStatus"/>.
    /// </summary>
    public static readonly RpcOperation<
        (ContextHandle Service, ushort Level, uint BufferSize), (byte[] Buffer, uint Needed, uint Error)>
        QueryServiceStatusEx = new(
            Interface,
            40,
            "RQueryServiceStatusEx",
            Parameters(ContextHandle.Ndr, Enum16, U32),
            Parameters(ConformantBytes, U32, U32));

    /// <summary>
    /// What reads and what acts, for the rules of a proxy. Those that this class does not describe are there by their
    /// number. Every control counts as acting, also one that only asks for the status.
    /// </summary>
    public static InterfaceOperations Operations { get; } = new(
        Interface,
        [
            CloseServiceHandle.Opnum,
            QueryServiceObjectSecurity.Opnum,
            QueryServiceStatus.Opnum,
            EnumDependentServices.Opnum,
            EnumServicesStatus.Opnum,
            OpenManager.Opnum,
            OpenService.Opnum,
            QueryServiceConfig.Opnum,
            18, // RQueryServiceLockStatusW
            GetServiceDisplayName.Opnum,
            GetServiceKeyName.Opnum,
            25, // REnumDependentServicesA
            26, // REnumServicesStatusA
            27, // ROpenSCManagerA
            28, // ROpenServiceA
            29, // RQueryServiceConfigA
            30, // RQueryServiceLockStatusA
            32, // RGetServiceDisplayNameA
            33, // RGetServiceKeyNameA
            35, // REnumServiceGroupW
            38, // RQueryServiceConfig2A
            QueryServiceConfig2.Opnum,
            QueryServiceStatusEx.Opnum,
            41, // REnumServicesStatusExA
            42, // REnumServicesStatusExW
            47, // RNotifyServiceStatusChange
            48, // RGetNotifyResults
            49, // RCloseNotifyHandle
            56, // RQueryServiceConfigEx
            64, // ROpenSCManager2
        ],
        [
            ControlService.Opnum,
            DeleteService.Opnum,
            3, // RLockServiceDatabase
            SetServiceObjectSecurity.Opnum,
            7, // RSetServiceStatus
            8, // RUnlockServiceDatabase
            9, // RNotifyBootConfigStatus
            ChangeServiceConfig.Opnum,
            CreateService.Opnum,
            StartService.Opnum,
            23, // RChangeServiceConfigA
            24, // RCreateServiceA
            31, // RStartServiceA
            36, // RChangeServiceConfig2A
            ChangeServiceConfig2.Opnum,
            44, // RCreateServiceWOW64A
            45, // RCreateServiceWOW64W
            50, // RControlServiceExA
            51, // RControlServiceExW
            60, // RCreateWowService
        ]);
}
