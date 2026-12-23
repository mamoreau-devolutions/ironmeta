namespace Devolutions.IronWmi.Pdu;

/// <summary>The classes and interfaces of [MS-WMI] (1.9).</summary>
public static class WmiId
{
    /// <summary><c>CLSID_WbemLevel1Login</c>: the class activated to log in ([MS-WMI] 1.9).</summary>
    public static readonly Guid ClsidWbemLevel1Login = new("8bc3f05e-d86b-11d0-a075-00c04fb68820");

    /// <summary>The unmarshaler CLSID of custom-marshaled <c>IWbemContext</c> references ([MS-WMI] 2.2.13).</summary>
    public static readonly Guid ClsidWbemContextUnmarshaler = new("674b6698-ee92-11d0-ad71-00c04fd8fdff");

    /// <summary>The unmarshaler CLSID of custom-marshaled <c>IWbemClassObject</c> references ([MS-WMI] 2.2.4).</summary>
    public static readonly Guid ClsidWbemClassObjectUnmarshaler = new("4590f812-1d3a-11d0-891f-00aa004b2e24");

    /// <summary><c>IWbemLevel1Login</c>.</summary>
    public static readonly Guid IidWbemLevel1Login = new("f309ad18-d86a-11d0-a075-00c04fb68820");

    /// <summary><c>IWbemServices</c>.</summary>
    public static readonly Guid IidWbemServices = new("9556dc99-828c-11cf-a37e-00aa003240c7");

    /// <summary><c>IEnumWbemClassObject</c>.</summary>
    public static readonly Guid IidEnumWbemClassObject = new("027947e1-d731-11ce-a357-000000000001");

    /// <summary><c>IWbemClassObject</c>.</summary>
    public static readonly Guid IidWbemClassObject = new("dc12a681-737f-11cf-884d-00aa004b2e24");

    /// <summary><c>IWbemContext</c>.</summary>
    public static readonly Guid IidWbemContext = new("44aca674-e8fc-11d0-a07c-00c04fb68820");

    /// <summary><c>IWbemCallResult</c>.</summary>
    public static readonly Guid IidWbemCallResult = new("44aca675-e8fc-11d0-a07c-00c04fb68820");

    /// <summary><c>IWbemFetchSmartEnum</c>.</summary>
    public static readonly Guid IidWbemFetchSmartEnum = new("1c1c45ee-4395-11d2-b60b-00104b703efd");

    /// <summary><c>IWbemWCOSmartEnum</c>.</summary>
    public static readonly Guid IidWbemWcoSmartEnum = new("423ec01e-2e35-11d2-b604-00104b703efd");

    /// <summary><c>IWbemRefreshingServices</c>.</summary>
    public static readonly Guid IidWbemRefreshingServices = new("2c9273e0-1dc3-11d3-b364-00105a1f8177");

    /// <summary><c>IWbemRemoteRefresher</c>.</summary>
    public static readonly Guid IidWbemRemoteRefresher = new("f1e9c5b2-f59b-11d2-b362-00105a1f8177");

    /// <summary><c>IWbemLoginClientID</c>, on the <c>WbemLevel1Login</c> object: the client's name before the login ([MS-WMI] 3.1.4.8).</summary>
    public static readonly Guid IidWbemLoginClientId = new("d4781cd6-e5d3-44df-ad94-930efe48a887");

    /// <summary><c>IWbemLoginHelper</c>, on the <c>WbemLevel1Login</c> object ([MS-WMI] 3.1.4.9).</summary>
    public static readonly Guid IidWbemLoginHelper = new("541679ab-2e5f-11d3-b34e-00104bcc4b4a");

    /// <summary><c>WbemBackupRestore</c>, the class whose activation gives <c>IWbemBackupRestore</c> ([MS-WMI] 3.1.4.10).</summary>
    public static readonly Guid ClsidWbemBackupRestore = new("c49e32c6-bc8b-11d2-85d4-00105a1f8304");

    /// <summary><c>IWbemBackupRestore</c>: backs up and restores the CIM database ([MS-WMI] 3.1.4.10).</summary>
    public static readonly Guid IidWbemBackupRestore = new("c49e32c7-bc8b-11d2-85d4-00105a1f8304");

    /// <summary><c>IWbemBackupRestoreEx</c>: <c>IWbemBackupRestore</c>, plus <c>Pause</c> and <c>Resume</c> ([MS-WMI] 3.1.4.11).</summary>
    public static readonly Guid IidWbemBackupRestoreEx = new("a359dec5-e813-4834-8a2a-ba7f1d777d76");

    /// <summary><c>IWbemObjectSink</c>: the client's response handler of asynchronous calls ([MS-WMI] 3.1.4.2).</summary>
    public static readonly Guid IidWbemObjectSink = new("7c857801-7381-11cf-884d-00aa004b2e24");
}

/// <summary>The operations of <c>IWbemLevel1Login</c> ([MS-WMI] 3.1.4.1).</summary>
public static class Level1LoginOpnum
{
    public const ushort EstablishPosition = 3;
    public const ushort RequestChallenge = 4;
    public const ushort WbemLogin = 5;
    public const ushort NtlmLogin = 6;
}

/// <summary>The operations of the other interfaces of the login object ([MS-WMI] 3.1.4.8, 3.1.4.9).</summary>
public static class LoginOpnum
{
    /// <summary><c>IWbemLoginClientID::SetClientInfo</c>.</summary>
    public const ushort SetClientInfo = 3;

    /// <summary><c>IWbemLoginHelper::SetEvent</c>.</summary>
    public const ushort SetEvent = 3;
}

/// <summary>
/// The operations of <c>IWbemServices</c> ([MS-WMI] 3.1.4.3). Each asynchronous one follows its synchronous form.
/// </summary>
public static class ServicesOpnum
{
    public const ushort OpenNamespace = 3;
    public const ushort CancelAsyncCall = 4;
    public const ushort QueryObjectSink = 5;
    public const ushort GetObject = 6;
    public const ushort GetObjectAsync = 7;
    public const ushort PutClass = 8;
    public const ushort PutClassAsync = 9;
    public const ushort DeleteClass = 10;
    public const ushort DeleteClassAsync = 11;
    public const ushort CreateClassEnum = 12;
    public const ushort CreateClassEnumAsync = 13;
    public const ushort PutInstance = 14;
    public const ushort PutInstanceAsync = 15;
    public const ushort DeleteInstance = 16;
    public const ushort DeleteInstanceAsync = 17;
    public const ushort CreateInstanceEnum = 18;
    public const ushort CreateInstanceEnumAsync = 19;
    public const ushort ExecQuery = 20;
    public const ushort ExecQueryAsync = 21;
    public const ushort ExecNotificationQuery = 22;
    public const ushort ExecNotificationQueryAsync = 23;
    public const ushort ExecMethod = 24;
    public const ushort ExecMethodAsync = 25;
}

/// <summary>The operations of <c>IEnumWbemClassObject</c> ([MS-WMI] 3.1.4.4).</summary>
public static class EnumOpnum
{
    public const ushort Reset = 3;
    public const ushort Next = 4;
    public const ushort NextAsync = 5;
    public const ushort Clone = 6;
    public const ushort Skip = 7;
}

/// <summary>The operations of <c>IWbemCallResult</c> ([MS-WMI] 3.1.4.5).</summary>
public static class CallResultOpnum
{
    public const ushort GetResultObject = 3;
    public const ushort GetResultString = 4;
    public const ushort GetResultServices = 5;
    public const ushort GetCallStatus = 6;
}

/// <summary>The operations of the network-optimized enumerator ([MS-WMI] 3.1.4.6, 3.1.4.7).</summary>
public static class SmartEnumOpnum
{
    /// <summary><c>IWbemFetchSmartEnum::GetSmartEnum</c>.</summary>
    public const ushort GetSmartEnum = 3;

    /// <summary><c>IWbemWCOSmartEnum::Next</c>.</summary>
    public const ushort Next = 3;
}

/// <summary>The operations of <c>IWbemObjectSink</c> ([MS-WMI] 3.1.4.2).</summary>
public static class ObjectSinkOpnum
{
    public const ushort Indicate = 3;
    public const ushort SetStatus = 4;
}

/// <summary>The operations of <c>IWbemBackupRestore</c> and <c>IWbemBackupRestoreEx</c> ([MS-WMI] 3.1.4.10, 3.1.4.11).</summary>
public static class BackupRestoreOpnum
{
    public const ushort Backup = 3;
    public const ushort Restore = 4;

    /// <summary><c>IWbemBackupRestoreEx::Pause</c>.</summary>
    public const ushort Pause = 5;

    /// <summary><c>IWbemBackupRestoreEx::Resume</c>.</summary>
    public const ushort Resume = 6;
}

/// <summary>The operations of <c>IWbemRefreshingServices</c> ([MS-WMI] 3.1.4.12).</summary>
public static class RefreshingServicesOpnum
{
    public const ushort AddObjectToRefresher = 3;
    public const ushort AddObjectToRefresherByTemplate = 4;
    public const ushort AddEnumToRefresher = 5;
    public const ushort RemoveObjectFromRefresher = 6;
    public const ushort GetRemoteRefresher = 7;
    public const ushort ReconnectRemoteRefresher = 8;
}

/// <summary>The operations of <c>IWbemRemoteRefresher</c> ([MS-WMI] 3.1.4.13).</summary>
public static class RemoteRefresherOpnum
{
    public const ushort RemoteRefresh = 3;
    public const ushort StopRefreshing = 4;
}

/// <summary>
/// The values of <c>WBEM_GENERIC_FLAG_TYPE</c>, <c>WBEM_CHANGE_FLAG_TYPE</c> and <c>WBEM_QUERY_FLAG_TYPE</c> ([MS-WMI]
/// 2.2.6 to 2.2.9). Some have the same value: what one means depends on the call.
/// </summary>
public static class WbemFlags
{
    /// <summary>A semisynchronous call: the result comes through an enumerator or an <c>IWbemCallResult</c>.</summary>
    public const int ReturnImmediately = 0x10;

    /// <summary>An enumerator without <c>Reset</c>, which lets the server free the objects it returned.</summary>
    public const int ForwardOnly = 0x20;

    public const int DirectRead = 0x200;

    /// <summary>The objects of a query have what makes their paths, the keys, whatever the properties selected.</summary>
    public const int EnsureLocatable = 0x100;

    public const int Prototype = 0x2;

    public const int UseAmendedQualifiers = 0x0002_0000;

    /// <summary>
    /// <c>CreateClassEnum</c> and <c>CreateInstanceEnum</c>: only the immediate subclasses, or the instances of the class
    /// itself.
    /// </summary>
    public const int Shallow = 0x1;

    /// <summary><c>PutInstance</c> and <c>PutClass</c>: create or update (the default).</summary>
    public const int CreateOrUpdate = 0x0;

    /// <summary><c>PutInstance</c> and <c>PutClass</c>: update what exists only.</summary>
    public const int UpdateOnly = 0x1;

    /// <summary><c>PutInstance</c> and <c>PutClass</c>: create only.</summary>
    public const int CreateOnly = 0x2;

    /// <summary>Asynchronous calls: progress through intermediate <c>IWbemObjectSink::SetStatus</c> calls.</summary>
    public const int SendStatus = 0x80;

    /// <summary>
    /// <c>IWbemBackupRestore::Restore</c>: shut the active clients down first; a server refuses a restore without it.
    /// </summary>
    public const int BackupRestoreForceShutdown = 0x1;
}

/// <summary>Values of <c>WBEM_TIMEOUT_TYPE</c> ([MS-WMI] 2.2.8).</summary>
public static class WbemTimeout
{
    /// <summary><c>WBEM_INFINITE</c>: no limit.</summary>
    public const int Infinite = -1;
}
