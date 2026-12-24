namespace Devolutions.IronMsrpc.Iis;

/// <summary>The classes and interfaces of MC-IISA (1.9).</summary>
public static class AppHostId
{
    /// <summary>The class of the read-only manager.</summary>
    public static readonly Guid ClsidAdminManager = new("228fb8f7-fb53-4fd5-8c7b-ff59de606c5b");

    /// <summary>The class of the manager that also writes.</summary>
    public static readonly Guid ClsidWritableAdminManager = new("2b72133b-3f5b-4602-8952-803546ce3344");

    public static readonly Guid IidAdminManager = new("9be77978-73ed-4a9a-87fd-13f09fec1b13");
    public static readonly Guid IidWritableAdminManager = new("fa7660f6-7b3f-4237-a8bf-ed0ad0dcbbd9");
    public static readonly Guid IidElement = new("64ff8ccc-b287-4dae-b08a-a72cbf45f453");
    public static readonly Guid IidElementCollection = new("c8550bff-5281-4b1e-ac34-99b6fa38464d");
    public static readonly Guid IidChildElementCollection = new("08a90f5f-0702-48d6-b45f-02a9885a9768");
    public static readonly Guid IidPropertyCollection = new("0191775e-bcff-445a-b4f4-3bdda54e2816");
    public static readonly Guid IidProperty = new("ed35f7a1-5024-4e7b-a44d-07ddaf4b524d");
    public static readonly Guid IidMethodCollection = new("d6c7cd8f-bb8d-4f96-b591-d3a5f1320269");
    public static readonly Guid IidMethod = new("7883ca1c-1112-4447-84c3-52fbeb38069d");
    public static readonly Guid IidMethodInstance = new("b80f3c42-60e0-4ae0-9007-f52852d3dbed");
}

/// <summary>Paths of the configuration of a server.</summary>
public static class AppHostPath
{
    /// <summary>
    /// The whole server (<c>applicationHost.config</c>). A site or a directory of it is
    /// <c>MACHINE/WEBROOT/APPHOST/site/path</c>.
    /// </summary>
    public const string Server = "MACHINE/WEBROOT/APPHOST";

    /// <summary>The section of the application pools.</summary>
    public const string ApplicationPools = "system.applicationHost/applicationPools";

    /// <summary>The section of the sites, their applications and virtual directories.</summary>
    public const string Sites = "system.applicationHost/sites";
}

/// <summary>HRESULTs of the interfaces: the status of an <see cref="Connector.RpcException"/>.</summary>
public static class AppHostError
{
    /// <summary><c>ERROR_FILE_NOT_FOUND</c>: no such section or configuration path.</summary>
    public const uint FileNotFound = 0x8007_0002;

    public const uint AccessDenied = 0x8007_0005;

    /// <summary><c>ERROR_INVALID_DATA</c>: a value that the schema refuses, or a damaged configuration.</summary>
    public const uint InvalidData = 0x8007_000D;

    /// <summary><c>ERROR_LOCK_VIOLATION</c>: the element cannot be changed, as with the read-only manager.</summary>
    public const uint LockViolation = 0x8007_0021;

    public const uint NotSupported = 0x8007_0032;
    public const uint InvalidParameter = 0x8007_0057;

    /// <summary><c>ERROR_ALREADY_EXISTS</c>: a collection holds an element with this key.</summary>
    public const uint AlreadyExists = 0x8007_00B7;

    /// <summary>
    /// The commit path cannot change with changes that are not committed (the number is that of MC-IISA 3.1.4.30.3).
    /// </summary>
    public const uint FileCheckedOut = 0x8007_00DD;

    /// <summary><c>ERROR_SERVICE_ALREADY_RUNNING</c>.</summary>
    public const uint AlreadyRunning = 0x8007_0420;

    /// <summary><c>ERROR_SERVICE_NOT_ACTIVE</c>.</summary>
    public const uint NotActive = 0x8007_0426;

    /// <summary><c>ERROR_INVALID_INDEX</c>: nothing with this index or name.</summary>
    public const uint InvalidIndex = 0x8007_0585;
}

/// <summary>The operations of the interfaces. Those of the lists are the same for each of them.</summary>
internal static class Opnum
{
    public const ushort Count = 3;
    public const ushort Item = 4;

    public const ushort ManagerGetAdminSection = 3;
    public const ushort ManagerGetMetadata = 4;
    public const ushort ManagerSetMetadata = 5;
    public const ushort ManagerCommitChanges = 7;
    public const ushort ManagerGetCommitPath = 8;
    public const ushort ManagerSetCommitPath = 9;

    public const ushort ElementName = 3;
    public const ushort ElementCollection = 4;
    public const ushort ElementProperties = 5;
    public const ushort ElementChildElements = 6;
    public const ushort ElementGetMetadata = 7;
    public const ushort ElementSetMetadata = 8;
    public const ushort ElementGetElementByName = 10;
    public const ushort ElementGetPropertyByName = 11;
    public const ushort ElementClear = 12;
    public const ushort ElementMethods = 13;

    public const ushort CollectionAddElement = 5;
    public const ushort CollectionDeleteElement = 6;
    public const ushort CollectionClear = 7;
    public const ushort CollectionCreateNewElement = 8;

    public const ushort PropertyName = 3;
    public const ushort PropertyGetValue = 4;
    public const ushort PropertySetValue = 5;
    public const ushort PropertyClear = 6;
    public const ushort PropertyStringValue = 7;
    public const ushort PropertyGetMetadata = 9;
    public const ushort PropertySetMetadata = 10;

    public const ushort MethodName = 3;
    public const ushort MethodCreateInstance = 5;

    public const ushort InstanceInput = 3;
    public const ushort InstanceOutput = 4;
    public const ushort InstanceExecute = 5;
}
