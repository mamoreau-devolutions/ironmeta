namespace Devolutions.IronWmi.SqlServer;

/// <summary>What failed in a <see cref="ManagedComputer"/>.</summary>
public enum SqlServerError
{
    /// <summary>The server has no namespace of SQL Server that answers.</summary>
    NotInstalled,

    /// <summary>The server does not have this service, instance, property or alias.</summary>
    NotFound,

    /// <summary>The alias to create exists.</summary>
    AlreadyExists,

    /// <summary>A method ran and returned another value than 0: <see cref="SqlServerException.Code"/>.</summary>
    Method,
}

/// <summary>
/// A failure of SQL Server's configuration. Those of the connection and of WMI are the exceptions of
/// <see cref="WmiClient"/> and <see cref="WinRmClient"/>; <see cref="WmiError.HResultOf"/> has the code of any.
/// </summary>
public sealed class SqlServerException : Exception
{
    private static readonly string[] ServiceErrors =
    [
        "the request is not supported",
        "access denied",
        "services that depend on it are running",
        "the service does not take this control",
        "the service cannot take the control in its state",
        "the service is not running",
        "the service did not answer in time",
        "unknown failure",
        "the path of the service was not found",
        "the service is already running",
        "the database of services is locked",
        "a service that it depends on is gone",
        "a service that it depends on did not start",
        "the service is disabled",
        "the service could not log on",
        "the service is marked for deletion",
        "the service has no thread",
        "the dependencies are circular",
        "the name exists",
        "the name is invalid",
        "a parameter is invalid",
        "the account is invalid or may not run the service",
        "the service exists",
        "the service is already paused",
    ];

    public SqlServerException(SqlServerError error, string message)
        : base(message) => Error = error;

    /// <summary>For <see cref="SqlServerError.Method"/>.</summary>
    /// <param name="method">The class and the method, such as <c>SqlService.StartService</c>.</param>
    /// <param name="code">What it returned.</param>
    public SqlServerException(string method, uint code)
        : this(SqlServerError.Method, Describe(method, code))
    {
        Method = method;
        Code = code;

        // The numbers of services are no codes of Windows: only an HRESULT is one.
        if (code > int.MaxValue)
        {
            HResult = unchecked((int)code);
        }
    }

    public SqlServerError Error { get; }

    /// <summary>The method that returned <see cref="Code"/>.</summary>
    public string? Method { get; }

    /// <summary>
    /// What the method returned: for those of services, the numbers of <c>Win32_Service</c>; for others, often an
    /// <c>HRESULT</c>. 0 for the other errors.
    /// </summary>
    public uint Code { get; }

    private static string Describe(string method, uint code)
    {
        ArgumentNullException.ThrowIfNull(method);
        var message = code > 0xFFFF ? $"{method} returned 0x{code:X8}" : $"{method} returned {code}";
        return code >= 1 && code <= ServiceErrors.Length && method.StartsWith("SqlService.", StringComparison.Ordinal)
            ? $"{message}: {ServiceErrors[code - 1]}"
            : message;
    }
}
