using System.Collections;
using System.ComponentModel;
using System.Data.Common;
using System.Net.Sockets;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql;

/// <summary>An error or a message of SQL Server, or an error of the client, under the numbers SqlClient gives them.</summary>
public sealed class SqlError
{
    internal SqlError(int number, byte state, byte @class, string server, string message, string procedure, int line)
    {
        Number = number;
        State = state;
        Class = @class;
        Server = server;
        Message = message;
        Procedure = procedure;
        LineNumber = line;
    }

    internal SqlError(ServerMessage message)
        : this(
            message.Number,
            message.State,
            message.Class,
            message.Server,
            message.Message,
            message.Procedure,
            (int)message.Line)
    {
    }

    public string Source => SqlException.ProviderName;

    public int Number { get; }

    public byte State { get; }

    /// <summary>The severity: up to 10 for information, 20 and more when the connection is lost.</summary>
    public byte Class { get; }

    public string Server { get; }

    public string Message { get; }

    public string Procedure { get; }

    public int LineNumber { get; }

    public override string ToString() => $"{typeof(SqlError).FullName}: {Message}";
}

/// <summary>The errors of a <see cref="SqlException"/>, in order.</summary>
public sealed class SqlErrorCollection : ICollection, IReadOnlyList<SqlError>
{
    private readonly SqlError[] _errors;

    internal SqlErrorCollection(IEnumerable<SqlError> errors) => _errors = [.. errors];

    public int Count => _errors.Length;

    bool ICollection.IsSynchronized => false;

    object ICollection.SyncRoot => this;

    public SqlError this[int index] => _errors[index];

    public void CopyTo(Array array, int index) => _errors.CopyTo(array, index);

    public void CopyTo(SqlError[] array, int index) => _errors.CopyTo(array, index);

    public IEnumerator<SqlError> GetEnumerator() => ((IEnumerable<SqlError>)_errors).GetEnumerator();

    IEnumerator IEnumerable.GetEnumerator() => _errors.GetEnumerator();
}

/// <summary>
/// SQL Server reported an error, or the connection failed. Applications decide on <see cref="Number"/>: those of the
/// server, or those SqlClient gives its own errors, such as -2 for a timeout and 10054 for a lost connection.
/// </summary>
public sealed class SqlException : DbException
{
    internal const string ProviderName = "Devolutions.IronSql";

    /// <summary>E_SQL: what SqlClient's exceptions have.</summary>
    private const int SqlErrorCode = unchecked((int)0x80131904);

    /// <summary>
    /// What another attempt may not meet: deadlocks, failovers, and the throttling of Azure SQL.
    /// </summary>
    private static readonly HashSet<int> Transient =
    [
        -2, 53, 64, 121, 233, 983, 997, 1205, 1222, 4060, 4221, 10053, 10054, 10060, 10928, 10929, 11001, 40143, 40197,
        40501, 40540, 40613, 42108, 42109, 49918, 49919, 49920,
    ];

    internal SqlException(IReadOnlyCollection<SqlError> errors, Exception? innerException = null, bool isConnectionError = false)
        : base(string.Join(Environment.NewLine, errors.Select(error => error.Message)), innerException)
    {
        HResult = SqlErrorCode;
        Errors = new SqlErrorCollection(errors);
        IsConnectionError = isConnectionError;
    }

    public SqlErrorCollection Errors { get; }

    public int Number => Errors[0].Number;

    public byte State => Errors[0].State;

    public byte Class => Errors[0].Class;

    public string Server => Errors[0].Server;

    public string Procedure => Errors[0].Procedure;

    public int LineNumber => Errors[0].LineNumber;

    public override string Source => ProviderName;

    /// <summary>
    /// Whether the server could not be reached, or the connection to it was lost: not something it said about a login or a
    /// statement.
    /// </summary>
    public bool IsConnectionError { get; }

    /// <summary>
    /// The SSPI status (<c>SEC_E_...</c>) when Windows authentication failed on this side; 0 otherwise.
    /// </summary>
    public uint SecurityStatus { get; init; }

    public override bool IsTransient => Errors.Any(error => Transient.Contains(error.Number));
}

/// <summary>Makes the exceptions of the client's own errors, with SqlClient's numbers and sentences.</summary>
internal static class SqlErrors
{
    internal const int TimeoutNumber = -2;
    private const int ConnectionResetNumber = 10054;
    private const byte FatalClass = 20;

    private const string CannotConnect =
        "A network-related or instance-specific error occurred while establishing a connection to SQL Server. The server was "
        + "not found or was not accessible. Verify that the instance name is correct and that SQL Server is configured to "
        + "allow remote connections.";

    public static SqlException Server(IReadOnlyCollection<ServerMessage> messages) =>
        new([.. messages.Select(message => new SqlError(message))]);

    /// <summary>The number SqlClient gives when the time to connect is up before anything answers.</summary>
    private const int WaitTimeout = 258;

    /// <summary>What SqlClient has under its timeouts.</summary>
    private static Win32Exception TimedOut => new(WaitTimeout, "The wait operation timed out.");

    /// <summary>The time to connect was up before anything answered at the address of the server.</summary>
    public static SqlException Unreachable(string server, string provider) => Connect(server, TimedOut, provider, WaitTimeout);

    /// <summary>A connection could not be made.</summary>
    public static SqlException Connect(string server, Exception cause, string provider = "TCP Provider", int? number = null)
    {
        var code = number ?? (FindSocketError(cause) is { } error ? (int)error : -1);
        return Fatal(
            code,
            server,
            $"{CannotConnect} (provider: {provider}, error: 40 - Could not open a connection to SQL Server: {cause.Message})",
            cause);
    }

    /// <summary>SQL Server Browser does not know the instance, or does not answer.</summary>
    public static SqlException Instance(string server, Exception cause) => Fatal(
        -1,
        server,
        $"{CannotConnect} (provider: SQL Network Interfaces, error: 26 - Error Locating Server/Instance Specified: {cause.Message})",
        cause);

    /// <summary>The connection was lost.</summary>
    public static SqlException Transport(string server, Exception cause, bool sending)
    {
        var code = FindNumber(cause);
        var when = sending ? "sending the request to the server" : "receiving results from the server";
        return Fatal(
            code,
            server,
            $"A transport-level error has occurred when {when}. (provider: TCP Provider, error: 0 - {cause.Message.TrimEnd('.')}.)",
            cause);
    }

    /// <summary>The connection failed after it was made, before the login ended.</summary>
    /// <param name="isAnswered">Whether the server had answered PRELOGIN: SqlClient has another sentence for each.</param>
    public static SqlException Login(string server, string provider, Exception cause, bool isAnswered, int number = 0) => Fatal(
        number,
        server,
        "A connection was successfully established with the server, but then an error occurred during the "
        + (isAnswered ? "login process. " : "pre-login handshake. ")
        + $"(provider: {provider}, error: 0 - {cause.Message})",
        cause);

    /// <summary>What the server sent makes no sense: the connection is of no more use.</summary>
    public static SqlException Protocol(string server, Exception cause) =>
        Fatal(0, server, $"The server broke the TDS protocol: {cause.Message}", cause);

    public static SqlException Authentication(string server, Exception cause, uint status)
    {
        var code = $" (0x{status:X8})";
        if (status == 0 || cause.Message.EndsWith(code, StringComparison.Ordinal))
        {
            code = "";
        }

        var error = new SqlError(0, 0, 11, server, $"Failed to generate SSPI context: {cause.Message}{code}", "", 0);
        return new SqlException([error], cause) { SecurityStatus = status };
    }

    public static SqlException ConnectTimeout(string server) => new(
        [
            new SqlError(
                TimeoutNumber,
                0,
                11,
                server,
                "Connection Timeout Expired.  The timeout period elapsed before the connection to the server was ready.",
                "",
                0),
        ],
        TimedOut,
        isConnectionError: true);

    public static SqlException CommandTimeout(string server) => new(
        [
            new SqlError(
                TimeoutNumber,
                0,
                11,
                server,
                "Execution Timeout Expired.  The timeout period elapsed prior to completion of the operation or the server is "
                + "not responding.",
                "",
                0),
        ],
        TimedOut);

    /// <summary>A statement failed, and the server did not say why.</summary>
    public static SqlException Severe(string server) => new([SevereError(server)]);

    public static SqlException Cancelled(string server) => new(
        [
            SevereError(server),
            new SqlError(0, 0, 11, server, "Operation cancelled by user.", "", 0),
        ]);

    public static SqlException Fatal(int number, string server, string message, Exception? cause) =>
        new([new SqlError(number, 0, FatalClass, server, message, "", 0)], cause, isConnectionError: true);

    /// <summary>The number of the socket error under <paramref name="exception"/>, or that of a lost connection.</summary>
    public static int FindNumber(Exception exception) =>
        FindSocketError(exception) is { } error and not SocketError.OperationAborted ? (int)error : ConnectionResetNumber;

    private static SqlError SevereError(string server) => new(
        0,
        0,
        11,
        server,
        "A severe error occurred on the current command.  The results, if any, should be discarded.",
        "",
        0);

    private static SocketError? FindSocketError(Exception? exception)
    {
        for (; exception is not null; exception = exception.InnerException)
        {
            if (exception is SocketException socket)
            {
                return socket.SocketErrorCode;
            }
        }

        return null;
    }
}
