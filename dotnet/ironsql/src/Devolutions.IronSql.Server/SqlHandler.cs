using System.Runtime.CompilerServices;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Server;

/// <summary>How a <see cref="Query"/> arrived.</summary>
public enum QuerySource
{
    Batch,

    /// <summary><c>sp_executesql</c>.</summary>
    ExecuteSql,

    /// <summary>A prepared statement (<c>sp_prepexec</c> or <c>sp_execute</c>).</summary>
    Prepared,
}

/// <summary>A query to answer: a batch, a call of <c>sp_executesql</c> or a run of a prepared statement.</summary>
/// <param name="Parameters">Named as the client sent them (<c>@P1</c>); none for a batch.</param>
/// <param name="Handle">That of the prepared statement; 0 for the others.</param>
public sealed record Query(string Sql, IReadOnlyList<RpcParam> Parameters, QuerySource Source, int Handle = 0)
{
    /// <summary>
    /// The value of a parameter, by its name with or without <c>@</c>; null when there is no such parameter, or it is a
    /// table or encrypted.
    /// </summary>
    public SqlValue? Parameter(string name)
    {
        var parameter = Parameters.FirstOrDefault(parameter =>
            parameter.Name.AsSpan().TrimStart('@')
                .Equals(name.AsSpan().TrimStart('@'), StringComparison.OrdinalIgnoreCase));
        return (parameter?.Value as ParamValue.Scalar)?.Value;
    }
}

/// <summary>A call of a stored procedure, other than those the server runs itself.</summary>
public sealed record ProcedureCall(string Name, IReadOnlyList<RpcParam> Parameters);

/// <summary>
/// Answers the requests of the clients. One instance serves all the connections, at the same time.
/// </summary>
/// <remarks>
/// Replies are sent as they are made: a client that does not read them makes the next one wait. The cancellation token
/// is that of the request, cancelled when the client asks for it (an attention) or leaves; the response to an attention
/// waits for the method to return, so heed it. An exception closes the connection: answer <see cref="Reply.Error"/> for
/// an error that is the client's.
/// </remarks>
public abstract class SqlHandler
{
    /// <summary>Decides on a login. The default accepts everyone.</summary>
    public virtual LoginDecision Login(LoginRequest request) => new LoginDecision.Accept();

    /// <summary>
    /// Makes what decides on the logins of a new connection instead of <see cref="Login"/>, such as a
    /// <see cref="LoginAuthenticator"/>: Windows authentication needs one, to remember where the exchange is.
    /// </summary>
    public virtual ILoginAuthenticator? CreateAuthenticator() => null;

    public abstract IAsyncEnumerable<Reply> QueryAsync(
        ServerSession session,
        Query query,
        CancellationToken cancellationToken);

    /// <summary>Answers a call of a stored procedure. The default is error 2812: there is no such procedure.</summary>
    public virtual IAsyncEnumerable<Reply> CallAsync(
        ServerSession session,
        ProcedureCall call,
        CancellationToken cancellationToken) =>
        Replies([new Reply.Error(2812, $"Could not find stored procedure '{call.Name}'.")], cancellationToken);

    /// <summary>
    /// Answers a bulk load, after its <c>INSERT BULK</c> query. The default says the rows were inserted.
    /// </summary>
    public virtual IAsyncEnumerable<Reply> BulkLoadAsync(
        ServerSession session,
        ServerRequest.BulkLoad load,
        CancellationToken cancellationToken) =>
        Replies([new Reply.Count((ulong)load.Rows.Count)], cancellationToken);

    /// <summary>Replies that are ready.</summary>
    protected static async IAsyncEnumerable<Reply> Replies(
        IEnumerable<Reply> replies,
        [EnumeratorCancellation] CancellationToken cancellationToken = default)
    {
        await Task.CompletedTask.ConfigureAwait(false);
        foreach (var reply in replies)
        {
            cancellationToken.ThrowIfCancellationRequested();
            yield return reply;
        }
    }
}

/// <summary>A handler made of functions, for tests.</summary>
public sealed class DelegateHandler(Func<ServerSession, Query, IEnumerable<Reply>> query) : SqlHandler
{
    /// <summary>Decides on the logins, unless <see cref="Accounts"/> does.</summary>
    public Func<LoginRequest, LoginDecision>? OnLogin { get; init; }

    /// <summary>Whom to accept, with SQL Server or Windows authentication.</summary>
    public LoginAccounts? Accounts { get; init; }

    public Func<ServerSession, ProcedureCall, IEnumerable<Reply>>? OnCall { get; init; }

    public Func<ServerSession, ServerRequest.BulkLoad, IEnumerable<Reply>>? OnBulkLoad { get; init; }

    public override LoginDecision Login(LoginRequest request) => OnLogin?.Invoke(request) ?? base.Login(request);

    public override ILoginAuthenticator? CreateAuthenticator() =>
        Accounts is null ? null : new LoginAuthenticator(Accounts);

    public override IAsyncEnumerable<Reply> QueryAsync(
        ServerSession session,
        Query request,
        CancellationToken cancellationToken) => Replies(query(session, request), cancellationToken);

    public override IAsyncEnumerable<Reply> CallAsync(
        ServerSession session,
        ProcedureCall call,
        CancellationToken cancellationToken) => OnCall is null
            ? base.CallAsync(session, call, cancellationToken)
            : Replies(OnCall(session, call), cancellationToken);

    public override IAsyncEnumerable<Reply> BulkLoadAsync(
        ServerSession session,
        ServerRequest.BulkLoad load,
        CancellationToken cancellationToken) => OnBulkLoad is null
            ? base.BulkLoadAsync(session, load, cancellationToken)
            : Replies(OnBulkLoad(session, load), cancellationToken);
}
