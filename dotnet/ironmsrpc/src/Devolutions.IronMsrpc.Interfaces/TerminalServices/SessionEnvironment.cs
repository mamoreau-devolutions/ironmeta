using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using static Devolutions.IronMsrpc.Ndr.NdrType;

namespace Devolutions.IronMsrpc.Interfaces.TerminalServices;

/// <summary><c>SHADOW_CONTROL_REQUEST</c>.</summary>
public enum ShadowControl : ushort
{
    /// <summary>Only to look at the session.</summary>
    View = 0,

    /// <summary>To send input too.</summary>
    TakeControl = 1,
}

/// <summary><c>SHADOW_PERMISSION_REQUEST</c>.</summary>
public enum ShadowPermission : ushort
{
    /// <summary>Without asking the user of the session.</summary>
    Silent = 0,

    /// <summary>The user of the session has to agree.</summary>
    Request = 1,
}

/// <summary><c>SHADOW_REQUEST_RESPONSE</c>.</summary>
public enum ShadowResponse : ushort
{
    Allow = 0,

    /// <summary>The user said no, or did not answer.</summary>
    Decline = 1,

    /// <summary>The policy wants <see cref="ShadowPermission.Request"/>.</summary>
    PolicyPermissionRequired = 2,

    /// <summary>The policy allows no shadowing.</summary>
    PolicyDisabled = 3,

    /// <summary>The policy only allows <see cref="ShadowControl.View"/>.</summary>
    PolicyViewOnly = 4,

    /// <summary>
    /// The policy only allows <see cref="ShadowControl.View"/>, with <see cref="ShadowPermission.Request"/>.
    /// </summary>
    PolicyViewOnlyPermissionRequired = 5,

    /// <summary>Somebody else already controls the session.</summary>
    SessionAlreadyControlled = 6,
}

/// <summary>The answer to a request to shadow a session.</summary>
/// <param name="Response">Whether it is allowed.</param>
/// <param name="Invitation">
/// The invitation to connect with, XML as MS-RAI 2.2.2 defines it, when it is; empty otherwise. Whoever has it can
/// connect.
/// </param>
public sealed record ShadowInvitation(ShadowResponse Response, string Invitation)
{
    /// <summary>Without the invitation.</summary>
    public override string ToString() => $"{nameof(ShadowInvitation)} {{ {nameof(Response)} = {Response} }}";
}

/// <summary>The server, or the user of the session, refused to have it shadowed.</summary>
public sealed class ShadowRefusedException(ShadowResponse response) : Exception(Describe(response))
{
    /// <summary>Why; a value that the enumeration does not have for a reason that the specification does not have.</summary>
    public ShadowResponse Response { get; } = response;

    private static string Describe(ShadowResponse response) => response switch
    {
        ShadowResponse.Decline => "The user of the session declined.",
        ShadowResponse.PolicyPermissionRequired => "The policy of the server requires the permission of the user.",
        ShadowResponse.PolicyDisabled => "The policy of the server allows no shadowing.",
        ShadowResponse.PolicyViewOnly => "The policy of the server allows viewing only.",
        ShadowResponse.PolicyViewOnlyPermissionRequired =>
            "The policy of the server allows viewing only, with the permission of the user.",
        ShadowResponse.SessionAlreadyControlled => "Somebody else controls the session.",
        _ => $"The server refused with the unknown answer {(ushort)response}.",
    };
}

/// <summary>The operation of <c>SessEnvPublicRpc</c> (MS-TSTS 3.10), on the named pipe <see cref="Pipe"/>.</summary>
public static class SessionEnvironment
{
    public const string Pipe = "SessEnvPublicRpc";

    /// <summary>The largest invitation, in characters with the NUL.</summary>
    internal const uint MaxInvitation = 8192;

    public static readonly SyntaxId Interface = new("1257b580-ce2f-4109-82d6-a9459d0bf6bc", 1, 0);

    /// <summary>
    /// The maximum count of the invitation is the one of the request, whatever the length of its text
    /// (<c>[string, size_is(cchInvitation)]</c>).
    /// </summary>
    public static readonly RpcOperation<
        (uint SessionId, ushort Control, ushort Permission, uint MaximumInvitation),
        (ushort Response, ConformantVaryingArray<ushort> Invitation, uint Status)> Shadow2 =
        new(
            Interface,
            0,
            "RpcShadow2",
            Parameters(U32, Enum16, Enum16, Ranged(U32, 1, MaxInvitation)),
            Parameters(Enum16, ConformantVarying(U16), U32));

    /// <summary>
    /// A text as <see cref="Shadow2"/> answers it, with room for <paramref name="maximum"/> characters.
    /// </summary>
    public static ConformantVaryingArray<ushort> ToInvitation(string text, uint maximum)
    {
        ArgumentNullException.ThrowIfNull(text);
        return new ConformantVaryingArray<ushort>(TerminalServicesTypes.WithNul(text), maximum);
    }
}

/// <summary>
/// Shadows the sessions of a server, on a connection bound to <see cref="SessionEnvironment.Interface"/>.
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class SessionEnvironmentClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>
    /// Asks to watch or to control a session. With <see cref="ShadowPermission.Silent"/> the answer comes at once, and
    /// with <see cref="ShadowPermission.Request"/> it waits for the user, for as long as that takes.
    /// </summary>
    /// <returns>The answer; a refusal is no exception.</returns>
    public async Task<ShadowInvitation> ShadowAsync(
        int sessionId,
        ShadowControl control = ShadowControl.View,
        ShadowPermission permission = ShadowPermission.Request,
        CancellationToken cancellationToken = default)
    {
        var request = ((uint)sessionId, (ushort)control, (ushort)permission, SessionEnvironment.MaxInvitation);
        var (response, invitation, status) = await Rpc
            .CallAsync(SessionEnvironment.Shadow2, request, cancellationToken).ConfigureAwait(false);
        TerminalServicesTypes.ThrowIfFailed(SessionEnvironment.Shadow2.Name, status);
        return new ShadowInvitation((ShadowResponse)response, WindowsTypes.Text(invitation.Items));
    }

    /// <summary>
    /// Asks to watch or to control a session as <see cref="ShadowAsync"/> does, and reads the invitation for the RDP
    /// client. It asks once: to ask for less after a refusal is up to the caller.
    /// </summary>
    /// <exception cref="ShadowRefusedException">The server or the user said no.</exception>
    /// <exception cref="WireFormatException">The server said yes, with an invitation that cannot be used.</exception>
    public async Task<SessionInvitation> RequestShadowAsync(
        int sessionId,
        ShadowControl control = ShadowControl.View,
        ShadowPermission permission = ShadowPermission.Request,
        CancellationToken cancellationToken = default)
    {
        var answer = await ShadowAsync(sessionId, control, permission, cancellationToken).ConfigureAwait(false);
        return answer.Response == ShadowResponse.Allow
            ? SessionInvitation.Parse(answer.Invitation)
            : throw new ShadowRefusedException(answer.Response);
    }
}
