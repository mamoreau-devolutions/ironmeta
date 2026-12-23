using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;

namespace Devolutions.IronSspi.Negotiate;

/// <summary>The server side of SPNEGO (RFC 4178).</summary>
/// <remarks>
/// It asks for more than RFC 4178 5 does: the client's signature of its list of mechanisms is required, and the
/// exchange is complete only once it was verified. The exception is a client whose first token is enough to
/// authenticate it, as that of Kerberos is: it was made for the client's first choice, so nobody can have taken a
/// better one off the list.
/// </remarks>
/// <param name="accepted">
/// The mechanisms that the server accepts, of which the client chooses. One can have several identifiers.
/// </param>
internal sealed class SpnegoServer(IReadOnlyList<SpnegoMechanism> accepted) : SecurityExchange
{
    private byte[]? _mechanismList;
    private SpnegoMechanism _selected = accepted[0];
    private State _state;

    private enum State
    {
        Initial,

        /// <summary>The mechanism exchanges its tokens.</summary>
        InProgress,

        /// <summary>The client is authenticated, but its signature is still to come.</summary>
        MechListMic,

        /// <summary>The client uses NTLM without SPNEGO.</summary>
        Bare,
    }

    internal override Mechanism Active => _selected.Mechanism;

    internal override bool MayWait { get; } = accepted.Any(static item => item.Mechanism.MayWait);

    internal override async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (_state == State.Initial && NtlmMessage.TypeOf(token.Span) == NtlmMessage.Negotiate)
        {
            // When Kerberos is not possible, Windows leaves SPNEGO out, and its servers accept that. There is no list
            // of mechanisms to protect then, and all that follows is NTLM's own.
            _selected = accepted.FirstOrDefault(static item => item.Oid == SpnegoToken.NtlmOid);
            if (_selected.Mechanism is null)
            {
                throw SspiError.InvalidToken("the client uses NTLM, which the server does not accept");
            }

            _state = State.Bare;
        }

        switch (_state)
        {
            case State.Initial:
                return await StartAsync(SpnegoInit.Decode(token), cancellationToken).ConfigureAwait(false);
            case State.InProgress:
                return await ContinueAsync(SpnegoResponse.Decode(token), cancellationToken).ConfigureAwait(false);
            case State.MechListMic:
                return End(SpnegoResponse.Decode(token));
            default:
                return await Active.StepAsync(token, cancellationToken).ConfigureAwait(false);
        }
    }

    public override void Dispose()
    {
        foreach (var item in accepted)
        {
            item.Mechanism.Dispose();
        }
    }

    private async ValueTask<SecurityStep> StartAsync(SpnegoInit init, CancellationToken cancellationToken)
    {
        var choice = init.Mechanisms
            .Select((oid, index) => (Index: index, Item: accepted.FirstOrDefault(item => item.Oid == oid)))
            .FirstOrDefault(static choice => choice.Item.Mechanism is not null);
        if (choice.Item.Mechanism is null)
        {
            throw SspiError.InvalidToken("the client offers no mechanism that the server accepts");
        }

        _selected = choice.Item;
        _mechanismList = init.EncodeMechanisms();
        _state = State.InProgress;

        // The client's token, if any, is for its first choice. For another one, the client starts now.
        byte[]? answer = null;
        if (choice.Index == 0 && init.MechToken is { } token)
        {
            answer = await RunMechanismAsync(token, cancellationToken).ConfigureAwait(false);
        }

        var isComplete = _state == State.MechListMic;
        var state = isComplete ? SpnegoState.AcceptCompleted : SpnegoState.AcceptIncomplete;
        return new SecurityStep(new SpnegoResponse(state, _selected.Oid, answer).Encode(), isComplete);
    }

    private async ValueTask<SecurityStep> ContinueAsync(SpnegoResponse response, CancellationToken cancellationToken)
    {
        if (response.State == SpnegoState.Reject)
        {
            throw SspiError.InvalidToken("the client gave up");
        }

        if (response.ResponseToken is not { } token)
        {
            throw SspiError.InvalidToken("the client's SPNEGO token has none of the mechanism");
        }

        var answer = await RunMechanismAsync(token, cancellationToken).ConfigureAwait(false);
        if (_state != State.MechListMic)
        {
            return new SecurityStep(new SpnegoResponse(SpnegoState.AcceptIncomplete, ResponseToken: answer).Encode(), false);
        }

        var isComplete = response.MechListMic is not null;
        if (isComplete)
        {
            Active.VerifyMechanismList(_mechanismList, response.MechListMic);
        }

        // Without the client's signature, the server's own asks for it.
        var end = new SpnegoResponse(
            isComplete ? SpnegoState.AcceptCompleted : SpnegoState.AcceptIncomplete,
            ResponseToken: answer,
            MechListMic: Active.SignMechanismList(_mechanismList));
        return new SecurityStep(end.Encode(), isComplete);
    }

    private SecurityStep End(SpnegoResponse response)
    {
        if (response.State == SpnegoState.Reject || response.ResponseToken is { Length: > 0 })
        {
            throw SspiError.InvalidToken("the client did not end the negotiation as expected");
        }

        if (response.MechListMic is not { } signature)
        {
            throw SspiError.InvalidToken("the client did not protect its list of mechanisms (mechListMIC)");
        }

        Active.VerifyMechanismList(_mechanismList, signature);

        // A client that is done does not wait for more.
        return new SecurityStep(
            response.State == SpnegoState.AcceptCompleted ? default : new SpnegoResponse(SpnegoState.AcceptCompleted).Encode(),
            true);
    }

    /// <summary>Gives the mechanism its token, and returns its answer, or null when it has none.</summary>
    private async ValueTask<byte[]?> RunMechanismAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        var step = await Active.StepAsync(token, cancellationToken).ConfigureAwait(false);
        if (step.IsComplete)
        {
            _state = State.MechListMic;
        }

        return step.Token.IsEmpty ? null : step.Token.ToArray();
    }
}
