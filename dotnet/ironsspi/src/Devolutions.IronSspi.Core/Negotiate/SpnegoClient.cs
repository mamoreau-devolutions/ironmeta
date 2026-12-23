using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Negotiate;

/// <summary>The client side of SPNEGO (RFC 4178).</summary>
/// <remarks>
/// <para>
/// The first token has the client's list of mechanisms and, to save a leg, the first token of the one it prefers.
/// Nothing protects that list on the way, so each side ends with a signature of it, <c>mechListMIC</c>, made with the
/// keys of the mechanism.
/// </para>
/// <para>
/// A server may leave its signature out only when it took the client's first choice (RFC 4178 5): nobody can have taken
/// a better one off the list then. Windows does so when the context is to protect no messages.
/// </para>
/// </remarks>
/// <param name="offered">The mechanisms, the preferred one first. One can have several identifiers.</param>
internal sealed class SpnegoClient(IReadOnlyList<SpnegoMechanism> offered) : SecurityExchange
{
    private readonly byte[] _mechanismList =
        new SpnegoInit([.. offered.Select(static item => item.Oid)], null).EncodeMechanisms();

    private SpnegoMechanism _selected = offered[0];
    private State _state;
    private bool _hasSelection;
    private bool _isMechanismComplete;

    private enum State
    {
        Initial,

        /// <summary>The mechanism exchanges its tokens.</summary>
        InProgress,

        /// <summary>The client is done, and the server is to end the negotiation with its signature.</summary>
        MechListMic,
    }

    internal override Mechanism Active => _selected.Mechanism;

    internal override async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (_state == State.Initial)
        {
            _state = State.InProgress;
            var first = await Active.StepAsync(default, cancellationToken).ConfigureAwait(false);
            _isMechanismComplete = first.IsComplete;
            var init = new SpnegoInit([.. offered.Select(static item => item.Oid)], first.Token.ToArray());
            return new SecurityStep(init.Encode(), false);
        }

        var response = SpnegoResponse.Decode(token);
        if (response.State == SpnegoState.Reject)
        {
            throw SspiError.LogonDenied("the server refused the authentication");
        }

        if (_state == State.MechListMic)
        {
            return End(response);
        }

        var input = Select(response);
        if (input is null)
        {
            throw SspiError.InvalidToken(response.State == SpnegoState.AcceptCompleted
                ? "the server ended the authentication before it was complete"
                : "the server's SPNEGO token has none of the mechanism");
        }

        if (_isMechanismComplete)
        {
            throw SspiError.InvalidToken("the server's SPNEGO token has one more of the mechanism than expected");
        }

        var step = await Active.StepAsync(input, cancellationToken).ConfigureAwait(false);
        _isMechanismComplete = step.IsComplete;
        if (!step.IsComplete)
        {
            return new SecurityStep(
                new SpnegoResponse(SpnegoState.AcceptIncomplete, ResponseToken: step.Token.ToArray()).Encode(), false);
        }

        if (response.MechListMic is not null)
        {
            // The server cannot have made it before it had the last token.
            throw SspiError.InvalidToken("the server signed the list of mechanisms too early");
        }

        _state = State.MechListMic;
        var answer = new SpnegoResponse(
            SpnegoState.AcceptIncomplete,
            ResponseToken: step.Token.ToArray(),
            MechListMic: Active.SignMechanismList(_mechanismList));
        return new SecurityStep(answer.Encode(), false);
    }

    public override void Dispose()
    {
        foreach (var item in offered)
        {
            item.Mechanism.Dispose();
        }
    }

    /// <summary>
    /// Takes the mechanism that the server chose, which it tells in its first token, and returns the input of that
    /// mechanism: empty when it is to start now, null when the server sent none.
    /// </summary>
    private byte[]? Select(SpnegoResponse response)
    {
        var isFirst = !_hasSelection;
        _hasSelection = true;
        if (response.Mechanism is { } oid && oid != _selected.Oid)
        {
            var chosen = offered.FirstOrDefault(item => item.Oid == oid);
            if (!isFirst || chosen.Mechanism is null)
            {
                throw SspiError.InvalidToken("the server chose a mechanism that the client did not offer");
            }

            var isAnother = chosen.Mechanism != Active;
            _selected = chosen;
            if (isAnother)
            {
                // The token that went ahead was for another mechanism, so there is nothing to answer yet.
                _isMechanismComplete = false;
                return response.ResponseToken is null or []
                    ? []
                    : throw SspiError.InvalidToken("the server answered for a mechanism that has not started");
            }
        }

        return response.ResponseToken;
    }

    private SecurityStep End(SpnegoResponse response)
    {
        if (response.State != SpnegoState.AcceptCompleted || response.ResponseToken is { Length: > 0 })
        {
            throw SspiError.InvalidToken("the server did not end the negotiation as expected");
        }

        if (response.Mechanism is { } oid && oid != _selected.Oid)
        {
            throw SspiError.InvalidToken("the server chose a mechanism that the client did not offer");
        }

        if (response.MechListMic is { } signature)
        {
            Active.VerifyMechanismList(_mechanismList, signature);
        }
        else if (Active != offered[0].Mechanism)
        {
            throw SspiError.DowngradeDetected();
        }

        return new SecurityStep(default, true);
    }
}
