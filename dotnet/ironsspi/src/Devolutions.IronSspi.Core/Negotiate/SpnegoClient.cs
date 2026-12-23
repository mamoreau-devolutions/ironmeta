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
/// a better one off the list then. Windows does so when the context is to protect no messages, and always with
/// Kerberos.
/// </para>
/// <para>
/// A first choice that cannot even start, such as Kerberos without a KDC, is left out of the list with a reason that
/// <see cref="SspiError.AllowsAnotherMechanism"/> takes, if there is another mechanism.
/// </para>
/// </remarks>
/// <param name="offered">The mechanisms, the preferred one first. One can have several identifiers.</param>
internal sealed class SpnegoClient(IReadOnlyList<SpnegoMechanism> offered) : SecurityExchange
{
    private readonly IReadOnlyList<SpnegoMechanism> _all = offered;
    private IReadOnlyList<SpnegoMechanism> _offered = offered;

    /// <summary>The list as it was sent, which both sides sign.</summary>
    private byte[] _mechanismList = [];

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

    internal override bool MayWait { get; } = offered.Any(static item => item.Mechanism.MayWait);

    internal override async ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if (_state == State.Initial)
        {
            _state = State.InProgress;
            var first = await StartAsync(cancellationToken).ConfigureAwait(false);
            _isMechanismComplete = first.IsComplete;
            var init = new SpnegoInit([.. _offered.Select(static item => item.Oid)], first.Token.ToArray());
            _mechanismList = init.EncodeMechanisms();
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

        return step.Token.IsEmpty ? EndWithServer(response) : EndFirst(response, step.Token);
    }

    public override void Dispose()
    {
        foreach (var item in _all)
        {
            item.Mechanism.Dispose();
        }
    }

    /// <summary>Starts the mechanism that the client prefers, or else the next one.</summary>
    private async ValueTask<SecurityStep> StartAsync(CancellationToken cancellationToken)
    {
        while (true)
        {
            var others = _offered.Where(item => item.Mechanism != Active).ToArray();
            try
            {
                return await Active.StepAsync(default, cancellationToken).ConfigureAwait(false);
            }
            catch (SecurityContextException e) when (others.Length != 0 && SspiError.AllowsAnotherMechanism(e))
            {
                _offered = others;
                _selected = others[0];
            }
        }
    }

    /// <summary>The mechanism ends with a token of the client's, as NTLM does: the server signs last.</summary>
    private SecurityStep EndFirst(SpnegoResponse response, ReadOnlyMemory<byte> token)
    {
        if (response.MechListMic is not null)
        {
            // The server cannot have made it before it had the last token.
            throw SspiError.InvalidToken("the server signed the list of mechanisms too early");
        }

        return SignMechanismList(token.ToArray());
    }

    /// <summary>
    /// The mechanism ends with a token of the server's, as Kerberos does. The server may have signed the list already,
    /// or see no need to.
    /// </summary>
    private SecurityStep EndWithServer(SpnegoResponse response)
    {
        if (response.MechListMic is { } signature)
        {
            Active.VerifyMechanismList(_mechanismList, signature);
            return response.State == SpnegoState.AcceptCompleted
                ? new SecurityStep(default, true)
                : new SecurityStep(
                    new SpnegoResponse(
                        SpnegoState.AcceptCompleted, MechListMic: Active.SignMechanismList(_mechanismList)).Encode(),
                    true);
        }

        if (response.State != SpnegoState.AcceptCompleted)
        {
            return SignMechanismList(null);
        }

        CheckUnsigned();
        return new SecurityStep(default, true);
    }

    private SecurityStep SignMechanismList(byte[]? token)
    {
        _state = State.MechListMic;
        var answer = new SpnegoResponse(
            SpnegoState.AcceptIncomplete, ResponseToken: token, MechListMic: Active.SignMechanismList(_mechanismList));
        return new SecurityStep(answer.Encode(), false);
    }

    /// <summary>The server may leave its signature out only when it took the first choice.</summary>
    private void CheckUnsigned()
    {
        if (Active != _offered[0].Mechanism)
        {
            throw SspiError.DowngradeDetected();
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
            var chosen = _offered.FirstOrDefault(item => item.Oid == oid);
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
        else
        {
            CheckUnsigned();
        }

        return new SecurityStep(default, true);
    }
}
