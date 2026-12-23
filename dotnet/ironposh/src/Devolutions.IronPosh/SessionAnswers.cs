using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh;

/// <summary>
/// Tells a transport when the client waits for an answer of the session itself: see
/// <see cref="IPsrpTransport.ExpectsSessionData"/>. Whoever only passes messages on does not know otherwise.
/// </summary>
internal sealed class SessionAnswers(IPsrpTransport shell)
{
    private readonly object _gate = new();
    private readonly Defragmenter _sent = new(), _received = new();
    private int _expected;

    /// <summary>Whether something was not understood: an answer may come at any time then.</summary>
    private bool _isLost;

    /// <summary>The client sends this to the session. Called before it is passed on, in order.</summary>
    public void Sending(ReadOnlyMemory<byte> block) => Count(_sent, block, type => type switch
    {
        PsrpMessageType.InitRunspacePool or PsrpMessageType.PublicKey or PsrpMessageType.SetMaxRunspaces
            or PsrpMessageType.SetMinRunspaces or PsrpMessageType.GetAvailableRunspaces
            or PsrpMessageType.ResetRunspaceState => 1,
        _ => 0,
    });

    /// <summary>The session sent this.</summary>
    public void Received(ReadOnlyMemory<byte> block) => Count(_received, block, type => type switch
    {
        PsrpMessageType.RunspacePoolState or PsrpMessageType.EncryptedSessionKey
            or PsrpMessageType.RunspaceAvailability => -1,
        _ => 0,
    });

    private void Count(Defragmenter messages, ReadOnlyMemory<byte> block, Func<PsrpMessageType, int> change)
    {
        lock (_gate)
        {
            if (_isLost)
            {
                return;
            }

            try
            {
                foreach (var message in messages.Add(block))
                {
                    _expected = Math.Max(0, _expected + change(message.Type));
                }
            }
            catch (PsrpException)
            {
                // Whom it is for refuses it, or knows better.
                _isLost = true;
            }

            shell.ExpectsSessionData = _isLost || _expected > 0;
        }
    }
}
