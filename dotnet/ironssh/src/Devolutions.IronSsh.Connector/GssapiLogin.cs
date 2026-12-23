using System.ComponentModel;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSsh.Connector;

/// <summary>Answers the <c>gssapi-with-mic</c> events of a <see cref="ClientConnector"/> with a Kerberos context.</summary>
/// <param name="createContext">Creates the client side of an exchange with the server; null refuses the method.</param>
public sealed class GssapiInitiator(Func<ISecurityContext>? createContext) : IDisposable
{
    private ISecurityContext? _context;

    /// <summary>Why the context failed, if it did.</summary>
    public string? Error { get; private set; }

    /// <summary>
    /// Whether the server got what it needs to act as the user, once the context is complete: see
    /// <see cref="ISecurityContext.IsDelegated"/>. Read it before <see cref="Dispose"/>.
    /// </summary>
    public bool IsDelegated => _context is { IsComplete: true, IsDelegated: true };

    /// <summary>
    /// Runs a step with the server's token, and signs <paramref name="micData"/> once the context is complete. Null when the
    /// context failed: the login goes on with the next method.
    /// </summary>
    public async ValueTask<(byte[] Token, byte[]? Mic)?> StepAsync(
        byte[] serverToken, byte[] micData, CancellationToken cancellationToken)
    {
        if (createContext is null)
        {
            Error = "no account is configured";
            return null;
        }

        try
        {
            _context ??= createContext();
            var step = await _context.StepAsync(serverToken, cancellationToken).ConfigureAwait(false);
            return (step.Token.ToArray(), step.IsComplete ? _context.Sign(micData) : null);
        }
        catch (Exception e) when (IsContextFailure(e))
        {
            Error = e.Message;
            return null;
        }
    }

    public void Dispose() => _context?.Dispose();

    internal static bool IsContextFailure(Exception exception) =>
        exception is AuthenticationException or NotSupportedException or Win32Exception or IOException;
}

/// <summary>Answers the <c>gssapi-with-mic</c> events of a <see cref="ServerConnector"/> with a Kerberos context.</summary>
/// <param name="createContext">
/// Creates the server side of an exchange, one for each login attempt; null refuses the method.
/// </param>
public sealed class GssapiAcceptor(Func<ISecurityContext>? createContext) : IDisposable
{
    private ISecurityContext? _context;

    /// <summary>Runs a step with the token of the client: give the result to <see cref="Answer"/>.</summary>
    public async ValueTask<SecurityStep?> StepAsync(ServerEvent.GssapiStep step, CancellationToken cancellationToken)
    {
        try
        {
            if (step.IsFirst)
            {
                Dispose();
                _context = createContext?.Invoke();
            }

            return _context is null
                ? null
                : await _context.StepAsync(step.Token, cancellationToken).ConfigureAwait(false);
        }
        catch (Exception e) when (GssapiInitiator.IsContextFailure(e))
        {
            return null;
        }
    }

    /// <summary>Answers <see cref="ServerEvent.GssapiStep"/>: without a result, the login is refused.</summary>
    public static void Answer(ServerConnector server, SecurityStep? result)
    {
        if (result is { } done)
        {
            server.GssapiStep(done.Token.ToArray(), done.IsComplete);
        }
        else
        {
            server.GssapiFailed();
        }
    }

    /// <summary>Handles <see cref="ServerEvent.GssapiMic"/>: without a valid signature, the login is refused.</summary>
    public void Verify(ServerConnector server, ServerEvent.GssapiMic mic)
    {
        string? principal = null;
        try
        {
            if (_context is { IsComplete: true })
            {
                _context.VerifySignature(mic.Data, mic.Mic);
                principal = _context.ClientName;
            }
        }
        catch (Exception e) when (GssapiInitiator.IsContextFailure(e))
        {
            // Refused, as below.
        }

        if (principal is null)
        {
            server.GssapiFailed();
        }
        else
        {
            server.GssapiVerified(principal);
        }
    }

    public void Dispose()
    {
        _context?.Dispose();
        _context = null;
    }
}
