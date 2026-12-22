using System.Net;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Pdu;

namespace Devolutions.IronSmb.Server;

/// <summary>Who authenticated.</summary>
/// <param name="User"><c>DOMAIN\user</c> when the account has a domain.</param>
/// <param name="SessionKey">The key of the authentication.</param>
/// <param name="Flags">Whether it is a guest, or nobody.</param>
internal sealed record Identity(string User, byte[] SessionKey, SessionFlags Flags);

/// <summary>
/// The server side of an authentication, whose step runs while the state of the server is not locked: an account that
/// is disposed of, or used again, in the meantime does no harm.
/// </summary>
internal sealed class Acceptor : IDisposable
{
    private readonly IReadOnlyList<NetworkCredential> _accounts;
    private readonly ISecurityContext _context;

    /// <summary>Set for a client that gets a session without proving anything.</summary>
    private Identity? _unproven;

    /// <summary>A SPNEGO <c>NegTokenResp</c> that says accept-completed (RFC 4178 4.2.2).</summary>
    private static readonly byte[] s_acceptCompleted = [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];

    private bool _busy;
    private bool _disposed;

    public Acceptor(ISecurityContextFactory factory, IReadOnlyList<NetworkCredential> accounts)
    {
        _accounts = accounts;
        _context = factory.CreateServer(new ServerSecurityOptions { Accounts = accounts });
    }

    /// <summary>Takes a client without a name.</summary>
    public bool AllowAnonymous { get; init; }

    /// <summary>Makes a guest of a user who is none of the accounts.</summary>
    public bool UnknownUsersAreGuests { get; init; }

    /// <summary>Whether a step can begin: the last one has ended.</summary>
    public bool TryBegin() => !_busy && !_disposed && (_busy = true);

    /// <summary>Runs the step that began, without the lock.</summary>
    public ValueTask<SecurityStep> StepAsync(ReadOnlyMemory<byte> token, CancellationToken cancellationToken)
    {
        if ((AllowAnonymous || UnknownUsersAreGuests)
            && NtlmClientName.Find(token.Span) is { } name
            && Unproven(name) is { } identity)
        {
            _unproven = identity;
            return ValueTask.FromResult(new SecurityStep(s_acceptCompleted, true));
        }

        return _context.StepAsync(token, cancellationToken);
    }

    /// <summary>Ends the step; whether the authentication still counts.</summary>
    public bool End()
    {
        _busy = false;
        if (_disposed)
        {
            _context.Dispose();
        }

        return !_disposed;
    }

    /// <summary>
    /// After the last step: who the client is. Null when it is none of the accounts.
    /// </summary>
    /// <remarks>Accounts of two domains may have the same name: the domain tells them apart.</remarks>
    public Identity? Result()
    {
        if (_unproven is not null)
        {
            return _unproven;
        }

        var client = _context.ClientName ?? "";
        var (name, domain) = client.IndexOf('\\') is >= 0 and var slash ? (client[(slash + 1)..], client[..slash])
            : client.LastIndexOf('@') is > 0 and var at ? (client[..at], client[(at + 1)..])
            : (client, "");

        // The domain the client gave picks one of the accounts with this name; without one, it is the first.
        var account = _accounts
            .FirstOrDefault(account => account.UserName.Equals(client, StringComparison.OrdinalIgnoreCase))
            ?? _accounts.FirstOrDefault(account => account.UserName.Equals(name, StringComparison.OrdinalIgnoreCase)
                && (domain.Length == 0 || account.Domain.Length == 0
                    || account.Domain.Equals(domain, StringComparison.OrdinalIgnoreCase)));
        return account is null ? null
            : new Identity(
                account.Domain.Length == 0 ? account.UserName : $@"{account.Domain}\{account.UserName}",
                _context.GetSessionKey(),
                SessionFlags.None);
    }

    private Identity? Unproven(string name)
    {
        // Their session key is all zeros ([MS-NLMP] 5.1).
        if (name.Length == 0)
        {
            return AllowAnonymous ? new Identity("ANONYMOUS LOGON", new byte[16], SessionFlags.IsNull) : null;
        }

        return UnknownUsersAreGuests
            && !_accounts.Any(account => account.UserName.Equals(name, StringComparison.OrdinalIgnoreCase))
                ? new Identity("Guest", new byte[16], SessionFlags.IsGuest)
                : null;
    }

    public void Dispose()
    {
        if (!_disposed)
        {
            _disposed = true;
            if (!_busy)
            {
                _context.Dispose();
            }
        }
    }
}

/// <summary>Reads the user name of an NTLM AUTHENTICATE_MESSAGE ([MS-NLMP] 2.2.1.3), also inside SPNEGO.</summary>
internal static class NtlmClientName
{
    private const int UserNameField = 36;
    private const int FlagsField = 60;

    /// <summary>The name, empty for an anonymous client; null when there is no such message.</summary>
    public static string? Find(ReadOnlySpan<byte> token)
    {
        var start = token.IndexOf("NTLMSSP\0\x03\0\0\0"u8);
        if (start < 0)
        {
            return null;
        }

        try
        {
            var message = token[start..];
            var field = new WireReader(message[UserNameField..]);
            var length = field.ReadUInt16LittleEndian();
            _ = field.ReadUInt16LittleEndian();
            var offset = field.ReadUInt32LittleEndian();
            if (length == 0)
            {
                return "";
            }

            var isUnicode = (message[FlagsField] & 1) != 0;
            var name = message.Slice(checked((int)offset), length);
            return (isUnicode ? Encoding.Unicode : Encoding.Latin1).GetString(name);
        }
        catch (Exception e) when (e is WireFormatException or ArgumentOutOfRangeException or IndexOutOfRangeException
            or OverflowException)
        {
            return null;
        }
    }
}
