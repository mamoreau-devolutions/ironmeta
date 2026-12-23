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
    private static readonly byte[] s_kerberosOid = [0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x12, 0x01, 0x02, 0x02];

    private readonly ISecurityContextFactory _factory;
    private readonly ServerSecurityOptions _options;

    /// <summary>Made for the first token.</summary>
    private ISecurityContext? _context;

    private bool _isRawNtlm;

    /// <summary>Set for a client that gets a session without proving anything.</summary>
    private Identity? _unproven;

    /// <summary>A SPNEGO <c>NegTokenResp</c> that says accept-completed (RFC 4178 4.2.2).</summary>
    private static readonly byte[] s_acceptCompleted = [0xA1, 0x07, 0x30, 0x05, 0xA0, 0x03, 0x0A, 0x01, 0x00];

    private bool _busy;
    private bool _disposed;

    public Acceptor(ISecurityContextFactory factory, ServerSecurityOptions options)
    {
        _factory = factory;
        _options = options;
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
        _context ??= CreateContext(token.Span);
        if ((AllowAnonymous || UnknownUsersAreGuests)
            && NtlmClientName.Find(token.Span) is { } name
            && Unproven(name) is { } identity)
        {
            _unproven = identity;
            return ValueTask.FromResult(new SecurityStep(_isRawNtlm ? [] : s_acceptCompleted, true));
        }

        return _context.StepAsync(token, cancellationToken);
    }

    /// <summary>Ends the step; whether the authentication still counts.</summary>
    public bool End()
    {
        _busy = false;
        if (_disposed)
        {
            _context?.Dispose();
        }

        return !_disposed;
    }

    /// <summary>
    /// After the last step: who the client is. Null when it is none of the accounts.
    /// </summary>
    /// <remarks>
    /// Accounts of two domains may have the same name: the domain tells them apart, and a Kerberos client always has
    /// one.
    /// </remarks>
    public Identity? Result()
    {
        if (_unproven is not null)
        {
            return _unproven;
        }

        return _context is null || ClientAccounts.Find(_context, _options) is not { } account ? null
            : new Identity(
                account.Domain.Length == 0 ? account.UserName : $@"{account.Domain}\{account.UserName}",
                _context.GetSessionKey(),
                SessionFlags.None);
    }

    /// <summary>
    /// A client uses SPNEGO, or a mechanism without it, as this library's does when its credential names the package.
    /// </summary>
    private ISecurityContext CreateContext(ReadOnlySpan<byte> token)
    {
        _isRawNtlm = token.StartsWith("NTLMSSP\0"u8);
        return _factory.CreateServer(new ServerSecurityOptions
        {
            Package = _isRawNtlm ? SecurityPackage.Ntlm
                : _options.KerberosKey is not null && IsRawKerberos(token) ? SecurityPackage.Kerberos
                : SecurityPackage.Negotiate,
            Accounts = _options.Accounts,
            KerberosKey = _options.KerberosKey,
            NetBiosDomainName = _options.NetBiosDomainName,
            NetBiosComputerName = _options.NetBiosComputerName,
            DnsDomainName = _options.DnsDomainName,
            DnsComputerName = _options.DnsComputerName,
        });
    }

    /// <summary>Whether the first element of the token is the mechanism Kerberos (RFC 4121 4.1).</summary>
    private static bool IsRawKerberos(ReadOnlySpan<byte> token)
    {
        if (token is not [0x60, var length, ..])
        {
            return false;
        }

        var header = length < 0x80 ? 2 : 2 + (length & 0x7F);
        return header <= token.Length && token[header..].StartsWith(s_kerberosOid);
    }

    private Identity? Unproven(string name)
    {
        // Their session key is all zeros ([MS-NLMP] 5.1).
        if (name.Length == 0)
        {
            return AllowAnonymous ? new Identity("ANONYMOUS LOGON", new byte[16], SessionFlags.IsNull) : null;
        }

        return UnknownUsersAreGuests
            && !_options.Accounts.Any(account => ClientAccounts.IsNtlmClient(name, account))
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
                _context?.Dispose();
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
