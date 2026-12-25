using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces.Netlogon;

/// <summary>
/// The account of a computer in its domain, and the secret that it shares with the domain controllers. Dispose it to wipe
/// that secret.
/// </summary>
public sealed class ComputerAccount : IDisposable
{
    private readonly byte[] _hash;
    private bool _isDisposed;

    /// <summary>The account of a member of the domain.</summary>
    /// <param name="domain">The NetBIOS name of the domain.</param>
    /// <param name="computer">The NetBIOS name of the computer.</param>
    /// <param name="password">The password of its account.</param>
    public ComputerAccount(string domain, string computer, string password)
    {
        ArgumentNullException.ThrowIfNull(domain);
        ArgumentNullException.ThrowIfNull(computer);
        ArgumentNullException.ThrowIfNull(password);
        Domain = domain;
        Computer = computer;
        Name = computer + "$";
        _hash = LegacyEncryptedPassword.HashOf(password);
    }

    public string Domain { get; }

    public string? DnsDomain { get; init; }

    public string Computer { get; }

    /// <summary>The name of the account: that of the computer and <c>$</c>, by default.</summary>
    public string Name { get; init; }

    public SecureChannelType ChannelType { get; init; } = SecureChannelType.Workstation;

    public void Dispose()
    {
        _isDisposed = true;
        CryptographicOperations.ZeroMemory(_hash);
    }

    internal byte[] SessionKey(byte[] client, byte[] server)
    {
        ObjectDisposedException.ThrowIf(_isDisposed, this);
        return NetlogonCryptography.SessionKey(_hash, client, server);
    }
}

/// <summary>
/// A connection to a domain controller that the secure channel of a computer signs and seals, over which it checks NTLM
/// logins:
/// <code>
/// using var account = new ComputerAccount("CONTOSO", "WEB1", password);
/// var client = await SecureNetlogonClient.ConnectAsync("DC1", account, connect);
/// var login = await client.LogOnAsync(new NetworkLogon { ... });
/// </code>
/// Only the strong forms exist: AES-128 and HMAC-SHA256, packet privacy, and responses of NTLMv2.
/// </summary>
public sealed class SecureNetlogonClient : IAsyncDisposable
{
    /// <summary>The size of the response of NTLMv1, which is made with DES. The one of NTLMv2 is longer.</summary>
    private const int NtlmV1Response = 24;

    private readonly string _server;
    private readonly string _computer;
    private readonly NegotiateFlags _flags;

    /// <summary>One call at a time: see <see cref="NetlogonSecurityContext"/>.</summary>
    private readonly SemaphoreSlim _turn = new(1);

    private SecureNetlogonClient(RpcClient rpc, string server, string computer, NegotiateFlags flags) =>
        (Rpc, _server, _computer, _flags) = (rpc, server, computer, flags);

    /// <summary>
    /// The protected connection, which this client owns. Its calls must run one at a time, and to their end.
    /// </summary>
    public RpcClient Rpc { get; }

    /// <summary>
    /// Agrees on a session key with a domain controller, with <c>NetrServerReqChallenge</c> and
    /// <c>NetrServerAuthenticate3</c> on a connection without authentication, then opens another one that the key protects.
    /// </summary>
    /// <param name="server">The NetBIOS name of the domain controller.</param>
    /// <param name="account">The account of this computer.</param>
    /// <param name="connect">Opens a connection to the Netlogon service of the domain controller; called twice.</param>
    /// <param name="cancellationToken">Cancels it.</param>
    /// <exception cref="RpcException">The domain controller refuses the account.</exception>
    /// <exception cref="WireFormatException">
    /// The domain controller does not know the secret, does not take AES, or sends a weak challenge or credential.
    /// </exception>
    public static async Task<SecureNetlogonClient> ConnectAsync(
        string server,
        ComputerAccount account,
        Func<CancellationToken, Task<IRpcTransport>> connect,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(server);
        ArgumentNullException.ThrowIfNull(account);
        ArgumentNullException.ThrowIfNull(connect);
        var message = NetlogonSecurityContext.NegotiateMessage(account.Domain, account.DnsDomain, account.Computer);
        var (key, credential, flags) = await NegotiateAsync(server, account, connect, cancellationToken)
            .ConfigureAwait(false);
        try
        {
            var config = new BindConfig(NetlogonService.Interface) { AuthLevel = AuthLevel.PacketPrivacy };
            var binder = new Binder(config, new NetlogonSecurityContext(key, message), AuthType.Netlogon);
            var rpc = await RpcClient.BindAsync(
                await connect(cancellationToken).ConfigureAwait(false), binder, cancellationToken).ConfigureAwait(false);
            var client = new SecureNetlogonClient(rpc, server, account.Computer, flags);
            try
            {
                await client.CheckCapabilitiesAsync(new CredentialChain(key, credential), cancellationToken)
                    .ConfigureAwait(false);
                return client;
            }
            catch
            {
                await client.DisposeAsync().ConfigureAwait(false);
                throw;
            }
        }
        finally
        {
            CryptographicOperations.ZeroMemory(key);
        }
    }

    /// <summary>
    /// Has the domain controller check an NTLM login (<c>NetrLogonSamLogonEx</c>), of its domain or of one that it trusts. A
    /// refused login throws an <see cref="RpcException"/> with its <c>NTSTATUS</c>. Logins at the same time take turns; after
    /// one that was canceled while it ran, the connection is of no more use.
    /// </summary>
    /// <exception cref="ArgumentException">The response is one of NTLMv1, which is not sent.</exception>
    public async Task<NetworkLogonResult> LogOnAsync(NetworkLogon logon, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(logon);
        if (logon.NtResponse.Length <= NtlmV1Response)
        {
            throw new ArgumentException("not a response of NTLMv2", nameof(logon));
        }

        if (logon.Challenge.Length != 8
            || logon.NtResponse.Length > ushort.MaxValue
            || logon.LmResponse.Length > ushort.MaxValue)
        {
            throw new ArgumentException("a challenge or a response of another size", nameof(logon));
        }

        var info = new NetworkLogonInfo
        {
            Domain = logon.Domain,
            Options = logon.Options,
            User = logon.User,
            Workstation = logon.Workstation,
            Challenge = logon.Challenge,
            NtResponse = CountedBytes.Of(logon.NtResponse),
            LmResponse = CountedBytes.Of(logon.LmResponse),
        };
        (ushort Class, LogonLevel Level) level = _flags.HasFlag(NegotiateFlags.TransitiveTrusts)
            ? (6, new LogonLevel.NetworkTransitive(info))
            : (2, new LogonLevel.Network(info));
        var operation = SecureChannelService.LogOn;
        await _turn.WaitAsync(cancellationToken).ConfigureAwait(false);
        try
        {
            var (validation, _, _, status) = await Rpc.CallAsync(
                operation, (_server, _computer, level.Class, level.Level, LogonValidation.Level, 0u), cancellationToken)
                .ConfigureAwait(false);
            RpcException.ThrowIfFailed(operation.Name, status);
            return validation is LogonValidationBuffer.Sam4 { Value: { } user }
                ? user.ToResult()
                : throw new WireFormatException($"{operation.Name} returned nothing");
        }
        finally
        {
            _turn.Release();
        }
    }

    public async ValueTask DisposeAsync()
    {
        await Rpc.DisposeAsync().ConfigureAwait(false);
        _turn.Dispose();
    }

    private static async Task<(byte[] Key, byte[] Credential, NegotiateFlags Flags)> NegotiateAsync(
        string server,
        ComputerAccount account,
        Func<CancellationToken, Task<IRpcTransport>> connect,
        CancellationToken cancellationToken)
    {
        var rpc = await RpcClient.BindAsync(
            await connect(cancellationToken).ConfigureAwait(false),
            new Binder(new BindConfig(NetlogonService.Interface)),
            cancellationToken).ConfigureAwait(false);
        await using var _ = rpc.ConfigureAwait(false);

        var clientChallenge = NetlogonCryptography.CreateChallenge();
        var (serverChallenge, status) = await rpc.CallAsync(
            SecureChannelService.RequestChallenge, (server, account.Computer, clientChallenge), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(SecureChannelService.RequestChallenge.Name, status);
        if (NetlogonCryptography.IsWeak(serverChallenge))
        {
            throw new WireFormatException("the challenge of the domain controller is weak");
        }

        var key = account.SessionKey(clientChallenge, serverChallenge);
        try
        {
            var credential = NetlogonCryptography.Credential(key, clientChallenge);
            var (answer, flags, _, authenticated) = await rpc.CallAsync(
                SecureChannelService.Authenticate,
                (server, account.Name, (ushort)account.ChannelType, account.Computer, credential,
                    (uint)NegotiateFlags.Offered),
                cancellationToken).ConfigureAwait(false);
            RpcException.ThrowIfFailed(SecureChannelService.Authenticate.Name, authenticated);
            if (!((NegotiateFlags)flags).HasFlag(NegotiateFlags.Required))
            {
                throw new WireFormatException("the domain controller does not take AES and secure RPC");
            }

            if (NetlogonCryptography.IsWeak(answer)
                || !CryptographicOperations.FixedTimeEquals(
                    answer, NetlogonCryptography.Credential(key, serverChallenge)))
            {
                throw new WireFormatException("the domain controller does not know the secret of the computer");
            }

            return (key, credential, (NegotiateFlags)flags);
        }
        catch
        {
            CryptographicOperations.ZeroMemory(key);
            throw;
        }
    }

    /// <summary>
    /// Has the domain controller confirm what was negotiated: someone could have changed it, because the first connection is
    /// not protected.
    /// </summary>
    private async Task CheckCapabilitiesAsync(CredentialChain chain, CancellationToken cancellationToken)
    {
        var (negotiated, status) = await GetCapabilitiesAsync(chain, 1, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(SecureChannelService.GetCapabilities.Name, status);
        if (negotiated != new NetlogonCapabilities.Negotiated(_flags))
        {
            throw new WireFormatException("the domain controller negotiated something else");
        }

        NetlogonCapabilities requested;
        uint second;
        try
        {
            (requested, second) = await GetCapabilitiesAsync(chain, 2, cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Fault, Status: RpcStatus.NcaSFaultInvalidTag })
        {
            // From Windows' RPC layer: one that does not have this level, which came later.
            return;
        }

        if (second == SecureChannelService.InvalidLevel)
        {
            return;
        }

        RpcException.ThrowIfFailed(SecureChannelService.GetCapabilities.Name, second);
        if (requested != new NetlogonCapabilities.Requested(NegotiateFlags.Offered))
        {
            throw new WireFormatException("the domain controller was asked for something else");
        }
    }

    private async Task<(NetlogonCapabilities Capabilities, uint Status)> GetCapabilitiesAsync(
        CredentialChain chain, uint level, CancellationToken cancellationToken)
    {
        // The low half: it only has to be the same on both sides.
        var authenticator = chain.Next(unchecked((uint)DateTimeOffset.UtcNow.ToUnixTimeSeconds()));
        var (answer, capabilities, status) = await Rpc.CallAsync(
            SecureChannelService.GetCapabilities,
            (_server, _computer, authenticator, new NetlogonAuthenticator(), level),
            cancellationToken).ConfigureAwait(false);

        // A call that was denied, or that has a wrong level, has no authenticator in its answer.
        return status is SecureChannelService.AccessDenied or SecureChannelService.InvalidLevel || chain.IsAnswer(answer)
            ? (capabilities, status)
            : throw new WireFormatException("the authenticator of the domain controller is wrong");
    }
}
