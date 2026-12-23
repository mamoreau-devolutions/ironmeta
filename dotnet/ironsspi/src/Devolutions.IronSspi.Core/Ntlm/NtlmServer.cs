using System.Buffers.Binary;
using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>
/// The server side of NTLM (MS-NLMP 3.2), for NTLMv2 only. It knows the passwords of its accounts, so it needs no
/// domain controller.
/// </summary>
internal sealed class NtlmServer : NtlmMechanism
{
    /// <summary>What a CHALLENGE repeats of the client's flags: all those that have a meaning.</summary>
    private const NtlmFlags KnownFlags = NtlmFlags.Unicode
        | NtlmFlags.Oem
        | NtlmFlags.RequestTarget
        | NtlmFlags.Sign
        | NtlmFlags.Seal
        | NtlmFlags.LmKey
        | NtlmFlags.Ntlm
        | NtlmFlags.DomainSupplied
        | NtlmFlags.WorkstationSupplied
        | NtlmFlags.AlwaysSign
        | NtlmFlags.ExtendedSessionSecurity
        | NtlmFlags.TargetInfo
        | NtlmFlags.Version
        | NtlmFlags.Key128
        | NtlmFlags.KeyExchange
        | NtlmFlags.Key56;

    private readonly IReadOnlyList<NetworkCredential> _accounts;
    private readonly NtlmServerNames _names;
    private readonly byte[]? _channelBinding;
    private readonly bool _requiresChannelBinding;
    private byte[]? _negotiate;
    private byte[]? _challenge;
    private byte[]? _serverChallenge;
    private NtlmFlags _flags;
    private AccountName _client;
    private bool _hasChannelBinding;

    internal NtlmServer(ServerSecurityOptions options)
    {
        _accounts = [.. options.Accounts];
        foreach (var account in _accounts)
        {
            NtlmComputations.CheckPassword(account.Password);
        }

        _names = new NtlmServerNames(
            Name(options.NetBiosDomainName),
            Name(options.NetBiosComputerName),
            Name(options.DnsDomainName),
            Name(options.DnsComputerName));
        _channelBinding = options.ChannelBinding is { } binding ? ChannelBindingHash.Compute(binding) : null;
        _requiresChannelBinding = options.RequireChannelBinding;

        static string Name(string? name)
        {
            name ??= string.Empty;
            NtlmComputations.CheckName(name, "server's name");
            return name;
        }
    }

    internal override bool IsConfidential => _flags.HasFlag(NtlmFlags.Seal);

    internal override string? ClientName => _client.ToString();

    internal override bool? IsChannelBound => !_hasChannelBinding ? false : _channelBinding is null ? null : true;

    internal override bool? IsSigningRequested => _flags.HasFlag(NtlmFlags.Sign);

    internal override bool? IsEncryptionRequested => _flags.HasFlag(NtlmFlags.Seal);

    /// <summary>The time that the challenge tells.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Fills in the server challenge. Tests make it known.</summary>
    internal Action<byte[]> FillRandom { get; init; } = static bytes => RandomNumberGenerator.Fill(bytes);

    internal override SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        if (_negotiate is null)
        {
            return new SecurityStep(Challenge(token), false);
        }

        Authenticate(token);
        return new SecurityStep(default, true);
    }

    private byte[] Challenge(ReadOnlyMemory<byte> token)
    {
        var flags = NegotiateMessage.Decode(token.Span) & KnownFlags;
        _negotiate = token.ToArray();
        _serverChallenge = new byte[NtlmMessage.ChallengeLength];
        FillRandom(_serverChallenge);
        _challenge = new ChallengeMessage
        {
            Flags = flags | NtlmFlags.TargetInfo,
            ServerChallenge = _serverChallenge,
            TargetInfo = TargetInfo.ForChallenge(_names, Clock.GetUtcNow().ToFileTime()),
        }.Encode();
        return _challenge;
    }

    private void Authenticate(ReadOnlyMemory<byte> token)
    {
        var message = AuthenticateMessage.Decode(token);
        var response = NtResponse.Decode(message.NtResponse);
        var client = new AccountName(message.User, message.Domain);
        CheckChannelBinding(response.Pairs);

        // An empty name is an anonymous logon, which no account stands for.
        if (client.User.Length == 0 || FindAccount(client.ToString(), _accounts) is not { } account)
        {
            throw SspiError.LogonDenied("the client's account is not accepted here");
        }

        byte[] ntHash = [];
        byte[] responseKey = [];
        byte[] keyExchangeKey = [];
        byte[] sessionKey = [];
        try
        {
            ntHash = NtlmComputations.NtHash(account.Password);

            // With the names as the client wrote them, not those of the account: the client's key comes from its own.
            responseKey = NtlmComputations.ResponseKey(ntHash, message.User, message.Domain);

            // This is the proof of the password. A client may leave the MIC out, so that one alone proves nothing.
            if (!response.IsValid(responseKey, _serverChallenge))
            {
                throw SspiError.LogonDenied("the user name or the password was refused");
            }

            keyExchangeKey = NtlmComputations.KeyExchangeKey(responseKey, response.Proof);
            sessionKey = message.Flags.HasFlag(NtlmFlags.KeyExchange)
                ? NtlmComputations.ExchangeKey(keyExchangeKey, message.EncryptedSessionKey.Span)
                : [.. keyExchangeKey];

            // The proof covers this flag, while nothing but the MIC covers those of the message.
            if (TargetInfo.Find(response.Pairs, AvId.Flags) is { } pairFlags
                && (BinaryPrimitives.ReadUInt32LittleEndian(pairFlags.Span) & TargetInfo.HasMic) != 0)
            {
                CheckMic(token.Span, message.MicOffset, sessionKey);
            }

            Protection = new NtlmProtection(sessionKey, message.Flags, isClient: false);
            _client = client;
            _flags = message.Flags;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(ntHash);
            CryptographicOperations.ZeroMemory(responseKey);
            CryptographicOperations.ZeroMemory(keyExchangeKey);
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }

    private void CheckChannelBinding(List<AvPair> pairs)
    {
        // Windows sends zeros when it has no binding, which is the same as none (MS-NLMP 2.2.2.1).
        var sent = TargetInfo.Find(pairs, AvId.ChannelBindings) ?? default;
        _hasChannelBinding = sent.Span.ContainsAnyExcept((byte)0);
        if (!_hasChannelBinding)
        {
            if (_requiresChannelBinding)
            {
                throw SspiError.BadBindings("the client did not bind its authentication to the channel");
            }

            return;
        }

        if (_channelBinding is not null && !CryptographicOperations.FixedTimeEquals(sent.Span, _channelBinding))
        {
            throw SspiError.BadBindings("the client is bound to another channel");
        }
    }

    private void CheckMic(ReadOnlySpan<byte> message, int offset, ReadOnlySpan<byte> sessionKey)
    {
        if (message.Length - offset < AuthenticateMessage.MicLength)
        {
            throw new WireFormatException("the NTLM AUTHENTICATE message lacks the MIC that it announces");
        }

        var expected = NtlmComputations.Mic(sessionKey, _negotiate, _challenge, message, offset);
        if (!CryptographicOperations.FixedTimeEquals(expected, message.Slice(offset, AuthenticateMessage.MicLength)))
        {
            throw SspiError.LogonDenied("the NTLM messages were altered on the way");
        }
    }

    /// <summary>
    /// The account that the client's name means. Several can match when one of them has no domain: the one that says as
    /// much as the client does comes first, as in <see cref="ClientAccounts.Find"/>, which names the same one.
    /// </summary>
    private static NetworkCredential? FindAccount(string name, IReadOnlyList<NetworkCredential> accounts)
    {
        var hasDomain = HasDomain(name);
        return accounts.FirstOrDefault(
                account => HasDomain(AccountName.Of(account).ToString()) == hasDomain
                    && ClientAccounts.IsNtlmClient(name, account))
            ?? accounts.FirstOrDefault(account => ClientAccounts.IsNtlmClient(name, account));

        static bool HasDomain(string name)
        {
            var separator = name.IndexOf('\\', StringComparison.Ordinal);
            if (separator > 0)
            {
                return true;
            }

            var principal = name.LastIndexOf('@');
            return principal > separator + 1 && principal < name.Length - 1;
        }
    }
}
