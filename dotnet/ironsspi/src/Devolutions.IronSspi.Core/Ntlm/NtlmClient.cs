using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;

namespace Devolutions.IronSspi.Ntlm;

/// <summary>The client side of NTLM (MS-NLMP 3.1): NEGOTIATE, then AUTHENTICATE for the server's CHALLENGE.</summary>
internal sealed class NtlmClient : NtlmMechanism
{
    /// <summary>What both messages ask for. NTLMv2 is not a flag: it is what this client answers with.</summary>
    private const NtlmFlags CommonFlags = NtlmFlags.Unicode
        | NtlmFlags.RequestTarget
        | NtlmFlags.Ntlm
        | NtlmFlags.AlwaysSign
        | NtlmFlags.ExtendedSessionSecurity
        | NtlmFlags.Version
        | NtlmFlags.Key128
        | NtlmFlags.Key56;

    private readonly AccountName _account;
    private readonly byte[] _ntHash;
    private readonly string _targetName;
    private readonly string _workstation;
    private readonly byte[] _channelBinding;
    private readonly NtlmFlags _protectionFlags;
    private byte[]? _negotiate;

    internal NtlmClient(ClientSecurityOptions options, AccountName account)
    {
        _account = account;
        _targetName = options.TargetName;
        _workstation = options.Workstation ?? string.Empty;
        _channelBinding = options.ChannelBinding is { } binding ? ChannelBindingHash.Compute(binding) : [];

        // As in Windows, encryption takes signatures, and the DCE style takes both.
        IsConfidential = options.Encrypt || options.DceStyle;
        _protectionFlags = (IsConfidential ? NtlmFlags.Seal : NtlmFlags.None)
            | (IsConfidential || options.Sign ? NtlmFlags.Sign : NtlmFlags.None);
        NtlmComputations.CheckName(account.User, "user name");
        NtlmComputations.CheckName(account.Domain, "domain");
        NtlmComputations.CheckName(_targetName, "target name");
        NtlmComputations.CheckName(_workstation, "workstation's name");
        _ntHash = NtlmComputations.NtHash(options.Credential!.Password);
    }

    internal override bool IsConfidential { get; }

    /// <summary>The time, for a server that does not tell its own.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Fills in the client challenge, then the session key. Tests make them known.</summary>
    internal Action<byte[]> FillRandom { get; init; } = static bytes => RandomNumberGenerator.Fill(bytes);

    internal override SecurityStep Step(ReadOnlyMemory<byte> token)
    {
        if (_negotiate is null)
        {
            _negotiate = Negotiate();
            return new SecurityStep(_negotiate, false);
        }

        return new SecurityStep(Authenticate(token), true);
    }

    public override void Dispose()
    {
        CryptographicOperations.ZeroMemory(_ntHash);
        base.Dispose();
    }

    private byte[] Negotiate()
    {
        var flags = CommonFlags | NtlmFlags.Oem | _protectionFlags;
        if (IsConfidential)
        {
            flags |= NtlmFlags.LmKey | NtlmFlags.KeyExchange;
        }

        // This message has the OEM character set of the client, which the server does not know: only ASCII is the same
        // in all.
        var workstation = Ascii.IsValid(_workstation) ? Encoding.ASCII.GetBytes(_workstation) : [];
        if (workstation.Length != 0)
        {
            flags |= NtlmFlags.WorkstationSupplied;
        }

        return NegotiateMessage.Encode(flags, workstation);
    }

    private byte[] Authenticate(ReadOnlyMemory<byte> challengeToken)
    {
        // The MIC covers it as it came.
        var challenge = ChallengeMessage.Decode(challengeToken);
        var pairs = TargetInfo.Read(challenge.TargetInfo);
        var timestamp = TargetInfo.Find(pairs, AvId.Timestamp) is { } time
            ? BinaryPrimitives.ReadInt64LittleEndian(time.Span)
            : Clock.GetUtcNow().ToFileTime();
        var targetInfo = TargetInfo.ForAuthenticate(pairs, _channelBinding, _targetName);

        var clientChallenge = new byte[NtlmMessage.ChallengeLength];
        FillRandom(clientChallenge);
        var responseKey = NtlmComputations.ResponseKey(_ntHash, _account.User, _account.Domain);
        byte[] keyExchangeKey = [];
        byte[] sessionKey = [];
        try
        {
            var serverChallenge = challenge.ServerChallenge.Span;
            var response = NtResponse.Encode(responseKey, serverChallenge, clientChallenge, timestamp, targetInfo);
            keyExchangeKey = NtlmComputations.KeyExchangeKey(responseKey, response.AsSpan(0, NtlmComputations.KeyLength));

            var flags = CommonFlags | NtlmFlags.TargetInfo | _protectionFlags | (challenge.Flags & NtlmFlags.KeyExchange);
            flags |= _account.Domain.Length != 0 ? NtlmFlags.DomainSupplied : NtlmFlags.None;
            flags |= _workstation.Length != 0 ? NtlmFlags.WorkstationSupplied : NtlmFlags.None;
            byte[] encryptedKey = [];
            if (flags.HasFlag(NtlmFlags.KeyExchange))
            {
                sessionKey = new byte[NtlmComputations.KeyLength];
                FillRandom(sessionKey);
                encryptedKey = NtlmComputations.ExchangeKey(keyExchangeKey, sessionKey);
            }
            else
            {
                sessionKey = [.. keyExchangeKey];
            }

            var message = new AuthenticateMessage
            {
                Flags = flags,
                Domain = _account.Domain,
                User = _account.User,
                Workstation = _workstation,
                LmResponse = NtlmComputations.LmResponse(responseKey, serverChallenge, clientChallenge),
                NtResponse = response,
                EncryptedSessionKey = encryptedKey,
            };
            var encoded = message.Encode();
            NtlmComputations.Mic(sessionKey, _negotiate, challengeToken.Span, encoded, message.MicOffset)
                .CopyTo(encoded, message.MicOffset);
            Protection = new NtlmProtection(sessionKey, flags, isClient: true);
            return encoded;
        }
        finally
        {
            CryptographicOperations.ZeroMemory(responseKey);
            CryptographicOperations.ZeroMemory(keyExchangeKey);
            CryptographicOperations.ZeroMemory(sessionKey);
        }
    }
}
