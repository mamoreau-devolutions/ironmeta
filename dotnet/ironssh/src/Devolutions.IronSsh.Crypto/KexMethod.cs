using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A key exchange method. Nearly all have the messages of ECDH (RFC 5656 section 4): elliptic curves, the post-quantum hybrids
/// of RFC 10042, and Diffie-Hellman in a fixed group, whose <c>mpint</c>s look like strings.
/// </summary>
public abstract class KexMethod
{
    private protected KexMethod(string name, HashAlgorithmName hash)
    {
        Name = name;
        Hash = hash;
    }

    /// <summary>The name to negotiate, such as <c>ecdh-sha2-nistp256</c>.</summary>
    public string Name { get; }

    /// <summary>The hash function of the exchange hash and of the key derivation.</summary>
    public HashAlgorithmName Hash { get; }

    /// <summary>Whether the method is designed to stay secure against a quantum computer.</summary>
    public abstract bool IsPostQuantum { get; }

    /// <summary>Whether this system has what the method needs.</summary>
    public abstract bool IsSupported { get; }

    /// <summary>A classical method.</summary>
    public static KexMethod Classical(string name, HashAlgorithmName hash, KeyAgreement agreement) =>
        new ClassicalKex(name, hash, agreement);

    /// <summary>
    /// A post-quantum hybrid: the public values are the mechanism's, then the curve's, and
    /// <c>K = HASH(K_PQ || K_CL)</c>, encoded as a <c>string</c>.
    /// </summary>
    public static KexMethod Hybrid(
        string name,
        HashAlgorithmName hash,
        KeyEncapsulation encapsulation,
        KeyAgreement agreement) => new HybridKex(name, hash, encapsulation, agreement);

    /// <summary>Starts an exchange on the client side.</summary>
    public abstract KexClient CreateClient();

    /// <summary>Starts an exchange on the server side.</summary>
    public virtual KexServer CreateServer() => new(this);

    /// <summary>
    /// The server side of the methods with one message each way: computes <c>K</c> and <c>H</c> from the client's message, and builds the reply.
    /// </summary>
    /// <param name="transcript">What both sides sent before.</param>
    /// <param name="init">The client's message.</param>
    /// <param name="hostKey">The server's public host key blob, <c>K_S</c>.</param>
    /// <param name="sign">Signs the exchange hash and returns the signature blob.</param>
    public (KexEcdhReply Reply, KexOutput Output) Respond(
        KexTranscript transcript,
        KexEcdhInit init,
        byte[] hostKey,
        Func<byte[], byte[]> sign)
    {
        var (publicKey, secret) = ServerExchange(init.ClientPublicKey);
        var exchangeHash = transcript.ExchangeHash(Hash, hostKey, init.ClientPublicKey, publicKey, secret);
        return (new KexEcdhReply(hostKey, publicKey, sign(exchangeHash)), new KexOutput(secret, exchangeHash, Hash));
    }

    public override string ToString() => Name;

    private protected abstract (byte[] PublicKey, SharedSecret Secret) ServerExchange(ReadOnlySpan<byte> clientPublicKey);
}

/// <summary>The client's side of a key exchange, with its ephemeral keys.</summary>
public abstract class KexClient : IDisposable
{
    private protected KexClient(KexMethod method) => Method = method;

    public KexMethod Method { get; }

    /// <summary>The public value of <see cref="KexEcdhInit"/>.</summary>
    public abstract byte[] PublicKey { get; }

    /// <summary>What the exchange hash covers besides the usual.</summary>
    private protected virtual byte[] HashedParameters => [];

    /// <summary>The payload to send first.</summary>
    public virtual byte[] GetFirstMessage() => new KexEcdhInit(PublicKey).ToArray();

    /// <summary>
    /// The payload that answers one of the server before its reply, which only group exchange has. Null when
    /// <paramref name="payload"/> is the reply, for <see cref="Finish(KexTranscript, ReadOnlySpan{byte}, string, SshAlgorithms?)"/>.
    /// </summary>
    public virtual byte[]? GetNextMessage(ReadOnlySpan<byte> payload) => null;

    /// <summary>Decodes the server's reply, then does as the other overload.</summary>
    public (HostKey HostKey, KexOutput Output) Finish(
        KexTranscript transcript,
        ReadOnlySpan<byte> payload,
        string hostKeyAlgorithm,
        SshAlgorithms? algorithms = null) => Finish(transcript, DecodeReply(payload), hostKeyAlgorithm, algorithms);

    /// <summary>
    /// Computes <c>K</c> and <c>H</c> from the server's reply, and checks its signature.
    /// </summary>
    /// <param name="transcript">What both sides sent before.</param>
    /// <param name="reply">The server's message.</param>
    /// <param name="hostKeyAlgorithm">The negotiated algorithm, which the signature must use.</param>
    /// <param name="algorithms">The key types to accept.</param>
    /// <returns>The host key, which the caller must still check against its known hosts, and the outcome.</returns>
    public (HostKey HostKey, KexOutput Output) Finish(
        KexTranscript transcript,
        KexEcdhReply reply,
        string hostKeyAlgorithm,
        SshAlgorithms? algorithms = null)
    {
        var secret = DeriveSecret(reply.ServerPublicKey);
        try
        {
            var hostKey = HostKey.Parse(reply.HostKey, algorithms);
            var hash = transcript.ExchangeHash(
                Method.Hash, reply.HostKey, PublicKey, reply.ServerPublicKey, secret, HashedParameters);
            hostKey.Verify(hostKeyAlgorithm, hash, reply.Signature);
            return (hostKey, new KexOutput(secret, hash, Method.Hash));
        }
        catch
        {
            secret.Dispose();
            throw;
        }
    }

    public abstract void Dispose();

    private protected virtual KexEcdhReply DecodeReply(ReadOnlySpan<byte> payload) => KexEcdhReply.Decode(payload);

    private protected abstract SharedSecret DeriveSecret(ReadOnlySpan<byte> serverPublicKey);
}

/// <summary>The server's side of a key exchange.</summary>
public class KexServer
{
    internal KexServer(KexMethod method) => Method = method;

    public KexMethod Method { get; }

    /// <summary>
    /// Answers a message of the client. The outcome comes with the last answer: it is null when the client has more to send,
    /// which only group exchange does.
    /// </summary>
    /// <param name="transcript">What both sides sent before.</param>
    /// <param name="payload">The client's message.</param>
    /// <param name="hostKey">The server's public host key blob, <c>K_S</c>.</param>
    /// <param name="sign">Signs the exchange hash and returns the signature blob.</param>
    public virtual (byte[] Message, KexOutput? Output) Answer(
        KexTranscript transcript, ReadOnlySpan<byte> payload, byte[] hostKey, Func<byte[], byte[]> sign)
    {
        var (reply, output) = Method.Respond(transcript, KexEcdhInit.Decode(payload), hostKey, sign);
        return (reply.ToArray(), output);
    }
}

/// <summary>
/// The shared secret <c>K</c> in its wire encoding, which is what the exchange hash and the key derivation take. Cleared
/// when disposed of, and never printed.
/// </summary>
public sealed class SharedSecret : IDisposable
{
    private readonly byte[] _encoded;

    private SharedSecret(byte[] encoded) => _encoded = encoded;

    /// <summary>The wire encoding, length included.</summary>
    public ReadOnlySpan<byte> Encoded => _encoded;

    /// <summary><c>K</c> as an <c>mpint</c>, from unsigned big-endian bytes.</summary>
    public static SharedSecret FromUnsigned(ReadOnlySpan<byte> bytes)
    {
        // Not through Mpint, which would leave a copy that nothing clears.
        var start = bytes.IndexOfAnyExcept((byte)0);
        var magnitude = start < 0 ? default : bytes[start..];
        var sign = !magnitude.IsEmpty && (magnitude[0] & 0x80) != 0 ? 1 : 0;
        return Encode(sign, magnitude);
    }

    /// <summary><c>K</c> as a <c>string</c>, for the post-quantum hybrids.</summary>
    public static SharedSecret FromString(ReadOnlySpan<byte> bytes) => Encode(0, bytes);

    public void Dispose() => CryptographicOperations.ZeroMemory(_encoded);

    private static SharedSecret Encode(int zeros, ReadOnlySpan<byte> bytes)
    {
        var encoded = new byte[sizeof(uint) + zeros + bytes.Length];
        System.Buffers.Binary.BinaryPrimitives.WriteInt32BigEndian(encoded, zeros + bytes.Length);
        bytes.CopyTo(encoded.AsSpan(sizeof(uint) + zeros));
        return new SharedSecret(encoded);
    }
}

/// <summary>What both sides sent before the key exchange, exactly as sent, for the exchange hash.</summary>
/// <param name="ClientIdentification"><c>V_C</c>, without its end of line.</param>
/// <param name="ServerIdentification"><c>V_S</c>, without its end of line.</param>
/// <param name="ClientKexInit"><c>I_C</c>, the payload of the client's <c>KEXINIT</c>.</param>
/// <param name="ServerKexInit"><c>I_S</c>, the payload of the server's <c>KEXINIT</c>.</param>
public sealed record KexTranscript(
    byte[] ClientIdentification,
    byte[] ServerIdentification,
    byte[] ClientKexInit,
    byte[] ServerKexInit)
{
    /// <summary>
    /// <c>HASH(V_C || V_S || I_C || I_S || K_S || Q_C || Q_S || K)</c>, with the parameters of a group exchange, already
    /// encoded, after <c>K_S</c>.
    /// </summary>
    public byte[] ExchangeHash(
        HashAlgorithmName hash,
        ReadOnlySpan<byte> hostKey,
        ReadOnlySpan<byte> clientPublicKey,
        ReadOnlySpan<byte> serverPublicKey,
        SharedSecret secret,
        ReadOnlySpan<byte> parameters = default)
    {
        var writer = new WireWriter(4096);
        writer.WriteSshBytes(ClientIdentification);
        writer.WriteSshBytes(ServerIdentification);
        writer.WriteSshBytes(ClientKexInit);
        writer.WriteSshBytes(ServerKexInit);
        writer.WriteSshBytes(hostKey);
        writer.WriteBytes(parameters);
        writer.WriteSshBytes(clientPublicKey);
        writer.WriteSshBytes(serverPublicKey);
        writer.WriteBytes(secret.Encoded);
        var digest = SshHash.HashData(hash, writer.WrittenSpan);
        writer.Clear();
        return digest;
    }
}

/// <summary>The outcome of a key exchange.</summary>
/// <param name="Secret">The shared secret, <c>K</c>.</param>
/// <param name="ExchangeHash">The exchange hash, <c>H</c>; the first of a connection is its session identifier.</param>
/// <param name="Hash">The hash function of the method.</param>
public sealed record KexOutput(SharedSecret Secret, byte[] ExchangeHash, HashAlgorithmName Hash) : IDisposable
{
    public void Dispose() => Secret.Dispose();
}

internal sealed class ClassicalKex(string name, HashAlgorithmName hash, KeyAgreement agreement) : KexMethod(name, hash)
{
    public override bool IsPostQuantum => false;

    public override bool IsSupported => agreement.IsSupported;

    /// <summary>The size of the group of Diffie-Hellman over a finite field; null on a curve.</summary>
    public int? GroupBits => (agreement as ModpGroup)?.Bits;

    public override KexClient CreateClient() => new Client(this, agreement.Generate());

    private protected override (byte[] PublicKey, SharedSecret Secret) ServerExchange(ReadOnlySpan<byte> clientPublicKey)
    {
        using var key = agreement.Generate();
        return (key.PublicKey, Derive(key, clientPublicKey));
    }

    public static SharedSecret Derive(KeyAgreementKey key, ReadOnlySpan<byte> peer)
    {
        var secret = key.DeriveSecret(peer);
        try
        {
            return SharedSecret.FromUnsigned(secret);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(secret);
        }
    }

    private sealed class Client(KexMethod method, KeyAgreementKey key) : KexClient(method)
    {
        public override byte[] PublicKey => key.PublicKey;

        public override void Dispose() => key.Dispose();

        private protected override SharedSecret DeriveSecret(ReadOnlySpan<byte> serverPublicKey) =>
            Derive(key, serverPublicKey);
    }
}

internal sealed class HybridKex(
    string name,
    HashAlgorithmName hash,
    KeyEncapsulation encapsulation,
    KeyAgreement agreement) : KexMethod(name, hash)
{
    public override bool IsPostQuantum => true;

    public override bool IsSupported => encapsulation.IsSupported && agreement.IsSupported;

    public override KexClient CreateClient() => new Client(this, encapsulation, agreement);

    private protected override (byte[] PublicKey, SharedSecret Secret) ServerExchange(ReadOnlySpan<byte> clientPublicKey)
    {
        Split(clientPublicKey, encapsulation.PublicKeyLength, out var encapsulationKey, out var peer);
        using var key = agreement.Generate();
        var classical = key.DeriveSecret(peer);
        var (ciphertext, postQuantum) = encapsulation.Encapsulate(encapsulationKey);
        return ([.. ciphertext, .. key.PublicKey], Combine(Hash, postQuantum, classical));
    }

    /// <summary>Splits a public value after its post-quantum part. The curve checks the length of the rest.</summary>
    private static void Split(
        ReadOnlySpan<byte> value,
        int length,
        out ReadOnlySpan<byte> postQuantum,
        out ReadOnlySpan<byte> classical)
    {
        if (value.Length < length)
        {
            throw new SshCryptoException(
                SshCryptoError.InvalidPublicKey,
                $"public value of {value.Length} bytes, shorter than its post-quantum part");
        }

        postQuantum = value[..length];
        classical = value[length..];
    }

    private static SharedSecret Combine(HashAlgorithmName hash, byte[] postQuantum, byte[] classical)
    {
        var input = new byte[postQuantum.Length + classical.Length];
        postQuantum.CopyTo(input, 0);
        classical.CopyTo(input, postQuantum.Length);
        var digest = SshHash.HashData(hash, input);
        try
        {
            return SharedSecret.FromString(digest);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(postQuantum);
            CryptographicOperations.ZeroMemory(classical);
            CryptographicOperations.ZeroMemory(input);
            CryptographicOperations.ZeroMemory(digest);
        }
    }

    private sealed class Client : KexClient
    {
        private readonly KeyEncapsulation _encapsulation;
        private readonly KeyEncapsulationKey _postQuantum;
        private readonly KeyAgreementKey _classical;

        public Client(KexMethod method, KeyEncapsulation encapsulation, KeyAgreement agreement)
            : base(method)
        {
            _encapsulation = encapsulation;
            _postQuantum = encapsulation.Generate();
            _classical = agreement.Generate();
            PublicKey = [.. _postQuantum.PublicKey, .. _classical.PublicKey];
        }

        public override byte[] PublicKey { get; }

        public override void Dispose()
        {
            _postQuantum.Dispose();
            _classical.Dispose();
        }

        private protected override SharedSecret DeriveSecret(ReadOnlySpan<byte> serverPublicKey)
        {
            Split(serverPublicKey, _encapsulation.CiphertextLength, out var ciphertext, out var peer);
            var classical = _classical.DeriveSecret(peer);
            return Combine(Method.Hash, _postQuantum.Decapsulate(ciphertext), classical);
        }
    }
}

/// <summary><c>CryptographicOperations.HashData</c>, which .NET 8 lacks.</summary>
internal static class SshHash
{
    public static byte[] HashData(HashAlgorithmName hash, ReadOnlySpan<byte> data) => hash.Name switch
    {
#pragma warning disable CA5350 // Only for the old key exchanges, which are off by default.
        "SHA1" => SHA1.HashData(data),
#pragma warning restore CA5350
        "SHA256" => SHA256.HashData(data),
        "SHA384" => SHA384.HashData(data),
        "SHA512" => SHA512.HashData(data),
        _ => throw SshCryptoException.Unsupported($"hash {hash.Name}"),
    };
}
