using System.Numerics;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>
/// A group for Diffie-Hellman over finite fields: the integers modulo a safe prime. Only for <see cref="SshAlgorithms.WithLegacy"/>:
/// <see cref="BigInteger"/> does not run in constant time and its values cannot be cleared, so both sides use a key once.
/// </summary>
internal sealed class ModpGroup : KeyAgreement
{
    /// <summary>The size of a private exponent, twice the strength of the hash of the largest group, as OpenSSH does.</summary>
    private const int ExponentLength = 64;

    /// <summary>The second Oakley group (RFC 2409 section 6.2), which SSH calls group 1.</summary>
    public static readonly ModpGroup Group1 = FromHex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF");

    /// <summary>The 2048-bit group of RFC 3526 section 3.</summary>
    public static readonly ModpGroup Group14 = FromHex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AACAA68FFFFFFFFFFFFFFFF");

    /// <summary>The 4096-bit group of RFC 3526 section 5.</summary>
    public static readonly ModpGroup Group16 = FromHex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
        "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
        "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6" +
        "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
        "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C934063199FFFFFFFFFFFFFFFF");

    /// <summary>The 8192-bit group of RFC 3526 section 7.</summary>
    public static readonly ModpGroup Group18 = FromHex(
        "FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DD" +
        "EF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7ED" +
        "EE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F" +
        "83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3B" +
        "E39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA0510" +
        "15728E5A8AAAC42DAD33170D04507A33A85521ABDF1CBA64ECFB850458DBEF0A8AEA71575D060C7DB3970F85A6E1E4C7" +
        "ABF5AE8CDB0933D71E8C94E04A25619DCEE3D2261AD2EE6BF12FFA06D98A0864D87602733EC86A64521F2B18177B200C" +
        "BBE117577A615D6C770988C0BAD946E208E24FA074E5AB3143DB5BFCE0FD108E4B82D120A92108011A723C12A787E6D7" +
        "88719A10BDBA5B2699C327186AF4E23C1A946834B6150BDA2583E9CA2AD44CE8DBBBC2DB04DE8EF92E8EFC141FBECAA6" +
        "287C59474E6BC05D99B2964FA090C3A2233BA186515BE7ED1F612970CEE2D7AFB81BDD762170481CD0069127D5B05AA9" +
        "93B4EA988D8FDDC186FFB7DC90A6C08F4DF435C93402849236C3FAB4D27C7026C1D4DCB2602646DEC9751E763DBA37BD" +
        "F8FF9406AD9E530EE5DB382F413001AEB06A53ED9027D831179727B0865A8918DA3EDBEBCF9B14ED44CE6CBACED4BB1B" +
        "DB7F1447E6CC254B332051512BD7AF426FB8F401378CD2BF5983CA01C64B92ECF032EA15D1721D03F482D7CE6E74FEF6" +
        "D55E702F46980C82B5A84031900B1C9E59E7C97FBEC7E8F323A97A7E36CC88BE0F1D45B7FF585AC54BD407B22B4154AA" +
        "CC8F6D7EBF48E1D814CC5ED20F8037E0A79715EEF29BE32806A1D58BB7C5DA76F550AA3D8A1FBFF0EB19CCB1A313D55C" +
        "DA56C9EC2EF29632387FE8D76E3C0468043E8F663F4860EE12BF2D5B0B7474D6E694F91E6DBE115974A3926F12FEE5E4" +
        "38777CB6A932DF8CD8BEC4D073B931BA3BC832B68D9DD300741FA7BF8AFC47ED2576F6936BA424663AAB639C5AE4F568" +
        "3423B4742BF1C978238F16CBE39D652DE3FDB8BEFC848AD922222E04A4037C0713EB57A81A23F0C73473FC646CEA306B" +
        "4BCBC8862F8385DDFA9D4B7FA2C087E879683303ED5BDD3A062B3CF5B3A278A66D2A13F83F44F82DDF310EE074AB6A36" +
        "4597E899A0255DC164F31CC50846851DF9AB48195DED7EA1B1D510BD7EE74D73FAF36BC31ECFA268359046F4EB879F92" +
        "4009438B481C6CD7889A002ED5EE382BC9190DA6FC026E479558E4475677E9AA9E3050E2765694DFC81F56E880B96E71" +
        "60C980DD98EDD3DFFFFFFFFFFFFFFFFF");

    private readonly BigInteger _prime;
    private readonly BigInteger _generator;

    private ModpGroup(Mpint prime, Mpint generator)
    {
        (Prime, Generator) = (prime, generator);
        (_prime, _generator) = (ToInteger(prime), ToInteger(generator));
        Bits = checked((int)_prime.GetBitLength());
    }

    public Mpint Prime { get; }

    public Mpint Generator { get; }

    /// <summary>The size of the prime.</summary>
    public int Bits { get; }

    /// <summary>
    /// The group that a server chose. Whether the prime is one is not checked, as in OpenSSH: the server signs its choice.
    /// </summary>
    public static ModpGroup FromServer(Mpint prime, Mpint generator, int minBits, int maxBits)
    {
        // The size first: the rest takes time with a huge number.
        if (!prime.TryGetUnsigned(out var magnitude) || magnitude.Length > (maxBits + 7) / 8 || !generator.TryGetUnsigned(out _))
        {
            throw Invalid($"a prime of more than {maxBits} bits, or a negative number");
        }

        var group = new ModpGroup(prime, generator);
        if (group.Bits < minBits || group.Bits > maxBits)
        {
            throw Invalid($"a prime of {group.Bits} bits, {minBits} to {maxBits} expected");
        }

        return !group._prime.IsEven && group.IsInRange(group._generator) ? group : throw Invalid("not a prime, or not a generator");

        static SshCryptoException Invalid(string reason) =>
            new(SshCryptoError.InvalidPublicKey, $"invalid Diffie-Hellman group: {reason}");
    }

    public override KeyAgreementKey Generate() => new Key(this);

    private static ModpGroup FromHex(string prime) =>
        new(Mpint.FromUnsigned(Convert.FromHexString(prime)), Mpint.FromInt64(2));

    private static BigInteger ToInteger(Mpint value) => new(value.TwosComplement, isUnsigned: false, isBigEndian: true);

    /// <summary>Whether a value is in <c>[2, p - 2]</c>: 1 and <c>p - 1</c> would give the secret away.</summary>
    private bool IsInRange(BigInteger value) => value > BigInteger.One && value < _prime - BigInteger.One;

    private sealed class Key : KeyAgreementKey
    {
        private readonly ModpGroup _group;
        private BigInteger _exponent;

        public Key(ModpGroup group)
        {
            _group = group;
            Span<byte> random = stackalloc byte[ExponentLength];
            RandomNumberGenerator.Fill(random);

            // Of a fixed length, and far from the small values.
            random[0] |= 0x80;
            _exponent = new BigInteger(random, isUnsigned: true, isBigEndian: true);
            CryptographicOperations.ZeroMemory(random);
            var value = BigInteger.ModPow(group._generator, _exponent, group._prime);
            PublicKey = value.ToByteArray(isUnsigned: false, isBigEndian: true);
        }

        /// <summary>The content of an <c>mpint</c>: on the wire, that is a <c>string</c>.</summary>
        public override byte[] PublicKey { get; }

        public override byte[] DeriveSecret(ReadOnlySpan<byte> peerPublicKey)
        {
            if (peerPublicKey.Length > (_group.Bits / 8) + 1)
            {
                throw InvalidPeer($"{peerPublicKey.Length} bytes, in a group of {_group.Bits} bits");
            }

            var peer = new BigInteger(peerPublicKey, isUnsigned: false, isBigEndian: true);
            return _group.IsInRange(peer)
                ? BigInteger.ModPow(peer, _exponent, _group._prime).ToByteArray(isUnsigned: true, isBigEndian: true)
                : throw InvalidPeer("not in the range of the group");
        }

        public override void Dispose() => _exponent = BigInteger.Zero;
    }
}

/// <summary>
/// Diffie-Hellman group exchange (RFC 4419, RFC 8270): the client says which sizes it accepts, and the server chooses the group.
/// </summary>
internal sealed class GroupExchangeKex(string name, HashAlgorithmName hash, int minBits, int preferredBits) : KexMethod(name, hash)
{
    /// <summary>Old Cisco devices fail when asked for more.</summary>
    internal const int MaxBits = 4096;

    private static readonly ModpGroup[] s_groups = [ModpGroup.Group1, ModpGroup.Group14, ModpGroup.Group16, ModpGroup.Group18];

    public override bool IsPostQuantum => false;

    public override bool IsSupported => true;

    /// <summary>The same, with another smallest group.</summary>
    public GroupExchangeKex WithMinimum(int bits) => new(Name, Hash, bits, Math.Max(preferredBits, bits));

    public override KexClient CreateClient() => new Client(this, new KexDhGexRequest((uint)minBits, (uint)preferredBits, MaxBits));

    public override KexServer CreateServer() => new Server(this);

    private protected override (byte[] PublicKey, SharedSecret Secret) ServerExchange(ReadOnlySpan<byte> clientPublicKey) =>
        throw new InvalidOperationException("The group comes first.");

    /// <summary>The smallest group that has what the client prefers, otherwise the largest that it accepts.</summary>
    private ModpGroup Choose(KexDhGexRequest request)
    {
        var (min, preferred, max) = (Math.Max(request.Min, (uint)minBits), request.Preferred, request.Max);
        if (request.Min > preferred || preferred > max)
        {
            throw new WireFormatException("group exchange request with sizes that are not in order");
        }

        var accepted = s_groups.Where(group => group.Bits >= min && group.Bits <= max).ToArray();
        return accepted.FirstOrDefault(group => group.Bits >= preferred)
            ?? accepted.LastOrDefault()
            ?? throw SshCryptoException.Unsupported($"Diffie-Hellman group of {request.Min} to {request.Max} bits");
    }

    /// <summary>What the exchange hash also covers.</summary>
    private static byte[] HashedGroup(KexDhGexRequest request, ModpGroup group)
    {
        var writer = new WireWriter(1024);
        writer.WriteUInt32BigEndian(request.Min);
        writer.WriteUInt32BigEndian(request.Preferred);
        writer.WriteUInt32BigEndian(request.Max);
        writer.WriteMpint(group.Prime);
        writer.WriteMpint(group.Generator);
        return writer.ToArray();
    }

    private sealed class Client(GroupExchangeKex method, KexDhGexRequest request) : KexClient(method)
    {
        private ModpGroup? _group;
        private KeyAgreementKey? _key;

        public override byte[] PublicKey =>
            _key?.PublicKey ?? throw new WireFormatException("the group must come before the reply of the group exchange");

        public override byte[] GetFirstMessage() => request.ToArray();

        public override byte[]? GetNextMessage(ReadOnlySpan<byte> payload)
        {
            if (_key is not null)
            {
                return null;
            }

            var message = KexDhGexGroup.Decode(payload);
            _group = ModpGroup.FromServer(message.Prime, message.Generator, (int)request.Min, (int)request.Max);
            _key = _group.Generate();
            return new KexDhGexInit(_key.PublicKey).ToArray();
        }

        public override void Dispose() => _key?.Dispose();

        private protected override byte[] HashedParameters => HashedGroup(request, _group!);

        private protected override KexEcdhReply DecodeReply(ReadOnlySpan<byte> payload)
        {
            var reply = KexDhGexReply.Decode(payload);
            return new KexEcdhReply(reply.HostKey, reply.F, reply.Signature);
        }

        private protected override SharedSecret DeriveSecret(ReadOnlySpan<byte> serverPublicKey) =>
            ClassicalKex.Derive(_key!, serverPublicKey);
    }

    private sealed class Server(GroupExchangeKex method) : KexServer(method)
    {
        private KexDhGexRequest? _request;
        private ModpGroup? _group;

        public override (byte[] Message, KexOutput? Output) Answer(
            KexTranscript transcript, ReadOnlySpan<byte> payload, byte[] hostKey, Func<byte[], byte[]> sign)
        {
            if (_group is null)
            {
                _request = KexDhGexRequest.Decode(payload);
                _group = method.Choose(_request);
                return (new KexDhGexGroup(_group.Prime, _group.Generator).ToArray(), null);
            }

            var init = KexDhGexInit.Decode(payload);
            using var key = _group.Generate();
            var secret = ClassicalKex.Derive(key, init.E);
            var exchangeHash = transcript.ExchangeHash(
                Method.Hash, hostKey, init.E, key.PublicKey, secret, HashedGroup(_request!, _group));
            return (
                new KexDhGexReply(hostKey, key.PublicKey, sign(exchangeHash)).ToArray(),
                new KexOutput(secret, exchangeHash, Method.Hash));
        }
    }
}
