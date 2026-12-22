using System.Security.Cryptography;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>The algorithms of one direction. <paramref name="Mac"/> is null for a cipher that authenticates by itself.</summary>
public sealed record DirectionAlgorithms(CipherAlgorithm Cipher, MacAlgorithm? Mac, Compression Compression)
{
    internal PacketKeySizes KeySizes => Cipher.GetKeySizes(Mac);
}

/// <summary>The algorithms a key exchange settled on (RFC 4253 section 7.1).</summary>
/// <param name="Kex">The key exchange method.</param>
/// <param name="HostKeyAlgorithm">The signature algorithm of the host key.</param>
/// <param name="ClientToServer">What protects the packets of the client.</param>
/// <param name="ServerToClient">What protects the packets of the server.</param>
public sealed record NegotiatedAlgorithms(
    KexMethod Kex,
    string HostKeyAlgorithm,
    DirectionAlgorithms ClientToServer,
    DirectionAlgorithms ServerToClient)
{
    /// <summary>Negotiates from what each side sent; the errors list what <paramref name="peer"/> offers.</summary>
    internal static NegotiatedAlgorithms Negotiate(KexInit client, KexInit server, SshAlgorithms algorithms, KexInit peer)
    {
        var kexName = client.KexAlgorithms.FirstMatch(server.KexAlgorithms);
        return new NegotiatedAlgorithms(
            (kexName is null ? null : algorithms.FindKexMethod(kexName))
                ?? throw SshConnectionException.NoCommonAlgorithm("key exchange", peer.KexAlgorithms),
            client.ServerHostKeyAlgorithms.FirstMatch(server.ServerHostKeyAlgorithms)
                ?? throw SshConnectionException.NoCommonAlgorithm("host key", peer.ServerHostKeyAlgorithms),
            NegotiateDirection(ClientLists(client), ClientLists(server), ClientLists(peer), algorithms),
            NegotiateDirection(ServerLists(client), ServerLists(server), ServerLists(peer), algorithms));
    }

    /// <summary>
    /// Whether the key exchange packet that <paramref name="sender"/> guessed must be ignored: the guess is right only when
    /// both sides prefer the same algorithms (RFC 4253 section 7), even if the exchange settles on the guessed ones.
    /// </summary>
    internal static bool IsWrongGuess(KexInit sender, KexInit receiver) =>
        sender.FirstKexPacketFollows
        && (sender.KexAlgorithms.FirstOrDefault() != receiver.KexAlgorithms.FirstOrDefault()
            || sender.ServerHostKeyAlgorithms.FirstOrDefault() != receiver.ServerHostKeyAlgorithms.FirstOrDefault());

    /// <summary>The <c>KEXINIT</c> of either side.</summary>
    internal static KexInit CreateKexInit(
        SshAlgorithms algorithms,
        IReadOnlyList<Compression> compression,
        NameList hostKeyAlgorithms,
        ReadOnlySpan<string> markers)
    {
        var ciphers = NameList.Create(algorithms.Ciphers.Where(cipher => cipher.IsSupported).Select(cipher => cipher.Name));
        var macs = NameList.Create(algorithms.Macs.Select(mac => mac.Name));
        var methods = NameList.Create(compression.Select(method => method.GetName()));
        return new KexInit
        {
            Cookie = RandomNumberGenerator.GetBytes(KexInit.CookieLength),
            KexAlgorithms = NameList.Create([.. OfferedKex(algorithms), .. markers]),
            ServerHostKeyAlgorithms = hostKeyAlgorithms,
            EncryptionClientToServer = ciphers,
            EncryptionServerToClient = ciphers,
            MacClientToServer = macs,
            MacServerToClient = macs,
            CompressionClientToServer = methods,
            CompressionServerToClient = methods,
        };
    }

    internal static IEnumerable<string> OfferedKex(SshAlgorithms algorithms) =>
        algorithms.KexMethods.Where(method => method.IsSupported).Select(method => method.Name);

    /// <summary>The key type that signs with an algorithm: RSA keys are <c>ssh-rsa</c>.</summary>
    internal static string KeyTypeOf(string algorithm) =>
        algorithm is "rsa-sha2-256" or "rsa-sha2-512" ? KeyType.Rsa.Name : algorithm;

    private static Lists ClientLists(KexInit init) =>
        new(init.EncryptionClientToServer, init.MacClientToServer, init.CompressionClientToServer);

    private static Lists ServerLists(KexInit init) =>
        new(init.EncryptionServerToClient, init.MacServerToClient, init.CompressionServerToClient);

    private static DirectionAlgorithms NegotiateDirection(Lists client, Lists server, Lists peer, SshAlgorithms algorithms)
    {
        var cipherName = client.Ciphers.FirstMatch(server.Ciphers);
        var cipher = (cipherName is null ? null : algorithms.FindCipher(cipherName))
            ?? throw SshConnectionException.NoCommonAlgorithm("cipher", peer.Ciphers);
        MacAlgorithm? mac = null;
        if (!cipher.IsAead)
        {
            var macName = client.Macs.FirstMatch(server.Macs);
            mac = (macName is null ? null : algorithms.FindMac(macName))
                ?? throw SshConnectionException.NoCommonAlgorithm("MAC", peer.Macs);
        }

        var compressionName = client.Compression.FirstMatch(server.Compression);
        var compression = (compressionName is null ? null : CompressionExtensions.Find(compressionName))
            ?? throw SshConnectionException.NoCommonAlgorithm("compression", peer.Compression);
        return new DirectionAlgorithms(cipher, mac, compression);
    }

    private readonly record struct Lists(NameList Ciphers, NameList Macs, NameList Compression);
}
