using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;
using Xunit;

namespace Devolutions.IronSsh.Tests.Connector;

public class ModuleTests
{
    private static readonly SshAlgorithms Algorithms = NativeAlgorithms.Default;

    [Fact]
    public void ByteQueues()
    {
        var queue = new ByteQueue();
        var expected = new Queue<byte>();
        var random = new Random(1);
        for (var i = 0; i < 2000; i++)
        {
            var bytes = new byte[random.Next(500)];
            random.NextBytes(bytes);
            queue.Append(bytes);
            foreach (var value in bytes)
            {
                expected.Enqueue(value);
            }

            var count = random.Next(Math.Min(700, queue.Length) + 1);
            Assert.Equal(Enumerable.Range(0, count).Select(_ => expected.Dequeue()), queue.Take(count));
            Assert.Equal(expected.Count, queue.Length);
        }

        Assert.Throws<ArgumentOutOfRangeException>(() => queue.Consume(queue.Length + 1));
    }

    [Fact]
    public void ByteQueuesKeepTheirMemoryDuringATransferOnly()
    {
        var queue = new ByteQueue();
        var large = new byte[ByteQueue.SmallCapacity * 2];
        Use(large);
        for (var i = 0; i < ByteQueue.MaxSmallUses - 1; i++)
        {
            Use([1]);
        }

        Assert.Equal(large.Length, queue.Capacity);
        Use(large);
        for (var i = 0; i < ByteQueue.MaxSmallUses; i++)
        {
            Assert.Equal(large.Length, queue.Capacity);
            Use([1]);
        }

        Assert.Equal(0, queue.Capacity);
        Use(new byte[ByteQueue.MaxKeptCapacity + 1]);
        Assert.Equal(0, queue.Capacity);

        void Use(byte[] bytes)
        {
            queue.Append(bytes);
            Assert.Equal(bytes, queue.Take(bytes.Length));
        }
    }

    /// <summary>
    /// CPNI-957037: with CBC, a wrong length and a wrong MAC fail alike, after the same number of bytes, or an attacker learns
    /// from which it was a part of any block they send again.
    /// </summary>
    [Fact]
    public void CbcFailuresLookAlike()
    {
        var legacy = SshAlgorithms.Default.WithLegacy();
        foreach (var (cipher, mac) in legacy.Ciphers.Where(cipher => cipher.Name.EndsWith("-cbc")).SelectMany(
            cipher => legacy.Macs.Where(mac => !mac.IsEncryptThenMac).Select(mac => (cipher, mac))))
        {
            var errors = new HashSet<string>();
            foreach (var at in new[] { 0, 3, 40 })
            {
                using var sender = Layer(cipher, mac, sends: true);
                using var receiver = Layer(cipher, mac, sends: false);
                var output = new ByteQueue();
                sender.Send(new byte[50], output);
                var input = output.Take(output.Length);
                input[at] ^= 0x55;
                var queue = new ByteQueue();
                queue.Append(input);
                Assert.False(receiver.TryReceive(queue, out _, out _));
                queue.Append(new byte[PacketLayer.MaxWireLength - input.Length - 1]);
                Assert.False(receiver.TryReceive(queue, out _, out _));
                queue.Append([0]);
                var error = Assert.Throws<SshCryptoException>(() => receiver.TryReceive(queue, out _, out _));
                errors.Add($"{error.Error} {error.Message}");
            }

            Assert.Equal("PacketAuthentication packet authentication failed", Assert.Single(errors));
        }

        static PacketLayer Layer(CipherAlgorithm cipher, MacAlgorithm mac, bool sends)
        {
            var sizes = cipher.GetKeySizes(mac);
            using var keys = new DirectionKeys(
                new byte[sizes.Iv], [.. Enumerable.Range(0, sizes.EncryptionKey).Select(i => (byte)i)], new byte[sizes.IntegrityKey]);
            var layer = new PacketLayer();
            if (sends)
            {
                layer.SetOutgoing(cipher.Create(keys, mac), Compression.None, false);
            }
            else
            {
                layer.SetIncoming(cipher.Create(keys, mac), Compression.None, false);
            }

            return layer;
        }
    }

    [Fact]
    public void KeysWearOut()
    {
        using var packets = new PacketLayer();
        Assert.False(packets.AreKeysWorn);
        packets.SetPacketCounts(PacketLayer.MaxPacketsPerKey, 0);
        Assert.True(packets.AreKeysWorn);
        packets.SetOutgoing(PacketCipher.None, Compression.None, false);
        Assert.False(packets.AreKeysWorn);
        packets.SetPacketCounts(0, PacketLayer.MaxPacketsPerKey);
        Assert.True(packets.AreKeysWorn);
    }

    [Fact]
    public void ClientPreferenceWins()
    {
        var client = KexInit(
            "ecdh-sha2-nistp256,ext-info-c",
            "ssh-ed25519,rsa-sha2-256",
            "aes256-ctr,aes128-gcm@openssh.com",
            "hmac-sha2-512-etm@openssh.com,hmac-sha2-256-etm@openssh.com");
        var server = KexInit(
            "sntrup761x25519-sha512,ecdh-sha2-nistp256,kex-strict-s-v00@openssh.com",
            "rsa-sha2-256,ssh-ed25519",
            "aes128-gcm@openssh.com,aes256-ctr",
            "hmac-sha2-256-etm@openssh.com,hmac-sha2-512-etm@openssh.com");
        var negotiated = NegotiatedAlgorithms.Negotiate(client, server, Algorithms, server);
        Assert.Equal("ecdh-sha2-nistp256", negotiated.Kex.Name);
        Assert.Equal("ssh-ed25519", negotiated.HostKeyAlgorithm);
        Assert.Equal("aes256-ctr", negotiated.ClientToServer.Cipher.Name);
        Assert.Equal("hmac-sha2-512-etm@openssh.com", negotiated.ClientToServer.Mac?.Name);
    }

    [Fact]
    public void AeadNeedsNoMac()
    {
        var client = KexInit("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-gcm@openssh.com", "");
        var server = KexInit("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-gcm@openssh.com", "umac-64@openssh.com");
        Assert.Null(NegotiatedAlgorithms.Negotiate(client, server, Algorithms, server).ServerToClient.Mac);
    }

    [Theory]
    [InlineData("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-ctr", "hmac-sha1", "MAC", "hmac-sha1")]
    [InlineData("diffie-hellman-group14-sha256", "ssh-ed25519", "aes128-ctr", "", "key exchange", "diffie-hellman-group14-sha256")]
    [InlineData("ecdh-sha2-nistp256", "ssh-dss", "aes128-ctr", "", "host key", "ssh-dss")]
    [InlineData("ecdh-sha2-nistp256", "ssh-ed25519", "3des-cbc", "", "cipher", "3des-cbc")]
    public void NothingInCommon(string kex, string hostKey, string ciphers, string macs, string category, string offered)
    {
        var client = KexInit("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-ctr", "hmac-sha2-256-etm@openssh.com");
        var server = KexInit(kex, hostKey, ciphers, macs);
        var error = Assert.Throws<SshConnectionException>(
            () => NegotiatedAlgorithms.Negotiate(client, server, Algorithms, server));
        Assert.Equal(SshConnectionError.NoCommonAlgorithm, error.Error);
        Assert.Equal(category, error.AlgorithmCategory);
        Assert.Equal(offered, error.PeerAlgorithms!.ToString());
    }

    [Fact]
    public void Guesses()
    {
        var client = KexInit("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-ctr", "");
        var server = KexInit("ecdh-sha2-nistp256", "rsa-sha2-256,ssh-ed25519", "aes128-ctr", "");
        Assert.False(NegotiatedAlgorithms.IsWrongGuess(server, client));
        server = KexInit("ecdh-sha2-nistp256", "rsa-sha2-256,ssh-ed25519", "aes128-ctr", "", true);
        Assert.True(NegotiatedAlgorithms.IsWrongGuess(server, client));
        server = KexInit("ecdh-sha2-nistp256", "ssh-ed25519", "aes128-ctr", "", true);
        Assert.False(NegotiatedAlgorithms.IsWrongGuess(server, client));
    }

    [Fact]
    public void CompressionAcrossPackets()
    {
        using var compressor = new Compressor();
        using var decompressor = new Decompressor();
        byte[][] payloads =
        [
            "hello hello hello hello"u8.ToArray(),
            [.. Enumerable.Repeat((byte)7, 100_000)],
            [.. Enumerable.Range(0, 70_000).Select(i => (byte)i)],
            RandomNumberGenerator.GetBytes(100_000),
            [1],
        ];
        foreach (var payload in payloads)
        {
            Assert.Equal(payload, decompressor.Decompress(compressor.Compress(payload)));
        }

        // The dictionary carries over: a payload repeated soon compresses to a few bytes.
        decompressor.Decompress(compressor.Compress(payloads[0]));
        var again = compressor.Compress(payloads[0]);
        Assert.True(again.Length < 12, $"{again.Length}");
        Assert.Equal(payloads[0], decompressor.Decompress(again));
    }

    [Fact]
    public void BadCompressedData()
    {
        using var compressor = new Compressor();
        var bomb = compressor.Compress(new byte[Decompressor.MaxPayload + 1]);
        Fails(bomb);
        Fails("not zlib at all"u8.ToArray());
        Fails([]);
        Fails([0x78, 0x9c]);

        // A stream that its sender ended: nothing can follow it.
        using var ended = new MemoryStream();
        using (var zlib = new System.IO.Compression.ZLibStream(ended, System.IO.Compression.CompressionLevel.Optimal, true))
        {
            zlib.Write("the end"u8);
        }

        using var decompressor = new Decompressor();
        Assert.Equal("the end"u8.ToArray(), decompressor.Decompress(ended.ToArray()));
        Assert.Throws<SshConnectionException>(() => decompressor.Decompress([1, 2, 3]));

        static void Fails(byte[] data)
        {
            using var decompressor = new Decompressor();
            Assert.Throws<SshConnectionException>(() => decompressor.Decompress(data));
        }
    }

    [Fact]
    public void DelayedCompressionWaitsForAuthentication()
    {
        Assert.False(Compression.ZlibOpenSsh.IsActive(false));
        Assert.True(Compression.ZlibOpenSsh.IsActive(true));
        Assert.True(Compression.Zlib.IsActive(false));
        Assert.False(Compression.None.IsActive(true));
    }

    [Fact]
    public void HostKeyProofsAreBoundToTheSessionAndTheKey()
    {
        using var signer = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var other = UserKey.Generate(NativeAlgorithms.Ed25519);
        var key = HostKey.Parse(signer.PublicKeyBlob, Algorithms);
        var signature = signer.Sign("ssh-ed25519", HostKeyRotation.DataToSign([1, 2], signer.PublicKeyBlob));
        HostKeyRotation.VerifyProof(key, [1, 2], signature);
        Assert.Throws<SshCryptoException>(() => HostKeyRotation.VerifyProof(key, [1, 3], signature));
        Assert.Throws<SshCryptoException>(
            () => HostKeyRotation.VerifyProof(HostKey.Parse(other.PublicKeyBlob, Algorithms), [1, 2], signature));
        Assert.ThrowsAny<WireFormatException>(() => HostKeyRotation.VerifyProof(key, [1, 2], "garbage"u8.ToArray()));
    }

    [Fact]
    public void StringLists()
    {
        byte[][] items = ["a"u8.ToArray(), "bc"u8.ToArray()];
        Assert.Equal(items, HostKeyRotation.DecodeStrings(HostKeyRotation.EncodeStrings(items)));
        Assert.ThrowsAny<WireFormatException>(() => HostKeyRotation.DecodeStrings("\0\0\0\u0005ab"u8));
        Assert.ThrowsAny<WireFormatException>(() => HostKeyRotation.DecodeStrings(
            HostKeyRotation.EncodeStrings(Enumerable.Repeat("k"u8.ToArray(), 65))));
    }

    [Fact]
    public void ForwardsOfOnePortAreToldApart()
    {
        var forwards = new RemoteForwards<int>();
        forwards.Set("10.0.0.1", 80, 1);
        forwards.Set("localhost", 80, 2);
        Assert.Equal(1, Get("10.0.0.1", 80));
        Assert.Equal(2, Get("localhost", 80));
        Assert.Null(Get("10.0.0.1", 81));
        forwards.Remove("10.0.0.1", 80);
        Assert.Equal(2, Get("127.0.0.1", 80));
        forwards.Set("", 80, 3);
        Assert.Equal(3, Get("127.0.0.1", 80));

        int? Get(string address, uint port) => forwards.TryGet(address, port, out var target) ? target : null;
    }

    [Fact]
    public void TheFakeX11CookieIsReplaced()
    {
        var fake = X11Cookie.CreateRandom();
        var real = new X11Cookie(X11Cookie.MitMagicCookie, [.. Enumerable.Repeat((byte)7, 16)]);
        var length = fake.CreateSetup().Length;
        byte[] input = [.. fake.CreateSetup(), .. "requests"u8];
        foreach (var cut in new[] { 0, 11, 12, length - 1 })
        {
            Assert.False(X11Cookie.TryRewriteSetup(input.AsSpan(0, cut), fake, real, out _, out _));
        }

        Assert.True(X11Cookie.TryRewriteSetup(input, fake, real, out var setup, out var consumed));
        Assert.Equal(real.CreateSetup(), setup);
        Assert.Equal(length, consumed);
        Assert.True(X11Cookie.TryRewriteSetup(input, fake, null, out setup, out _));
        Assert.Equal([(byte)'l', 0, 11, 0, 0, 0, 0, 0, 0, 0, 0, 0], setup);

        var other = X11Cookie.CreateRandom().CreateSetup();
        Assert.Throws<SshConnectionException>(() => X11Cookie.TryRewriteSetup(other, fake, real, out _, out _));
        Assert.Throws<SshConnectionException>(
            () => X11Cookie.TryRewriteSetup("Xbad header!"u8, fake, null, out _, out _));
        Assert.DoesNotContain(fake.DataText, $"{fake}");
    }

    [Fact]
    public void UserCertificateChecks()
    {
        using var authority = UserKey.Generate(NativeAlgorithms.Ed25519);
        using var otherAuthority = UserKey.Generate();
        using var key = UserKey.Generate(NativeAlgorithms.Ed25519);
        var certificate = TestCertificate.Create(key, authority, TestCertificate.User, ["alice"], 100, 200);
        Check(UserCertificateError.None, certificate, "alice", 150);
        Check(UserCertificateError.Principal, certificate, "bob", 150);
        Check(UserCertificateError.OutsideValidity, certificate, "alice", 200);
        Check(UserCertificateError.OutsideValidity, certificate, "alice", 99);
        Check(UserCertificateError.Principal, TestCertificate.Create(key, authority, TestCertificate.User, []), "alice", 150);
        Check(
            UserCertificateError.HostCertificate,
            TestCertificate.Create(key, authority, TestCertificate.Host, ["alice"]),
            "alice",
            150);
        Check(
            UserCertificateError.UntrustedAuthority,
            TestCertificate.Create(key, otherAuthority, TestCertificate.User, ["alice"]),
            "alice",
            150);
        Check(UserCertificateError.NotACertificate, authority.PublicKeyBlob, "alice", 150);

        // Round 3 bug: any type but 2 (host) passed for a user certificate.
        Check(UserCertificateError.Malformed, TestCertificate.Create(key, authority, 0, ["alice"]), "alice", 150);
        Check(UserCertificateError.Malformed, TestCertificate.Create(key, authority, 3, ["alice"]), "alice", 150);
        certificate[certificate.Length / 2] ^= 1;
        Check(UserCertificateError.Malformed, certificate, "alice", 150);

        var options = new UserCertificateOptions(
            "forced", ["user"], DateTimeOffset.FromUnixTimeSeconds(100), DateTimeOffset.FromUnixTimeSeconds(200))
        {
            ForceCommand = "uptime",
        };
        var line = authority.SignUserCertificate(HostKey.Parse(key.PublicKeyBlob, Algorithms), options);
        var forced = Convert.FromBase64String(line.Split(' ')[1]);
        Check(UserCertificateError.CriticalOption, forced, "user", 150);
        Check(UserCertificateError.None, forced, "user", 150, "force-command");

        void Check(UserCertificateError expected, byte[] blob, string user, long now, params string[] honoured)
        {
            var error = UserCertificates.Check(
                blob,
                user,
                [authority.PublicKeyBlob],
                honoured,
                DateTimeOffset.FromUnixTimeSeconds(now),
                out var parsed,
                Algorithms);
            Assert.Equal(expected, error);
            Assert.Equal(expected == UserCertificateError.None, parsed is not null);
        }
    }

    /// <summary>Errors and configurations are logged: they must not show secrets.</summary>
    [Fact]
    public void PrintingHidesSecrets()
    {
        const string Secret = "correct horse";
        using var key = UserKey.Generate();
        object[] values =
        [
            new ClientConfig(new ClientCredentials("alice") { Password = Secret }, new HostKeyPolicy.AcceptAny()),
            new UserSecret("alice", Secret),
            new ServerConfig(key) { Passwords = [new UserSecret("alice", Secret)] },
            new ServerEvent.AuthRequest("alice", new AuthAttempt.Password(Secret)),
            new ServerEvent.AuthRequest("alice", new AuthAttempt.KeyboardInteractive([Secret])),
            new ServerEvent.ChannelRequest(new ChannelId(0), new ChannelRequestKind.Env("TOKEN", Secret), WantReply: false),
        ];
        foreach (var value in values)
        {
            Assert.DoesNotContain(Secret, value.ToString());
        }

        Assert.Contains("alice", values[0].ToString());
    }

    internal static KexInit KexInit(string kex, string hostKeys, string ciphers, string macs, bool follows = false) => new()
    {
        Cookie = new byte[16],
        KexAlgorithms = List(kex),
        ServerHostKeyAlgorithms = List(hostKeys),
        EncryptionClientToServer = List(ciphers),
        EncryptionServerToClient = List(ciphers),
        MacClientToServer = List(macs),
        MacServerToClient = List(macs),
        CompressionClientToServer = ["none"],
        CompressionServerToClient = ["none"],
        FirstKexPacketFollows = follows,
    };

    internal static NameList List(string names) =>
        NameList.Create(names.Split(',', StringSplitOptions.RemoveEmptyEntries));
}
