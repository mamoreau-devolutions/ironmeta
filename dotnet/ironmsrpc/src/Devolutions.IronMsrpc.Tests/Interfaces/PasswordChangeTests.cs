using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Accounts;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;
using Sam = Devolutions.IronMsrpc.Interfaces.Accounts.SecurityAccountManager;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The change of a password by its user, against a server in memory, which has the call with AES or only the older one.
/// </summary>
public class PasswordChangeTests
{
    private const string Old = "Old Passw0rd!";
    private const string New = "N\u00E9w Passw0rd!";

    /// <summary>Windows takes any 16 bits as a character, also half of a pair.</summary>
    private const string Unpaired = "half \uD83D of a pair";

    /// <summary>
    /// Vectors of others: MS-NLMP 4.2.2.1.2 for the hash, RFC 6229 for RC4, and the LM hash of <c>WELCOME</c>, which uses
    /// DES with the same keys.
    /// </summary>
    [Fact]
    public void Primitives()
    {
        Assert.Equal("A4F49C406510BDCAB6824EE7C30FD852", Convert.ToHexString(LegacyEncryptedPassword.HashOf("Password")));
        Assert.Equal("31D6CFE0D16AE931B73C59D7E0C089C0", Convert.ToHexString(LegacyEncryptedPassword.HashOf("")));

        // RFC 1320, with a message of more than a block.
        var digits = string.Concat(Enumerable.Repeat("1234567890", 8));
        Assert.Equal(
            "E33B4DDC9C38F2199C3E7B164FCC0536", Convert.ToHexString(Md4.HashData(Encoding.ASCII.GetBytes(digits))));

        using var rc4 = new Rc4([.. Enumerable.Range(1, 16).Select(i => (byte)i)]);
        var stream = new byte[16];
        rc4.Process(stream);
        Assert.Equal("9AC7CC9A609D1EF7B2932899CDE41B97", Convert.ToHexString(stream));

        var block = LegacyEncryptedPassword.CryptBlock("KGS!@#$%"u8, "WELCOME"u8, isEncrypting: true);
        Assert.Equal("C23413A8A1E7665F", Convert.ToHexString(block));
    }

    [Fact]
    public void ReadsWhatRustEncrypted()
    {
        var aes = new EncryptedPassword
        {
            Salt = Convert.FromHexString("3C08D93DF086BF457C4BAD696A18D2F4"),
            AuthData = Convert.FromHexString(
                "7A2C4A6F39CB85F226F9926BA90E4B3D1307B6F956F7840F6F2BCB889F4BDA13628CE252A4D95E203F4D206F8FC2ACD8680F" +
                "3FE4F6FECD6B61064D9E2173A37E"),
            Cipher = Convert.FromHexString(
                "C1FE54D8CEFB457A78E022C125B443283F2D89C87E977A9B0828A279B9B6D27294B71072D1A39C73DBC514D7017BC46ECEE9" +
                "DC3DCFC2FD8C7E7C3BA7B2EC9A9ADDEEB32B6D522B63B751A954C6A7503BBDE9771B7B163D0CFDE6F5B9E2874F2D7EB4E7F0" +
                "C6B727F11A9DE7CAC1CF7DD7BCBE5EDA6EA4B4177BF59BC7B74F99FC7C5006BF84C1CC77027BDE264B6B7FD47A8ADE00EDDD" +
                "AB00B8C6198F44F1120D0E9108EAD4B2C1B8B46194915523E71D017D8132390AA37AFFB625DD0900A421E34D7751204A1268" +
                "7194684AEFC70692ECD4AA486027F6CE14B0800DD6CA05F7EAF0785AAB09E12A9D79D3CCD6059A11E7BD2E3598A740B4F316" +
                "C80FEAFCC06B4A5AAECF77253279BE197D257BFCCF8EFE10A5D5CA77D6F8E3B84BB983288EE4F5C70B7E9310786675D946F7" +
                "AB5D22D6978F3A26843506E8C3EFF36A1C1CCF08BEE4942245FBA87E8623F645C23932877ABA10A06C3BB682FAD1047F722D" +
                "8CA6F91DF2675F07A93169263C706E567705254BC6279A0F8EF6B95411AF0C58ADA43B93C9698346626FB79B3C66486843E3" +
                "CCA0DAE3199498CCCC3CE20BBA4862E058858359EEBADD75A563867289A1B506182591E690184A99AADC58847AFBFCECD5FA" +
                "D9622EE63285CFC083F97B439DE8D77E6A6F9A3CCDACECFEBAE437D1B40C0920537F2DAD81CA9946B22F51F421C69366B61C" +
                "8A3EBFFA58E542B3B85C2190399ADBD98053DB8DF24B51B42A794039"),
            Pbkdf2Iterations = 100_000,
        };
        Assert.Equal(New, aes.DecryptWithOldPassword(Old));
        var legacy = new LegacyEncryptedPassword
        {
            NewPassword = Convert.FromHexString(
                "325CB8A34142EDD3EBC6A973DB9D8DE159131FF11FDF7100802F64851DB0BCAA8B30E2F090E13504D2ED3C2AEA5018E0B9C0" +
                "CD74CAFF1DCA862F9146CAC24B137B9054CC7B6F64248750E252F6845EDF2AA5FFB61E4FB0B9D4884768469161B2AE53CF65" +
                "E09C31260F67E4EFF63BFC22245135964CE121C6E0EA57D9689C41BF42DD5DC1F17B0FE735385060B548E40A01084C66D464" +
                "BA74EDCD93FF4C54B8C892CC7CD51365AF2F56F87CC0EF031035E3E23315DEE49380CE03D9825B2794FCAC2C12E69F7E3037" +
                "B5571D6F97182AC954DE36318EF3D2F9BE5E8F9F892FE8C17D4A1AC1165A83591533108CC5AD01D73DEAA66C6276C3D3239F" +
                "64AB7F35806571F8DA3A860A97117F1D46606CB469EBE6D33A158A4E9751FE62B7D4ABEBB1F9547CD453C52744F7FDCECB4C" +
                "48288D38CF1C6AEA57D5B1979D3604432A36EAE9ABBDF7A3EA39CCB0975D2A731EBA885A5B299969E77AC900DD8FB22A06AF" +
                "5008B40EF4EEDB49550196FA7AC2B25710E62E89150BE4A9507434941C25796DF2F8764A17BF96728774E34FB88F168BD445" +
                "673E3F87E7A85ECD608432A0867A8F26B1E56540C60D0982AC96E3155E8D050D049A82221662FABF38058DA51C81744570D3" +
                "CDB6E4A534634A2F50B650377A6551DAE347BF1E65D2C48A5656BE60239150EDB0468E506989FE7F40F9F275621A09DD784E" +
                "01DE6FECEC5E831BE2F9A6A61F36AAC1"),
            OldHash = Convert.FromHexString("FABB985DD6506353286319A5F3A11C8C"),
        };
        Assert.Equal(New, legacy.Decrypt(Old));
    }

    /// <summary>A replaced character would give the user another password than the one asked for.</summary>
    [Fact]
    public void KeepsEveryCharacter()
    {
        Assert.NotEqual(
            LegacyEncryptedPassword.HashOf("half \uFFFD of a pair"), LegacyEncryptedPassword.HashOf(Unpaired));
        Assert.Null(EncryptedPassword.EncryptWithOldPassword(New, Unpaired).DecryptWithOldPassword("half \uFFFD of a pair"));
    }

    [Fact]
    public void BothWays()
    {
        var longest = new string('x', EncryptedPassword.MaxLength);
        foreach (var password in (string[])["", New + "\U0001F511", Unpaired, longest])
        {
            var aes = EncryptedPassword.EncryptWithOldPassword(password, Old);
            Assert.Equal(password, aes.DecryptWithOldPassword(Old));
            Assert.Null(aes.DecryptWithOldPassword("old"));
            var legacy = LegacyEncryptedPassword.Encrypt(password, Old);
            Assert.Equal(password, legacy.Decrypt(Old));
            Assert.Null(legacy.Decrypt("old"));
        }

        var error = Assert.Throws<ArgumentException>(() => EncryptedPassword.EncryptWithOldPassword(longest + "x", Old));
        Assert.DoesNotContain("xx", error.ToString());
        error = Assert.Throws<ArgumentException>(() => LegacyEncryptedPassword.Encrypt(longest + "x", Old));
        Assert.DoesNotContain("xx", error.ToString());

        // What a client may not make the server do.
        var changed = EncryptedPassword.EncryptWithOldPassword(New, Old);
        foreach (var iterations in (ulong[])[0, 4999, 1_000_001, ulong.MaxValue])
        {
            changed.Pbkdf2Iterations = iterations;
            Assert.Null(changed.DecryptWithOldPassword(Old));
        }

        // The hash of the old password has to be that of the account too.
        var other = LegacyEncryptedPassword.Encrypt(New, Old);
        other.OldHash = new byte[16];
        Assert.Null(other.Decrypt(Old));
        other.OldHash = null;
        Assert.Null(other.Decrypt(Old));
    }

    /// <summary>The bytes of the older call, worked out from the IDL.</summary>
    [Fact]
    public void Layout()
    {
        var password = Enumerable.Repeat((byte)0xAA, 516).ToArray();
        var hash = Enumerable.Repeat((byte)0xBB, 16).ToArray();
        var stub = Sam.ChangePasswordUser2.Request.Encode(NdrSyntax.Ndr20, (null, "bo", password, hash, 0, null, null));

        // No name of a server; the name of the user; the referents and what they point to; no LAN Manager hash.
        byte[] expected =
        [
            0, 0, 0, 0,
            4, 0, 4, 0, .. stub[8..12], 2, 0, 0, 0, 0, 0, 0, 0, 2, 0, 0, 0, (byte)'b', 0, (byte)'o', 0,
            .. stub[28..32], .. password,
            .. stub[548..552], .. hash,
            0, 0, 0, 0,
            0, 0, 0, 0, 0, 0, 0, 0,
        ];
        Assert.Equal(expected, stub);
        Assert.DoesNotContain(0u, ((int[])[8, 28, 548]).Select(at => BitConverter.ToUInt32(stub, at)));
    }

    [Theory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task ChangesThePassword(bool isNdr64)
    {
        // Without a login, as for a password that has expired.
        var server = new Server();
        await using (var rpc = await server.ConnectAsync(isEncrypted: false, isNdr64))
        {
            var sam = new SamClient(rpc);
            Assert.Equal(7, (await sam.GetPasswordRulesAsync()).MinimumLength);
            Assert.Equal(PasswordChange.Aes, await sam.ChangePasswordAsync("alice", Old, New));
            Assert.Equal(New, server.Password);

            // The old one is over, and another user has another one.
            Assert.Equal(PasswordChangeRefusal.WrongPassword, (await RefusedAsync(sam, "Another one")).Refusal);
            Assert.Equal(PasswordChangeRefusal.WrongPassword, (await RefusedAsync(sam, "Another one", "bob")).Refusal);
            Assert.Equal(New, server.Password);
        }

        server = new Server { IsOld = true };
        await using (var rpc = await server.ConnectAsync(isEncrypted: true, isNdr64))
        {
            var sam = new SamClient(rpc);
            var error = await Assert.ThrowsAsync<PasswordChangeException>(() => sam.ChangePasswordAsync("alice", Old, New));
            Assert.Equal(PasswordChangeRefusal.OlderServer, error.Refusal);
            Assert.Equal(Old, server.Password);
            Assert.Equal(PasswordChange.Rc4, await sam.ChangePasswordAsync("alice", Old, New, allowOlderServers: true));
            Assert.Equal(New, server.Password);
            Assert.Equal(PasswordChangeRefusal.WrongPassword, (await RefusedAsync(sam, "Another one")).Refusal);
        }
    }

    /// <summary>The older call never goes over a connection that is not encrypted.</summary>
    [Fact]
    public async Task KeepsTheOlderCallOutOfTheOpen()
    {
        var server = new Server { IsOld = true };
        await using var rpc = await server.ConnectAsync(isEncrypted: false);
        Assert.Equal(PasswordChangeRefusal.NotEncrypted, (await RefusedAsync(new SamClient(rpc), New)).Refusal);
        Assert.Equal((Old, 0), (server.Password, server.OlderCalls));
    }

    [Fact]
    public async Task TellsWhatIsRefused()
    {
        var server = new Server();
        await using var rpc = await server.ConnectAsync(isEncrypted: false);
        var sam = new SamClient(rpc);
        var error = await RefusedAsync(sam, "short");
        Assert.Equal((PasswordChangeRefusal.TooShort, 7), (error.Refusal, error.MinimumLength));

        // Long enough: the server does not tell more.
        Assert.Equal(PasswordChangeRefusal.Restricted, (await RefusedAsync(sam, Old)).Refusal);
        foreach (var (status, refusal) in ((uint, PasswordChangeRefusal)[])[
            (SamStatus.PasswordTooShort, PasswordChangeRefusal.TooShort),
            (SamStatus.PasswordInHistory, PasswordChangeRefusal.InHistory),
            (SamStatus.PasswordTooRecent, PasswordChangeRefusal.TooRecent),
            (SamStatus.IllFormedPassword, PasswordChangeRefusal.IllFormed),
            (SamStatus.AccountLockedOut, PasswordChangeRefusal.LockedOut),
            (SamStatus.AccountDisabled, PasswordChangeRefusal.Disabled),
            (SamStatus.AccountRestriction, PasswordChangeRefusal.NotAllowed)])
        {
            server.Refusal = status;
            error = await RefusedAsync(sam, New);
            Assert.Equal((refusal, status), (error.Refusal, error.Status));
            Assert.DoesNotContain(New, error.ToString());
            Assert.DoesNotContain(Old, error.ToString());
        }

        // The refusal stands also when the rules, which are only to explain it, make no sense.
        server = new Server { HasBadRules = true };
        await using var other = await server.ConnectAsync(isEncrypted: false);
        error = await RefusedAsync(new SamClient(other), "short");
        Assert.Equal(PasswordChangeRefusal.Restricted, error.Refusal);
    }

    [Fact]
    public async Task TellsTheStatusOfOtherFailures()
    {
        var server = new Server { Refusal = SamStatus.AccessDenied };
        await using var rpc = await server.ConnectAsync(isEncrypted: false);
        var sam = new SamClient(rpc);
        var other = await Assert.ThrowsAsync<RpcException>(() => sam.ChangePasswordAsync("alice", Old, New));
        Assert.Equal(SamStatus.AccessDenied, other.Status);
        Assert.Equal(Old, server.Password);
    }

    private static Task<PasswordChangeException> RefusedAsync(SamClient sam, string password, string user = "alice") =>
        Assert.ThrowsAsync<PasswordChangeException>(
            () => sam.ChangePasswordAsync(user, Old, password, allowOlderServers: true));

    /// <summary>A server with the user <c>alice</c>.</summary>
    private sealed class Server
    {
        private static readonly RpcServerOptions Authenticating = new()
        {
            Accounts = [EchoService.Alice],
            SecurityContextFactory = SspiSecurityContextFactory.Instance,
        };

        public string Password { get; private set; } = Old;

        public bool IsOld { get; init; }

        /// <summary>Answers a question about the rules with nothing, not even a status.</summary>
        public bool HasBadRules { get; init; }

        /// <summary>Answered in place of a change.</summary>
        public uint? Refusal { get; set; }

        public int OlderCalls { get; private set; }

        public Task<RpcClient> ConnectAsync(bool isEncrypted, bool isNdr64 = false)
        {
            var service = new RpcService(Sam.Interface)
                .Serve(Sam.ChangePasswordUser2, (_, r) =>
                {
                    OlderCalls++;
                    Assert.Equal((0, null, null), (r.HasLm, r.LmPassword, r.LmHash));
                    var password = new LegacyEncryptedPassword { NewPassword = r.NewPassword, OldHash = r.OldHash };
                    return Change(r.User, password.Decrypt(Password));
                });
            if (HasBadRules)
            {
                service.Serve(
                    new RpcOperation<string?, ValueTuple>(
                        Sam.Interface,
                        Sam.GetPasswordRules.Opnum,
                        Sam.GetPasswordRules.Name,
                        Sam.GetPasswordRules.Request,
                        NdrType.Parameters()),
                    (_, _) => default);
            }
            else
            {
                service.Serve(Sam.GetPasswordRules, (_, _) => (new PasswordRules { MinimumLength = 7 }, 0u));
            }

            if (!IsOld)
            {
                service.Serve(
                    Sam.ChangePasswordUser4, (_, r) => Change(r.User, r.Password.DecryptWithOldPassword(Password)));
            }

            var config = new BindConfig(Sam.Interface) { Ndr64 = isNdr64 };
            return isEncrypted
                ? TestServer.ConnectAsync(new RpcServer([service], Authenticating), TestServer.Authenticated(config))
                : TestServer.ConnectAsync(new RpcServer([service]), new Binder(config));
        }

        private uint Change(string? user, string? password)
        {
            if (Refusal is { } refusal)
            {
                return refusal;
            }

            if (user != "alice" || password is null)
            {
                return SamStatus.WrongPassword;
            }

            if (password.Length < 7 || password == Password)
            {
                return SamStatus.PasswordRestriction;
            }

            Password = password;
            return 0;
        }
    }
}
