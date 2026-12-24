#if NET10_0_OR_GREATER
using Devolutions.IronSsh.Crypto;
using Devolutions.Picky;

namespace Devolutions.IronSsh.Native;

/// <summary>Reads and encrypts private key files with <c>Devolutions.Picky</c>.</summary>
internal static class PickyKeys
{
    /// <summary>
    /// What a damaged file of PuTTY's may cost: 256 MiB, and 8 GiB over all passes. PuTTY takes 8 MiB, and 34 passes or so.
    /// </summary>
    private const uint MaxArgon2Memory = 256 * 1024;
    private const ulong MaxArgon2Work = 8 * 1024 * 1024;
    private const uint MaxArgon2Lanes = 64;

    public static ConvertedPrivateKey Convert(string text, string? passphrase)
    {
        try
        {
            // Picky wants the header on the first line.
            var trimmed = text.TrimStart();
            if (trimmed.StartsWith("PuTTY-", StringComparison.Ordinal))
            {
                return ConvertPutty(trimmed, passphrase);
            }

            using var pem = Pem.Parse(text);
            if (pem.Label != "OPENSSH PRIVATE KEY")
            {
                using var other = PrivateKey.FromPem(pem);
                return Export(other, "");
            }

            using var encrypted = SshPrivateKey.FromPem(pem, passphrase ?? "");
            using var key = encrypted.InnerKey();
            return Export(key, encrypted.Comment);
        }
        catch (PickyException e)
        {
            throw Unreadable(e);
        }
    }

    public static string Encrypt(string openSshText, KeyFileFormat format, string passphrase, int? rounds)
    {
        // Picky does not let the caller choose.
        const int BcryptRounds = 16;
        if (rounds is not (null or BcryptRounds) || format is not (KeyFileFormat.OpenSsh or KeyFileFormat.Putty3))
        {
            throw new SshCryptoException(SshCryptoError.Unsupported, format is KeyFileFormat.OpenSsh
                ? $"unsupported: {rounds} rounds of bcrypt, they are always {BcryptRounds}"
                : "unsupported: a number of rounds in this format");
        }

        try
        {
            using var pem = Pem.Parse(openSshText);
            using var plain = SshPrivateKey.FromPem(pem, "");
            using var putty = PuttyPpk.FromOpenssh(plain);
            if (format is KeyFileFormat.OpenSsh)
            {
                using var openSsh = putty.ToOpenssh(passphrase);
                return openSsh.ToRepr();
            }

            using var version3 = putty.ToVersion(PuttyPpkVersion.V3);
            using var encrypted = version3.Encrypt(passphrase, PuttyPpkEncryptionConfig.Default());
            return encrypted.ToRepr();
        }
        catch (PickyException e)
        {
            throw new SshCryptoException(SshCryptoError.InvalidUserKey, "the private key cannot be encrypted", e);
        }
    }

    private static ConvertedPrivateKey ConvertPutty(string text, string? passphrase)
    {
        using var file = PuttyPpk.Parse(text);
        if (!file.IsEncrypted())
        {
            using var plain = file.PrivateKey;
            return Export(plain, file.Comment);
        }

        var argon2 = file.Argon2Params();
        if (argon2 is not null
            && (argon2.Memory > MaxArgon2Memory
                || (ulong)argon2.Memory * argon2.Passes > MaxArgon2Work
                || argon2.Parallelism > MaxArgon2Lanes))
        {
            throw new SshCryptoException(
                SshCryptoError.Unsupported,
                $"unsupported: Argon2 with {argon2.Memory} KiB, {argon2.Passes} passes and {argon2.Parallelism} lanes");
        }

        using var decrypted = file.Decrypt(passphrase ?? throw new SshCryptoException(
            SshCryptoError.InvalidUserKey, "the key needs a passphrase"));
        using var key = decrypted.PrivateKey;
        return Export(key, decrypted.Comment);
    }

    private static ConvertedPrivateKey Export(PrivateKey? key, string comment)
    {
        using var converted = SshPrivateKey.FromKey(key ?? throw Unreadable());
        return new ConvertedPrivateKey(converted.ToRepr(), comment);
    }

    private static SshCryptoException Unreadable(Exception? inner = null)
    {
        const string message = "the private key file is damaged, or its passphrase is wrong";
        return inner is null
            ? new SshCryptoException(SshCryptoError.InvalidUserKey, message)
            : new SshCryptoException(SshCryptoError.InvalidUserKey, message, inner);
    }
}
#endif
