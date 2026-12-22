#if NET10_0_OR_GREATER
using Devolutions.IronSsh.Crypto;
using Devolutions.Picky;

namespace Devolutions.IronSsh.Native;

/// <summary>Reads private key files with <c>Devolutions.Picky</c>.</summary>
internal static class PickyKeys
{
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

    private static ConvertedPrivateKey ConvertPutty(string text, string? passphrase)
    {
        using var file = PuttyPpk.Parse(text);
        if (!file.IsEncrypted())
        {
            using var plain = file.PrivateKey;
            return Export(plain, file.Comment);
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
