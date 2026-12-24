using System.Formats.Asn1;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Crypto;

/// <summary>The format of a public key file, for <see cref="HostKey.Export"/>.</summary>
public enum PublicKeyFormat
{
    /// <summary>The line of <c>authorized_keys</c>.</summary>
    OpenSsh,

    /// <summary><c>SSH2 PUBLIC KEY</c> (RFC 4716), as commercial servers and PuTTY use it.</summary>
    Rfc4716,

    /// <summary><c>PUBLIC KEY</c>, as OpenSSL uses it. It has no comment.</summary>
    Pem,
}

internal static class PublicKeyFile
{
    /// <summary>Lines of RFC 4716 have at most 72 bytes; a backslash continues one.</summary>
    private const int MaxLine = 72;

    public static string Write(HostKey key, PublicKeyFormat format, string comment)
    {
        // It is one line of the file.
        comment = string.Concat(comment.Select(character => char.IsControl(character) ? ' ' : character)).Trim();
        var blob = Convert.ToBase64String(key.PublicKeyBlob);
        return format switch
        {
            PublicKeyFormat.OpenSsh => $"{key.KeyType} {blob}{(comment.Length == 0 ? "" : " ")}{comment}\n",
            PublicKeyFormat.Rfc4716 =>
                $"---- BEGIN SSH2 PUBLIC KEY ----\n{WriteComment(comment)}{InLines(blob)}---- END SSH2 PUBLIC KEY ----\n",
            PublicKeyFormat.Pem => PemEncoding.WriteString("PUBLIC KEY", WriteKey(key)) + "\n",
            _ => throw new ArgumentOutOfRangeException(nameof(format), format, null),
        };
    }

    private static string WriteComment(string comment)
    {
        if (comment.Length == 0)
        {
            return "";
        }

        var (text, length) = (new StringBuilder(), 0);
        foreach (var rune in $"Comment: \"{comment}\"".EnumerateRunes())
        {
            if (length + rune.Utf8SequenceLength > MaxLine - 1)
            {
                text.Append("\\\n");
                length = 0;
            }

            text.Append(rune);
            length += rune.Utf8SequenceLength;
        }

        return text.Append('\n').ToString();
    }

    private static string InLines(string text) => string.Concat(text.Chunk(64).Select(line => new string(line) + "\n"));

    private static byte[] WriteKey(HostKey key)
    {
        var reader = new WireReader(key.PublicKeyBlob);
        reader.ReadSshBytes();
        var writer = new AsnWriter(AsnEncodingRules.DER);
        using (writer.PushSequence())
        {
            using (writer.PushSequence())
            {
                switch (key.KeyType.Name)
                {
                    case "ssh-rsa":
                        writer.WriteObjectIdentifier("1.2.840.113549.1.1.1");
                        writer.WriteNull();
                        break;
                    case "ssh-ed25519":
                        writer.WriteObjectIdentifier("1.3.101.112");
                        break;
                    default:
                        writer.WriteObjectIdentifier("1.2.840.10045.2.1");
                        writer.WriteObjectIdentifier(PrivateKeyFileWriter.GetCurve(key.KeyType.Name).Oid);
                        reader.ReadSshBytes();
                        break;
                }
            }

            if (key.KeyType.Name != "ssh-rsa")
            {
                writer.WriteBitString(reader.ReadSshBytes());
            }
            else
            {
                // Both are numbers in the form that DER has as well.
                var exponent = reader.ReadSshBytes();
                var numbers = new AsnWriter(AsnEncodingRules.DER);
                using (numbers.PushSequence())
                {
                    numbers.WriteInteger(reader.ReadSshBytes());
                    numbers.WriteInteger(exponent);
                }

                writer.WriteBitString(numbers.Encode());
            }
        }

        return writer.Encode();
    }
}
