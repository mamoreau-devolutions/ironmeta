using System.Formats.Asn1;
using System.Net;
using System.Security.Cryptography;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Kerberos;

namespace Devolutions.IronSspi.CredSsp;

/// <summary>
/// What the client gives to the server at the end (MS-CSSP 2.2.1.2): an account with its password, or a smart card.
/// </summary>
internal static class TsCredentials
{
    private const uint Password = 1;
    private const uint SmartCard = 2;
    private const uint RemoteGuard = 6;

    /// <summary>More than the tags and the lengths around the texts take.</summary>
    private const int Overhead = 64;

    private static readonly NetworkCredential s_none = new(string.Empty, string.Empty, string.Empty);

    /// <summary>The caller clears the result.</summary>
    /// <param name="credential">
    /// Null for an account without a name and a password, as in the Restricted Admin mode.
    /// </param>
    internal static byte[] Encode(NetworkCredential? credential)
    {
        var account = AccountName.Of(credential ?? s_none);
        var password = Utf16.GetBytes((credential ?? s_none).Password);
        var fields = Write(
            password.Length + ((account.Domain.Length + account.User.Length) * sizeof(char)),
            writer =>
            {
                writer.WriteOctets(0, Utf16.GetBytes(account.Domain));
                writer.WriteOctets(1, Utf16.GetBytes(account.User));
                writer.WriteOctets(2, password);
            });
        var encoded = Write(fields.Length, writer =>
        {
            writer.WriteInteger(0, Password);
            writer.WriteOctets(1, fields);
        });
        CryptographicOperations.ZeroMemory(password);
        CryptographicOperations.ZeroMemory(fields);
        return encoded;
    }

    /// <summary>The caller clears the result (<c>TSSmartCardCreds</c>, MS-CSSP 2.2.1.2.2).</summary>
    internal static byte[] EncodeSmartCard(SmartCardCredential card)
    {
        var pin = Utf16.GetBytes(card.Pin);
        var names = new[] { card.CardName, card.ReaderName, card.ContainerName, card.ProviderName, card.UserName, card.Domain };
        var fields = Write(
            pin.Length + names.Sum(static name => ((name?.Length ?? 0) * sizeof(char)) + Overhead),
            writer =>
            {
                writer.WriteOctets(0, pin);
                writer.WriteField(1, () =>
                {
                    using (writer.PushSequence())
                    {
                        writer.WriteInteger(0, card.KeySpec);
                        WriteName(writer, 1, card.CardName);
                        WriteName(writer, 2, card.ReaderName);
                        WriteName(writer, 3, card.ContainerName);
                        WriteName(writer, 4, card.ProviderName);
                    }
                });
                WriteName(writer, 2, card.UserName);
                WriteName(writer, 3, card.Domain);
            });
        var encoded = Write(fields.Length, writer =>
        {
            writer.WriteInteger(0, SmartCard);
            writer.WriteOctets(1, fields);
        });
        CryptographicOperations.ZeroMemory(pin);
        CryptographicOperations.ZeroMemory(fields);
        return encoded;

        static void WriteName(AsnWriter writer, int tag, string? name)
        {
            if (name is not null)
            {
                writer.WriteOctets(tag, Utf16.GetBytes(name));
            }
        }
    }

    /// <returns>The account; null when it has neither a name nor a password.</returns>
    /// <exception cref="SecurityContextException">They are malformed, or of a type that is not supported.</exception>
    internal static NetworkCredential? Decode(ReadOnlyMemory<byte> encoded)
    {
        byte[]? content = null;
        byte[]? password = null;
        try
        {
            var fields = KerberosAsn.ReadSequence(encoded);
            var type = fields.ReadUInt32(0);
            if (type != Password)
            {
                throw SspiError.Unsupported(type switch
                {
                    SmartCard => "the client gave the credentials of a smart card, which are not supported",
                    RemoteGuard => "the client uses Remote Credential Guard, which is not supported",
                    _ => "the client gave credentials of an unknown type",
                });
            }

            content = fields.ReadOctets(1);
            fields = KerberosAsn.ReadSequence(content);
            var domain = Utf16.GetString(fields.ReadOctets(0));
            var user = Utf16.GetString(fields.ReadOctets(1));
            password = fields.ReadOctets(2);
            return user.Length == 0 && password.Length == 0
                ? null
                : new NetworkCredential(user, Utf16.GetString(password), domain);
        }
        catch (Exception e) when (e is AsnContentException or WireFormatException)
        {
            throw SspiError.InvalidToken("the credentials of the client are malformed", e);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(content);
            CryptographicOperations.ZeroMemory(password);
        }
    }

    /// <summary>As <see cref="KerberosAsn.Write(Action{AsnWriter})"/>, but leaves no copy behind.</summary>
    private static byte[] Write(int length, Action<AsnWriter> write)
    {
        // A buffer that has to grow is not cleared.
        var writer = new AsnWriter(AsnEncodingRules.DER, length + Overhead);
        using (writer.PushSequence())
        {
            write(writer);
        }

        var encoded = writer.Encode();
        writer.Reset();
        return encoded;
    }
}
