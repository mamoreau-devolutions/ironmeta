using System.Runtime.InteropServices;
using System.Security;
using System.Security.Cryptography;
using System.Text;

namespace Devolutions.IronPosh.Psrp;

/// <summary>
/// A <c>SecureString</c> value (MS-PSRP 2.2.5.1.24). It travels encrypted with the session key, which the two sides
/// exchange when the first one is needed; a <see cref="ClixmlWriter"/> without the key refuses to write one.
/// </summary>
/// <remarks>Disposing clears the text. Nothing but <see cref="Reveal"/> and its likes shows it.</remarks>
public sealed class PsSecureString : PsValue, IDisposable
{
    private readonly byte[] _bytes;

    private PsSecureString(byte[] bytes, bool isEncrypted)
    {
        _bytes = bytes;
        IsEncrypted = isEncrypted;
    }

    /// <summary>
    /// Whether the content is still what was received, encrypted with a key that the reader did not have.
    /// </summary>
    public bool IsEncrypted { get; }

    /// <summary>A secure string of a text, which is copied.</summary>
    public static PsSecureString From(ReadOnlySpan<char> text)
    {
        var bytes = new byte[Encoding.Unicode.GetByteCount(text)];
        Encoding.Unicode.GetBytes(text, bytes);
        return new PsSecureString(bytes, isEncrypted: false);
    }

    /// <summary>A copy of a <see cref="SecureString"/>.</summary>
    public static PsSecureString From(SecureString value)
    {
        ArgumentNullException.ThrowIfNull(value);
        var text = Marshal.SecureStringToGlobalAllocUnicode(value);
        try
        {
            var bytes = new byte[value.Length * sizeof(char)];
            Marshal.Copy(text, bytes, 0, bytes.Length);
            return new PsSecureString(bytes, isEncrypted: false);
        }
        finally
        {
            Marshal.ZeroFreeGlobalAllocUnicode(text);
        }
    }

    /// <summary>The text, in a string that nothing can clear.</summary>
    /// <exception cref="InvalidOperationException">The content is encrypted.</exception>
    public string Reveal() => Encoding.Unicode.GetString(PlainText);

    /// <summary>The text as a <see cref="SecureString"/>, read-only.</summary>
    /// <inheritdoc cref="Reveal" path="/exception"/>
    public SecureString ToSecureString()
    {
        var text = new SecureString();
        foreach (var c in MemoryMarshal.Cast<byte, char>(PlainText))
        {
            text.AppendChar(c);
        }

        text.MakeReadOnly();
        return text;
    }

    /// <summary>The text in UTF-16, little-endian.</summary>
    internal ReadOnlySpan<byte> PlainText => IsEncrypted
        ? throw new InvalidOperationException("the secure string is encrypted with a session key that is not known")
        : _bytes;

    /// <summary>What was received.</summary>
    internal ReadOnlySpan<byte> RawBytes => _bytes;

    internal static PsSecureString FromPlainText(byte[] utf16) => new(utf16, isEncrypted: false);

    internal static PsSecureString FromCipherText(byte[] bytes) => new(bytes, isEncrypted: true);

    internal bool HasSameContent(PsSecureString other) =>
        IsEncrypted == other.IsEncrypted && CryptographicOperations.FixedTimeEquals(_bytes, other._bytes);

    public void Dispose() => CryptographicOperations.ZeroMemory(_bytes);

    /// <summary>As PowerShell shows it: the name of the type.</summary>
    public override string ToString() => "System.Security.SecureString";
}
