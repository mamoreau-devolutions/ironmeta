using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Pdu;

/// <summary>Bytes received from the peer are not a valid LDAP structure, or not all of it.</summary>
public sealed class LdapFormatException : WireFormatException
{
    public LdapFormatException(string message, bool isIncomplete = false)
        : base(message)
    {
        IsIncomplete = isIncomplete;
    }

    /// <summary>
    /// Whether more input could let the decoding succeed. Never set once the outer element is complete: running out of
    /// bytes inside it means that an inner length is wrong, and waiting would not help.
    /// </summary>
    public bool IsIncomplete { get; }
}
