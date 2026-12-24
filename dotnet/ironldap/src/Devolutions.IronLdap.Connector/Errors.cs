using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Connector;

/// <summary>The peer sent valid LDAP that breaks the rules of the exchange.</summary>
public sealed class LdapProtocolException : WireFormatException
{
    public LdapProtocolException(string message)
        : base(message)
    {
    }

    public LdapProtocolException(string message, Exception innerException)
        : base(message, innerException)
    {
    }
}

/// <summary>The server answered an operation with an error.</summary>
public class LdapResultException : Exception
{
    public LdapResultException(string operation, LdapResult result)
        : base(Describe(operation, result))
    {
        Operation = operation;
        Result = result;
    }

    /// <summary>What was refused: <c>bind</c>, <c>search</c>...</summary>
    public string Operation { get; }

    public LdapResult Result { get; }

    public ResultCode ResultCode => Result.ResultCode;

    /// <summary>The controls of the response.</summary>
    public IReadOnlyList<Control> Controls { get; init; } = [];

    /// <summary>Where the server refers the operation (<see cref="ResultCode.Referral"/>), or null.</summary>
    public IReadOnlyList<string>? Referrals =>
        ResultCode == ResultCode.Referral && Result.Referral is { Count: > 0 } urls ? urls : null;

    /// <summary>
    /// Why Active Directory refused the bind, as a Win32 error: see <see cref="ActiveDirectory.LogonError"/>. Null for another
    /// operation. A bind with Kerberos often fails earlier, with an error of the KDC.
    /// </summary>
    public uint? LogonError =>
        ResultCode == ResultCode.InvalidCredentials ? ActiveDirectory.LogonError(Result.DiagnosticMessage) : null;

    private static string Describe(string operation, LdapResult result)
    {
        ArgumentNullException.ThrowIfNull(result);
        var diagnostic = result.DiagnosticMessage.TrimEnd('\0');
        return diagnostic.Length == 0
            ? $"{operation} failed: {result.ResultCode}"
            : $"{operation} failed: {result.ResultCode} ({diagnostic})";
    }
}
