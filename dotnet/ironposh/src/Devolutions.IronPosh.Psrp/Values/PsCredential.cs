using System.Net;

namespace Devolutions.IronPosh.Psrp;

/// <summary>A <c>PSCredential</c>: a user name, with its domain in it if any, and a password.</summary>
public sealed record PsCredential(string UserName, PsSecureString Password)
{
    public static PsCredential From(NetworkCredential credential)
    {
        ArgumentNullException.ThrowIfNull(credential);
        return new PsCredential(
            string.IsNullOrEmpty(credential.Domain) ? credential.UserName : $@"{credential.Domain}\{credential.UserName}",
            PsSecureString.From(credential.SecurePassword));
    }

    public PsObject ToValue()
    {
        var result = new PsObject
        {
            TypeNames = ["System.Management.Automation.PSCredential", "System.Object"],
            DisplayText = "System.Management.Automation.PSCredential",
        };
        result.Properties.SetAdapted("UserName", UserName);
        result.Properties.SetAdapted("Password", Password);
        return result;
    }

    /// <summary>Reads a value that <see cref="ToValue"/> or PowerShell wrote; null when it is not a credential.</summary>
    public static PsCredential? TryRead(PsValue value) =>
        value["UserName"]?.AsString() is { } user && value["Password"]?.Unwrap() is PsSecureString password
            ? new PsCredential(user, password)
            : null;

    /// <summary>Nothing of the password.</summary>
    public override string ToString() => $"{nameof(PsCredential)} {{ {nameof(UserName)} = {UserName} }}";
}
