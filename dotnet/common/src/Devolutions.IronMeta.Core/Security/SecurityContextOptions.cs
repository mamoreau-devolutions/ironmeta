using System.Net;
using System.Security.Cryptography.X509Certificates;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMeta.Security;

/// <summary>The authentication mechanism to use.</summary>
public enum SecurityPackage
{
    /// <summary>SPNEGO: Kerberos when possible, otherwise NTLM.</summary>
    Negotiate,
    Kerberos,
    Ntlm,
}

/// <summary>The security library of a client: whose code runs the exchange.</summary>
public enum SecurityBackend
{
    /// <summary>
    /// <see cref="System"/> for <see cref="ClientSecurityOptions.UseCurrentUser"/>, <see cref="Portable"/> for an account.
    /// </summary>
    Auto,

    /// <summary>
    /// The library of the <see cref="ISecurityContextFactory"/>, the same on every platform. It needs an account with its
    /// password, and can take a KDC or a KDC proxy.
    /// </summary>
    Portable,

    /// <summary>
    /// SSPI of Windows itself (<c>secur32.dll</c>), for the current user or for an account with its password. It finds the KDC,
    /// or takes a KDC proxy, and follows the policies of the machine. On Linux and macOS, the GSSAPI of the system, for the
    /// current user only: see <see cref="ClientSecurityOptions.UseCurrentUser"/>.
    /// </summary>
    System,
}

/// <summary>What a client authenticates with, and to whom.</summary>
public sealed class ClientSecurityOptions
{
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The security library. What it cannot do is an error when the context is created, and never makes another one take over:
    /// <see cref="ResolveBackend"/> tells which.
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>
    /// The account, with its password and domain. The user name may be a UPN, with an empty domain, but is never empty.
    /// Null only with <see cref="UseCurrentUser"/>.
    /// </summary>
    public required NetworkCredential? Credential { get; init; }

    /// <summary>
    /// Authenticates as the current user, instead of <see cref="Credential"/>, which must be null: on Windows the user of the
    /// thread that creates the context, impersonated or not, on Linux and macOS the one whose Kerberos ticket the process has.
    /// Nothing else means the current user: a missing credential or an empty user name is an error, so that a blank form never
    /// signs in as the service's own account.
    /// </summary>
    /// <remarks>
    /// Windows does it with its own security packages. It finds the KDC itself, or asks the KDC proxy of <see cref="KdcUrl"/>.
    /// <para>
    /// A context keeps its user: its steps may run on any thread. Another context takes the user of its own thread, and an
    /// impersonation does not reach a timer, a callback or a loop that started before it. A client that authenticates again
    /// later keeps the user of the first one with a <see cref="CapturedUser"/>.
    /// </para>
    /// <para>
    /// A user whom the thread may only identify is refused, which is what impersonating gives in a process without the
    /// privilege to, and the anonymous one. An account with its password works whoever the thread impersonates.
    /// </para>
    /// <para>
    /// On Linux and macOS, the ticket is the one that <c>kinit</c>, or the login to a machine of the domain, put in the default
    /// cache, and the system's settings (<c>krb5.conf</c>) tell where the KDC or its proxy is, so <see cref="KdcUrl"/> must be
    /// null. It takes Kerberos, so not <see cref="SecurityPackage.Ntlm"/>. Other systems, and those without a GSSAPI library,
    /// throw <see cref="PlatformNotSupportedException"/>.
    /// </para>
    /// </remarks>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// Lets the server log in elsewhere as the user (<c>ISC_REQ_DELEGATE</c>), as linked servers of SQL Server do. Only with
    /// <see cref="UseCurrentUser"/> or <see cref="SecurityBackend.System"/>. The server gets the user's identity for the whole
    /// network: ask for it only when it is needed.
    /// </summary>
    /// <remarks>
    /// Kerberos does it only when the domain trusts the service's account for delegation, and NTLM only on the same machine. The
    /// authentication succeeds all the same without it: <see cref="ISecurityContext.IsDelegated"/> tells. On a client's
    /// machine with Credential Guard, Windows does not let Kerberos do it.
    /// </remarks>
    public bool Delegate { get; init; }

    /// <summary>The service principal name, such as <c>ldap/dc.example.com</c>.</summary>
    public required string TargetName { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://</c>), or the <c>https://</c> URL of a KDC proxy (MS-KKDCP), whose certificate the system or
    /// <see cref="KdcCertificateAuthorities"/> must trust. Null to find the KDC through DNS. With
    /// <see cref="UseCurrentUser"/> or <see cref="SecurityBackend.System"/>, Windows finds the KDC itself, or takes a KDC proxy:
    /// only the <c>https://</c> URL of one then, whose certificate the machine trusts.
    /// </summary>
    /// <remarks>
    /// Windows has some limits of its own with a KDC proxy. The URL has a path, and neither a query nor an IPv6 address. Windows
    /// remembers for a while, and for the whole machine, which proxy it reached a realm through, and asks that one instead of
    /// another given meanwhile. It does not use the proxy for a user of a logon that only counts on the network, such as that
    /// of <c>runas /netonly</c>: <see cref="SecurityPackage.Kerberos"/> fails then, and
    /// <see cref="SecurityPackage.Negotiate"/> takes NTLM, as it does when the proxy does not answer.
    /// </remarks>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The root certificates to trust besides those of the system for an <c>https://</c> <see cref="KdcUrl"/>, which has no
    /// other use for them. The name in the certificate is still checked, and nothing is installed. Null for the system's only.
    /// </summary>
    /// <remarks>
    /// While a step runs with this, it takes the place of a callback that the application gave to
    /// <c>RustSspiSetHttpCallback</c>, and removes it: do not use both.
    /// </remarks>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>
    /// The application data of the channel bindings, with its prefix (<c>tls-server-end-point:</c> or
    /// <c>tls-exporter:</c>); null when the transport has none.
    /// </summary>
    public byte[]? ChannelBinding { get; init; }

    /// <summary>
    /// The name of this computer that an NTLM server gets (<c>Workstation</c>, which Windows puts in its logs); null to send
    /// none. Without effect with <see cref="UseCurrentUser"/> or <see cref="SecurityBackend.System"/>: Windows sends its own.
    /// </summary>
    public string? Workstation { get; init; }

    /// <summary>Asks for signing (integrity).</summary>
    public bool Sign { get; init; } = true;

    /// <summary>Asks for encryption (confidentiality).</summary>
    public bool Encrypt { get; init; } = true;

    /// <summary>Asks for the three-leg form that MS-RPC uses (<c>ISC_REQ_USE_DCE_STYLE</c>).</summary>
    public bool DceStyle { get; init; }

    /// <summary>
    /// The library that <see cref="Backend"/> stands for with these options, never <see cref="SecurityBackend.Auto"/>. An
    /// <see cref="ISecurityContextFactory"/> asks this first.
    /// </summary>
    /// <exception cref="ArgumentException">
    /// There is a credential besides <see cref="UseCurrentUser"/>, or none for the account of <see cref="SecurityBackend.System"/>.
    /// </exception>
    /// <exception cref="PlatformNotSupportedException">This takes another system.</exception>
    /// <exception cref="NotSupportedException">
    /// The library cannot do what the options ask for: NTLM or a <see cref="KdcUrl"/> for the current user
    /// of Linux and macOS, the current user or <see cref="Delegate"/> for the portable one, a
    /// <see cref="KdcUrl"/> that is not of a KDC proxy, or <see cref="KdcCertificateAuthorities"/> for one, for that of Windows.
    /// </exception>
    public SecurityBackend ResolveBackend()
    {
        if (Backend is not (SecurityBackend.Auto or SecurityBackend.Portable or SecurityBackend.System))
        {
            throw new InvalidOperationException($"unknown security library {Backend}");
        }

        if (UseCurrentUser)
        {
            if (Credential is not null)
            {
                throw new ArgumentException("the options have a credential and also ask for the current user");
            }

            if (Backend == SecurityBackend.Portable)
            {
                throw new NotSupportedException(
                    "only the SSPI of Windows, or the system's GSSAPI, can authenticate as the current user, not the portable one");
            }
        }
        else if (Backend != SecurityBackend.System)
        {
            return Delegate
                ? throw new NotSupportedException("only the SSPI of Windows can delegate, not the portable one")
                : SecurityBackend.Portable;
        }
        else if (Credential is null)
        {
            throw new ArgumentException("there is no credential, and the options do not ask for the current user");
        }
        else if (Credential.UserName.Length == 0 || Credential.UserName.EndsWith('\\'))
        {
            // Windows would take the current user.
            throw new ArgumentException("the credential has no user name");
        }

        if (!OperatingSystem.IsWindows())
        {
            return UseCurrentUser ? ResolveGssapi() : throw new PlatformNotSupportedException("only Windows has its SSPI");
        }

        if (KdcUrl is null)
        {
            return SecurityBackend.System;
        }

        if (!(KdcUrl.IsAbsoluteUri && KdcUrl.Scheme == "https"))
        {
            throw new NotSupportedException(
                "the SSPI of Windows finds the KDC itself: do not give its URL, except the https:// one of a KDC proxy");
        }

        return KdcCertificateAuthorities is not { Count: > 0 }
            ? SecurityBackend.System
            : throw new NotSupportedException(
                "the SSPI of Windows only takes a KDC proxy whose certificate the machine trusts, and no other authorities");
    }

    private SecurityBackend ResolveGssapi()
    {
        if (!(OperatingSystem.IsLinux() || OperatingSystem.IsMacOS() || OperatingSystem.IsFreeBSD()))
        {
            throw new PlatformNotSupportedException("this system cannot authenticate as its current user");
        }

        return Package == SecurityPackage.Ntlm
            ? throw new NotSupportedException("the current user has Kerberos tickets here, and nothing for NTLM")
            : KdcUrl is not null
            ? throw new NotSupportedException(
                "the system finds the KDC itself, or its proxy, with its own settings (krb5.conf): do not give a URL")
            : SecurityBackend.System;
    }

    /// <summary>
    /// These options for one connection: with the <see cref="ConnectedStream.Credential"/> and the
    /// <see cref="ConnectedStream.KdcUrl"/> that its connector gave, each if it did. A credential also replaces
    /// <see cref="UseCurrentUser"/>. What was given is for <see cref="SecurityBackend.Portable"/>, whatever the
    /// <see cref="Backend"/>, and without <see cref="Delegate"/>. A URL alone does not change the current user, whom only
    /// Windows can authenticate: it must be that of a KDC proxy then, as <see cref="KdcUrl"/> says.
    /// </summary>
    public ClientSecurityOptions For(ConnectedStream connection)
    {
        var isGiven = connection.Credential is not null || (connection.KdcUrl is not null && !UseCurrentUser);
        return new()
        {
            Package = Package,
            Backend = isGiven && Backend == SecurityBackend.System ? SecurityBackend.Portable : Backend,
            Credential = connection.Credential ?? Credential,
            UseCurrentUser = UseCurrentUser && connection.Credential is null,
            Delegate = Delegate && !isGiven,
            TargetName = TargetName,
            KdcUrl = connection.KdcUrl ?? KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
            ChannelBinding = ChannelBinding,
            Workstation = Workstation,
            Sign = Sign,
            Encrypt = Encrypt,
            DceStyle = DceStyle,
        };
    }
}

/// <summary>Whom a server accepts. Meant for test servers and for proxies that inject credentials.</summary>
/// <remarks>
/// <para>
/// NTLM takes <see cref="Accounts"/>, and Kerberos takes a <see cref="KerberosKey"/>. With both, and
/// <see cref="SecurityPackage.Negotiate"/>, the client chooses. Create a context for each connection, from options that
/// differ only in what belongs to the connection, such as its <see cref="ChannelBinding"/>.
/// </para>
/// <para>
/// A server or a proxy needs no KDC: the ticket has all it takes. The client does, and asks it for the service principal
/// name of the host that it connects to. So the account of a proxy has the name under which clients reach the proxy, not
/// that of the target, to which the proxy authenticates on its own, with <see cref="ClientSecurityOptions"/>.
/// </para>
/// <para>
/// Without a key, <see cref="SecurityPackage.Kerberos"/> makes <see cref="ISecurityContextFactory.CreateServer"/> throw
/// <see cref="NotSupportedException"/>. <see cref="SecurityPackage.Negotiate"/> throws nothing: it accepts NTLM only, and
/// a client that can use both does so. To accept Kerberos only, leave <see cref="Accounts"/> empty.
/// </para>
/// <para>
/// A key that cannot be used (an empty realm, user name or password, a service principal name with a realm) is an
/// <see cref="ArgumentException"/>, also from <see cref="ISecurityContextFactory.CreateServer"/>. One that is only wrong shows
/// when a client comes, as a <see cref="SecurityContextException"/> from <see cref="ISecurityContext.StepAsync"/>:
/// <see cref="SecurityError.Other"/> when the ticket cannot be decrypted (the password, the realm or the case of the account's
/// name), and <see cref="SecurityError.InvalidToken"/> when it is for another service name, expired or not valid yet.
/// </para>
/// </remarks>
/// <example>
/// A server that accepts both. The names are those of the server's own domain and computer.
/// <code>
/// // Once for the server: its keys are derived only once then.
/// var key = new KerberosServiceKey
/// {
///     ServicePrincipalName = "ldap/server.example.com",
///     Realm = "EXAMPLE.COM",
///     Account = new NetworkCredential("svc-server", servicePassword),
/// };
///
/// // For each connection.
/// var options = new ServerSecurityOptions
/// {
///     Accounts = [new NetworkCredential("alice", alicePassword, "EXAMPLE")],
///     KerberosKey = key,
///     NetBiosDomainName = "EXAMPLE",
///     NetBiosComputerName = "SERVER",
///     DnsDomainName = "example.com",
///     DnsComputerName = "server.example.com",
/// };
/// using var context = factory.CreateServer(options);
/// SecurityStep step;
/// do
/// {
///     step = await context.StepAsync(await ReceiveTokenAsync());
///     if (!step.Token.IsEmpty)
///     {
///         await SendTokenAsync(step.Token);
///     }
/// }
/// while (!step.IsComplete);
///
/// // The account, or null for a Kerberos client that has none here.
/// var account = ClientAccounts.Find(context, options);
/// </code>
/// </example>
public sealed class ServerSecurityOptions
{
    public SecurityPackage Package { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The accounts clients may authenticate with NTLM, with their passwords. An account without a domain accepts the client's,
    /// whatever it is.
    /// </summary>
    public required IReadOnlyList<NetworkCredential> Accounts { get; init; }

    /// <summary>
    /// The service that Kerberos clients ask for, and its account; null to accept NTLM only. <see cref="SecurityPackage.Ntlm"/>
    /// does not use it.
    /// </summary>
    /// <remarks>
    /// Any client with a ticket for the service is authenticated, whether or not <see cref="Accounts"/> has it, also from the
    /// other realms that this one trusts: <see cref="ClientAccounts.Find"/> tells which account it is, if any.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>The names of this server that an NTLM client gets, each null to send an empty one.</summary>
    /// <remarks>
    /// They are sent before the client has authenticated, to anyone who asks, and Kerberos does not use them. A name with a null
    /// character is an <see cref="ArgumentException"/>.
    /// </remarks>
    public string? NetBiosDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosDomainName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>
    /// The application data of this connection's channel bindings, as in <see cref="ClientSecurityOptions.ChannelBinding"/>.
    /// A client bound to another channel is refused.
    /// </summary>
    public byte[]? ChannelBinding { get; init; }

    /// <summary>Also refuses clients that sent no channel binding (Extended Protection).</summary>
    public bool RequireChannelBinding { get; init; }

    /// <summary>Uses the three-leg form of MS-RPC (<c>ASC_REQ_USE_DCE_STYLE</c>).</summary>
    public bool DceStyle { get; init; }
}

/// <summary>What a server decrypts the tickets of its Kerberos clients with.</summary>
/// <remarks>
/// The keys are derived from the password, for AES only: with an account of Active Directory, set its
/// <c>msDS-SupportedEncryptionTypes</c> to AES, or it may give tickets that are encrypted with RC4. Use the same instance for
/// all the connections of a server: deriving the keys takes a few milliseconds. There is one name to a key, and one key to a
/// server.
/// </remarks>
public sealed class KerberosServiceKey
{
    /// <summary>
    /// The name clients ask for, without a realm, such as <c>ldap/server.example.com</c>. Its case does not matter. It is
    /// the <see cref="ClientSecurityOptions.TargetName"/> of the client, whose protocol decides on its first part and on
    /// whether it has a port.
    /// Its accents do matter: Active Directory gives a ticket to a client that leaves them out, and the server refuses it.
    /// </summary>
    public required string ServicePrincipalName { get; init; }

    /// <summary>The realm of the account: the DNS name of its domain.</summary>
    public required string Realm { get; init; }

    /// <summary>
    /// The account that has the service principal name, with its password. Give its name (<c>sAMAccountName</c>) exactly as the
    /// directory has it, case included, since the keys depend on it.
    /// </summary>
    public required NetworkCredential Account { get; init; }

    /// <summary>
    /// The salt of the keys, for an account that was renamed or a KDC that is not Active Directory; null for that of
    /// Active Directory.
    /// </summary>
    public string? Salt { get; init; }
}
