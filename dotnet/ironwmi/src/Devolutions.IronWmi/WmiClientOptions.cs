using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronWmi.Pdu;

namespace Devolutions.IronWmi;

/// <summary>Where a <see cref="WmiClient"/> or a <see cref="WmiBackupRestore"/> connects, and how.</summary>
public sealed record WmiClientOptions
{
    /// <summary>
    /// The server's name, for its service principal name (<c>host/server</c>). Kerberos needs the full name.
    /// </summary>
    public required string ServerName { get; init; }

    /// <summary>
    /// Where to connect, when it is not <see cref="ServerName"/>: an address, or the end of a tunnel. DCOM opens several
    /// connections, to <see cref="ResolverPort"/> and to the ports that the server gives: all go to this host.
    /// </summary>
    public string? Host { get; init; }

    /// <summary>The port of the object resolver.</summary>
    public int ResolverPort { get; init; } = DcomId.ObjectResolverPort;

    /// <summary>
    /// Opens the connections: directly over TCP by default. The credential and the KDC that it gives with a connection
    /// (<see cref="ConnectedStream.Credential"/>, <see cref="ConnectedStream.KdcUrl"/>) replace those of these options for
    /// that connection.
    /// </summary>
    public IStreamConnector Connector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>SPNEGO by default: Kerberos when possible, otherwise NTLM.</summary>
    public SecurityPackage Authentication { get; init; } = SecurityPackage.Negotiate;

    /// <summary>
    /// The protection of the calls, encrypted by default. Servers refuse less than <see cref="AuthLevel.PacketIntegrity"/>,
    /// and some namespaces less than <see cref="AuthLevel.PacketPrivacy"/>.
    /// </summary>
    public AuthLevel AuthenticationLevel { get; init; } = AuthLevel.PacketPrivacy;

    /// <summary>The account. Null only with <see cref="UseCurrentUser"/>, or when the connector gives one.</summary>
    public NetworkCredential? Credential { get; init; }

    /// <summary>Authenticates as the current Windows user: see <see cref="ClientSecurityOptions.UseCurrentUser"/>.</summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// The security library: by default, that of Windows for the current user, and the portable one for an account. What the
    /// chosen one cannot do is an error when a connection authenticates: see <see cref="RpcConnectionOptions.Backend"/>.
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>The KDC or the KDC proxy: see <see cref="ClientSecurityOptions.KdcUrl"/>.</summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// More authorities to trust for a KDC proxy: see <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>The namespace to log in to.</summary>
    public string Namespace { get; init; } = "root\\cimv2";

    /// <summary>The preferred language of the server's texts, such as <c>MS_409</c>; null lets the server choose.</summary>
    public string? Locale { get; init; }

    /// <summary>
    /// The context sent with every call, such as <see cref="WbemContext.ForArchitecture"/>; see also
    /// <see cref="WmiClient.WithContext"/>.
    /// </summary>
    public WbemContext? Context { get; init; }

    /// <summary>
    /// The name of this machine to give the server for its logs, with the process ID; null to give none.
    /// </summary>
    public string? ClientName { get; init; }

    /// <summary>The most objects in one response.</summary>
    public uint BatchSize { get; init; } = 100;

    /// <summary>
    /// Reads enumerations with the network-optimized enumerator, which sends each class once, when the server has it.
    /// </summary>
    public bool UseSmartEnumerator { get; init; } = true;

    /// <summary>The time to connect, authenticate and log in.</summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// The time each call may take, which includes the wait for the next results of an enumeration. A slow query or method
    /// needs more. <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan RequestTimeout { get; init; } = TimeSpan.FromSeconds(60);

    /// <summary>The DCOM options that keep the current user, once <see cref="WithCapturedUser"/> found out who that is.</summary>
    private RpcConnectionOptions? User { get; init; }

    /// <summary>
    /// The same options, for clients that are made later: with <see cref="UseCurrentUser"/>, that is the user of this thread,
    /// whomever the thread that makes them acts as.
    /// </summary>
    public WmiClientOptions WithCapturedUser() =>
        this with { User = new RpcConnectionOptions { UseCurrentUser = UseCurrentUser }.WithCapturedUser() };

    /// <summary>The options of the DCOM connections.</summary>
    /// <exception cref="ArgumentException">An option is missing or invalid.</exception>
    internal RpcConnectionOptions ToRpcOptions()
    {
        ArgumentException.ThrowIfNullOrEmpty(ServerName);
        ArgumentException.ThrowIfNullOrEmpty(Namespace);
        ArgumentNullException.ThrowIfNull(Connector);
        ArgumentOutOfRangeException.ThrowIfZero(BatchSize);
        CheckTimeout(ConnectTimeout, nameof(ConnectTimeout));
        CheckTimeout(RequestTimeout, nameof(RequestTimeout));
        if (AuthenticationLevel is < AuthLevel.Connect or > AuthLevel.PacketPrivacy)
        {
            throw new ArgumentException($"{AuthenticationLevel} is not an authentication level", nameof(AuthenticationLevel));
        }

        if (UseCurrentUser && Credential is not null)
        {
            throw new ArgumentException("a credential and the current user exclude each other", nameof(Credential));
        }

        if (Credential is { UserName: "" }
            || (Credential is null && !UseCurrentUser && ReferenceEquals(Connector, TcpStreamConnector.Instance)))
        {
            throw new ArgumentException("the credential is missing or has no user name", nameof(Credential));
        }

        return (User ?? new RpcConnectionOptions()) with
        {
            Credential = Credential,
            UseCurrentUser = UseCurrentUser,
            Package = Authentication,
            TargetName = $"host/{ServerName}",
            Backend = Backend,
            KdcUrl = KdcUrl,
            KdcCertificateAuthorities = KdcCertificateAuthorities,
            Connector = new CredentialCheck(this),
            Bind = new BindConfig { AuthLevel = AuthenticationLevel },
        };
    }

    private static void CheckTimeout(TimeSpan timeout, string name)
    {
        if (timeout != Timeout.InfiniteTimeSpan
            && (timeout <= TimeSpan.Zero || timeout.TotalMilliseconds > int.MaxValue))
        {
            throw new ArgumentOutOfRangeException(name, timeout, "a timeout is positive and at most 24 days, or infinite");
        }
    }

    /// <summary>What <see cref="object.ToString"/> shows: nothing of the credential or the KDC.</summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append(
            $"{nameof(ServerName)} = {ServerName}, {nameof(Namespace)} = {Namespace}, "
            + $"{nameof(Authentication)} = {Authentication}, {nameof(AuthenticationLevel)} = {AuthenticationLevel}");
        return true;
    }

    /// <summary>
    /// The connector of the options. It refuses a connection for which nobody gives an account: MS-RPC would go on without
    /// authentication.
    /// </summary>
    private sealed class CredentialCheck(WmiClientOptions options) : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(string host, int port, CancellationToken cancellationToken)
        {
            var connected = await options.Connector.ConnectAsync(host, port, cancellationToken).ConfigureAwait(false);
            var credential = connected.Credential ?? options.Credential;
            if (credential is null ? options.UseCurrentUser : credential.UserName.Length > 0)
            {
                return connected;
            }

            await connected.Stream.DisposeAsync().ConfigureAwait(false);
            throw new InvalidOperationException("the credential of the connection is missing or has no user name");
        }
    }
}
