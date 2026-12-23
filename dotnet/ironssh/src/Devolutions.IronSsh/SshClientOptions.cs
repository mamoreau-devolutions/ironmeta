using System.Net;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Native;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh;

/// <summary>A host key for the application to decide on.</summary>
/// <param name="Host">The name of the server, from the <see cref="HostKeyPolicy.Ask"/>.</param>
/// <param name="Port">The port of the server.</param>
/// <param name="Key">The key, which the server proved to hold.</param>
/// <param name="Status">What the known hosts say of it.</param>
public sealed record HostKeyQuestion(string Host, int Port, HostKey Key, KnownHostStatus Status);

/// <summary>The questions of the server, <c>keyboard-interactive</c>.</summary>
/// <param name="Name">A title, often empty.</param>
/// <param name="Instruction">A text to show, often empty.</param>
/// <param name="Prompts">The questions, possibly none; an answer to one without echo is to be hidden.</param>
public sealed record PromptQuestion(string Name, string Instruction, IReadOnlyList<Prompt> Prompts);

/// <summary>
/// How a client connects: the configuration of the protocol, and what the client does around it. The callbacks are awaited;
/// the connection timeout does not run in the meantime, so they may ask the user. An exception from one ends the connection
/// attempt and reaches the caller.
/// </summary>
/// <param name="Config">
/// The credentials, how to check the host key, and the algorithms. Set <see cref="ClientConfig.Algorithms"/> to
/// <see cref="NativeAlgorithms.Default"/>, as the other constructor does, for Ed25519.
/// </param>
public sealed record SshClientOptions(ClientConfig Config)
{
    /// <summary>The options with every algorithm available on this system.</summary>
    public SshClientOptions(ClientCredentials credentials, HostKeyPolicy hostKeyPolicy)
        : this(new ClientConfig(credentials, hostKeyPolicy) { Algorithms = NativeAlgorithms.Default })
    {
    }

    /// <summary>
    /// How long connecting and logging in may take, without the time spent in the callbacks;
    /// <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan ConnectTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Opens the connection when only a host is given, directly by default. The account it gives with a connection
    /// (<see cref="ConnectedStream.Credential"/>) replaces everything here that logs in, also the keys and the agent, and no one
    /// is asked for a password.
    /// </summary>
    public IStreamConnector StreamConnector { get; init; } = TcpStreamConnector.Instance;

    /// <summary>
    /// Decides on the server's host key, before any credential is sent. Required by <see cref="HostKeyPolicy.Ask"/>, the
    /// only policy that uses it.
    /// </summary>
    public Func<HostKeyQuestion, CancellationToken, ValueTask<bool>>? HostKeyCallback { get; init; }

    /// <summary>
    /// Asks for the password when there is none, or when the server refused it, with the number of the attempt, from 1. Null
    /// gives the method up.
    /// </summary>
    public Func<int, CancellationToken, ValueTask<string?>>? PasswordCallback { get; init; }

    /// <summary>
    /// Answers the questions of <c>keyboard-interactive</c>, in order. Null gives the method up. Without it, the hidden
    /// prompts get the password, and the others the user name.
    /// </summary>
    public Func<PromptQuestion, CancellationToken, ValueTask<IReadOnlyList<string>?>>? PromptCallback { get; init; }

    /// <summary>Gets each message that the server has for the user before the login.</summary>
    public Action<string>? BannerCallback { get; init; }

    /// <summary>
    /// The account for <see cref="AuthMethodKind.GssapiWithMic"/>, which <see cref="ClientConfig.AuthMethods"/> must list.
    /// </summary>
    public SshKerberosOptions? Kerberos { get; init; }

    /// <summary>
    /// An SSH agent, whose keys are tried for <c>publickey</c> after those of <see cref="ClientCredentials.PrivateKeys"/>. The
    /// caller disposes of it, once connected.
    /// </summary>
    public ISshAgent? Agent { get; init; }

    /// <summary>The clock of the keepalives and of the end. Tests change it.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>These options for one connection, with the account and the KDC that its connector gave, each if it did.</summary>
    internal SshClientOptions For(ConnectedStream connection)
    {
        var kerberos = Kerberos?.For(connection);
        if (connection.Credential is not { } account)
        {
            return this with { Kerberos = kerberos };
        }

        if (string.IsNullOrEmpty(account.UserName))
        {
            throw new ArgumentException("The credential of the connection has no user name.", nameof(connection));
        }

        var userName = string.IsNullOrEmpty(account.Domain) ? account.UserName : $@"{account.Domain}\{account.UserName}";
        return this with
        {
            Config = Config with { Credentials = new ClientCredentials(userName) { Password = account.Password } },
            Kerberos = kerberos,
            Agent = null,
            PasswordCallback = null,
            PromptCallback = null,
        };
    }
}

/// <summary>A Kerberos login. Printing it shows no secret.</summary>
/// <param name="Credential">
/// The account, whose user name may be a UPN with an empty domain. Null only with <see cref="UseCurrentUser"/>.
/// </param>
/// <param name="ServiceHost">The name of the server in its service principal, <c>host/&lt;name&gt;</c>.</param>
public sealed record SshKerberosOptions(NetworkCredential? Credential, string ServiceHost)
{
    /// <summary>
    /// Logs in as the current Windows user, or the one that the caller impersonates, instead of <see cref="Credential"/>. It
    /// is never what a missing credential means. <see cref="ClientCredentials.UserName"/> still names the account on the server.
    /// Windows finds the KDC itself: <see cref="KdcUrl"/> must be null. Other systems have no such user.
    /// </summary>
    public bool UseCurrentUser { get; init; }

    /// <summary>
    /// The security library: by default the SSPI of Windows for <see cref="UseCurrentUser"/>, and the portable one, which is that
    /// of <see cref="ContextFactory"/>, for an account. <see cref="SecurityBackend.System"/> is Windows for an account too, without
    /// a <see cref="KdcUrl"/>. An account or a KDC that the connection brings is always for the portable one.
    /// </summary>
    public SecurityBackend Backend { get; init; }

    /// <summary>
    /// Lets the server log in elsewhere as the user, which only the SSPI of Windows can: with <see cref="UseCurrentUser"/> or
    /// <see cref="SecurityBackend.System"/>. Only for servers to trust with the user's identity. The domain must trust the
    /// server for it, and the machine must not have Credential Guard; the login succeeds all the same without it, and
    /// <see cref="SshClient.IsDelegated"/> tells. Not for an account or a KDC that the connection brings.
    /// </summary>
    public bool Delegate { get; init; }

    /// <summary>
    /// The KDC (<c>tcp://</c>), or the <c>https://</c> URL of a KDC proxy (MS-KKDCP). Null finds the KDC through DNS.
    /// </summary>
    public Uri? KdcUrl { get; init; }

    /// <summary>
    /// The root certificates to trust besides those of the system for a KDC proxy, also for one that the connection brings: see
    /// <see cref="ClientSecurityOptions.KdcCertificateAuthorities"/>.
    /// </summary>
    public X509Certificate2Collection? KdcCertificateAuthorities { get; init; }

    /// <summary>What implements Kerberos, with the library that <see cref="Backend"/> chooses: sspi-rs or Windows by default.</summary>
    public ISecurityContextFactory ContextFactory { get; init; } = SspiSecurityContextFactory.Instance;

    /// <summary>
    /// Creates the client side of an exchange, for what logs in without an <see cref="SshClient"/>, such as a proxy.
    /// </summary>
    public ISecurityContext CreateContext() => ContextFactory.CreateClient(new ClientSecurityOptions
    {
        Package = SecurityPackage.Kerberos,
        Backend = Backend,
        Credential = Credential,
        UseCurrentUser = UseCurrentUser,
        Delegate = Delegate,
        TargetName = $"host/{ServiceHost}",
        KdcUrl = KdcUrl,
        KdcCertificateAuthorities = KdcCertificateAuthorities,
        Encrypt = false,
    });

    /// <summary>
    /// The user of this thread, for <see cref="As"/>: the login runs on others, which a thread's own impersonation does not
    /// reach. Null when it is not needed.
    /// </summary>
    internal CapturedUser? CaptureUser() => UseCurrentUser && OperatingSystem.IsWindows() ? CapturedUser.Capture() : null;

    /// <summary>The same, with the contexts of <see cref="UseCurrentUser"/> created as that user.</summary>
    internal SshKerberosOptions As(CapturedUser user) => this with { ContextFactory = new UserFactory(user, ContextFactory) };

    private sealed class UserFactory(CapturedUser user, ISecurityContextFactory factory) : ISecurityContextFactory
    {
        public ISecurityContext CreateClient(ClientSecurityOptions options) => user.CreateClient(factory, options);

        public ISecurityContext CreateServer(ServerSecurityOptions options) => factory.CreateServer(options);
    }

    /// <summary>As <see cref="ClientSecurityOptions.For"/> does.</summary>
    internal SshKerberosOptions For(ConnectedStream connection)
    {
        var isGiven = connection.Credential is not null || (connection.KdcUrl is not null && !UseCurrentUser);
        return this with
        {
            Backend = isGiven && Backend == SecurityBackend.System ? SecurityBackend.Portable : Backend,
            Credential = connection.Credential ?? Credential,
            UseCurrentUser = UseCurrentUser && connection.Credential is null,
            Delegate = Delegate && !isGiven,
            KdcUrl = connection.KdcUrl ?? KdcUrl,
        };
    }

    /// <summary>
    /// Leaves the path of the URL out: that of a KDC proxy of Devolutions Gateway holds a token, and a URL may hold a password.
    /// </summary>
    private bool PrintMembers(StringBuilder builder)
    {
        builder.Append("ServiceHost = ").Append(ServiceHost).Append(", UseCurrentUser = ").Append(UseCurrentUser)
            .Append(", Backend = ").Append(Backend).Append(", Delegate = ").Append(Delegate);
        if (KdcUrl is not null)
        {
            builder.Append(", KdcUrl = ").Append(KdcUrl.GetComponents(UriComponents.SchemeAndServer, UriFormat.UriEscaped));
        }

        return true;
    }
}
