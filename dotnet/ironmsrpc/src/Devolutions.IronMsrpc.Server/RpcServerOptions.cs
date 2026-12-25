using System.Net;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Server;

/// <summary>What the server offers on its connections.</summary>
public sealed record RpcServerOptions
{
    /// <summary>The transfer syntaxes accepted.</summary>
    public IReadOnlyList<NdrSyntax> Syntaxes { get; init; } = [NdrSyntax.Ndr20, NdrSyntax.Ndr64];

    /// <summary>
    /// Accepts a presentation context for any interface: for a proxy that ends the association and leaves the answer to the
    /// server behind it.
    /// </summary>
    public bool AcceptAnyInterface { get; init; }

    /// <summary>
    /// The bind time features supported. Not security context multiplexing (MS-RPCE 3.3.1.5.2.2): an association has one
    /// security context, and a second one fails it.
    /// </summary>
    public BindTimeFeatures BindTimeFeatures { get; init; } = BindTimeFeatures.KeepConnectionOnOrphan;

    /// <summary>The largest fragment the server sends or receives, <see cref="Bind.MinMaxFragment"/> at least.</summary>
    public ushort MaxFragment { get; init; } = Bind.DefaultMaxFragment;

    /// <summary>
    /// The endpoint that the server names in its answer to a bind: a port or a pipe. When null, the port of the listener.
    /// </summary>
    public string? SecondaryAddress { get; init; }

    /// <summary>
    /// The accounts that may authenticate, with their passwords. They need a <see cref="SecurityContextFactory"/>. Null
    /// refuses authenticated binds. Clients of Kerberos need an account too: see <see cref="KerberosKey"/>.
    /// </summary>
    public IReadOnlyList<NetworkCredential>? Accounts { get; init; }

    /// <summary>
    /// The service that Kerberos clients ask for, such as <c>host/server.example.com</c>, and its account; null to accept
    /// NTLM only. For a proxy, the name is the one by which clients reach the proxy.
    /// </summary>
    /// <remarks>
    /// A ticket is not enough: the client must also be one of <see cref="Accounts"/>, whose password Kerberos does not check.
    /// The domain of the account is the realm of the client, or <see cref="NetBiosDomainName"/> for clients of this service's
    /// realm. An account without a domain accepts this service's realm only: the user of that name in a trusted realm is
    /// someone else.
    /// </remarks>
    public KerberosServiceKey? KerberosKey { get; init; }

    /// <summary>
    /// The NetBIOS name of the server's own domain. NTLM clients get it, and <see cref="Accounts"/> may have it as the domain of
    /// Kerberos clients.
    /// </summary>
    public string? NetBiosDomainName { get; init; }

    /// <summary>A name of the server that NTLM clients get, before they authenticate. Null sends an empty one.</summary>
    public string? NetBiosComputerName { get; init; }

    /// <inheritdoc cref="NetBiosComputerName"/>
    public string? DnsDomainName { get; init; }

    /// <inheritdoc cref="NetBiosComputerName"/>
    public string? DnsComputerName { get; init; }

    /// <summary>
    /// Creates the security contexts that authenticate clients: <c>SspiSecurityContextFactory.Instance</c> of
    /// Devolutions.IronMeta.Security, for one.
    /// </summary>
    public ISecurityContextFactory? SecurityContextFactory { get; init; }

    /// <summary>
    /// Creates the security contexts of the connections that authenticate with Netlogon (MS-NRPC 3.3); they are refused when
    /// null. <see cref="ISecurityContext.ClientName"/> is the computer. The context alone decides whom it accepts: <see
    /// cref="Accounts"/> has no part in it.
    /// </summary>
    public Func<ISecurityContext>? NetlogonContextFactory { get; init; }

    /// <summary>Calls on an association below this level fail with <see cref="RpcStatus.ErrorAccessDenied"/>.</summary>
    public AuthLevel MinimumAuthLevel { get; init; } = AuthLevel.None;

    /// <summary>
    /// How long a client may take to bind, and to authenticate if it starts to or <see cref="MinimumAuthLevel"/> asks for it,
    /// before the connection is closed; <see cref="Timeout.InfiniteTimeSpan"/> for no limit.
    /// </summary>
    public TimeSpan LoginTimeout { get; init; } = TimeSpan.FromSeconds(45);

    /// <summary>
    /// For a proxy that ends the association: how long the server behind it may take to be connected and bound, and then for
    /// each interface bound later, before the call that waits for it fails; <see cref="Timeout.InfiniteTimeSpan"/> for no
    /// limit.
    /// </summary>
    public TimeSpan OutboundTimeout { get; init; } = TimeSpan.FromSeconds(30);

    /// <summary>
    /// Hears why a connection ended, when it did not end well, and of the exceptions of the services that are not faults. It
    /// must not throw.
    /// </summary>
    public Action<Exception>? OnFailure { get; init; }

    /// <summary>
    /// What a client may have the server keep, in bytes, by sending calls during a streaming call. A named pipe may also hold
    /// that much of its requests, and twice that of its answers.
    /// </summary>
    internal int MaxBuffered { get; init; } = Association.MaxStubSize;

    /// <summary>Measures the time limits.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>The factory that authenticates the accounts, or null when there are none.</summary>
    internal static ISecurityContextFactory? FactoryFor(
        IReadOnlyList<NetworkCredential>? accounts, KerberosServiceKey? key, ISecurityContextFactory? factory) =>
        accounts is null
            ? key is null ? null : throw new ArgumentException("KerberosKey needs Accounts")
        : factory ?? throw new ArgumentException("Accounts needs a SecurityContextFactory");
}
