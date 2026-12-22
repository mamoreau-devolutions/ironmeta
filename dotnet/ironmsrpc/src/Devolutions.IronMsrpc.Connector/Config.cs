using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Connector;

/// <summary>The settings of a bind.</summary>
public sealed record BindConfig
{
    public BindConfig(params SyntaxId[] interfaces)
    {
        Interfaces = interfaces;
    }

    /// <summary>
    /// The interfaces to bind, each with its version. Each gets one presentation context per transfer syntax.
    /// </summary>
    public IReadOnlyList<SyntaxId> Interfaces { get; init; }

    /// <summary>
    /// Offer NDR64 next to NDR. When the server accepts both, the association uses NDR64, as Windows does.
    /// </summary>
    public bool Ndr64 { get; init; } = true;

    /// <summary>
    /// Bind time features to offer (MS-RPCE 3.3.1.5.3); <see cref="BindTimeFeatures.None"/> to not negotiate.
    /// </summary>
    public BindTimeFeatures BindTimeFeatures { get; init; } =
        BindTimeFeatures.SecurityContextMultiplexing | BindTimeFeatures.KeepConnectionOnOrphan;

    public ushort MaxTransmitFragment { get; init; } = Bind.DefaultMaxFragment;

    public ushort MaxReceiveFragment { get; init; } = Bind.DefaultMaxFragment;

    /// <summary>0 for a new association group, or the group to join.</summary>
    public uint AssociationGroupId { get; init; }

    /// <summary>
    /// The protection of the calls, when the bind is authenticated. <see cref="AuthLevel.Packet"/> and
    /// <see cref="AuthLevel.Call"/> are raised to <see cref="AuthLevel.PacketIntegrity"/>, and
    /// <see cref="AuthLevel.Default"/> means <see cref="AuthLevel.Connect"/> (MS-RPCE 2.2.1.1.8).
    /// </summary>
    public AuthLevel AuthLevel { get; init; } = AuthLevel.PacketPrivacy;

    /// <summary>
    /// Offer header signing (<see cref="PfcFlags.SupportHeaderSign"/>): the protection then covers the PDU headers too.
    /// </summary>
    public bool HeaderSigning { get; init; } = true;

    /// <summary>
    /// Add a verification trailer to the requests of a protected association (MS-RPCE 2.2.2.13), as Windows does: it
    /// restates, under the protection, what the bind exchanged in the clear (the header signing offer, the presentation
    /// contexts), so that the server detects a change made on the way.
    /// </summary>
    /// <remarks>
    /// The trailer starts 4-byte aligned, so a stub whose length is not a multiple of 4 is followed by up to 3 zero octets,
    /// which the server cannot tell from the stub before it unmarshals it: an NDR stub ignores them, but a service that reads
    /// raw octets sees them. Windows clients send the trailer on the first request of an association and of each presentation
    /// context.
    /// </remarks>
    public bool VerificationTrailer { get; init; } = true;

    internal AuthLevel EffectiveAuthLevel => AuthLevel switch
    {
        AuthLevel.Default => AuthLevel.Connect,
        AuthLevel.Call or AuthLevel.Packet => AuthLevel.PacketIntegrity,
        _ => AuthLevel,
    };

    /// <summary>The <c>auth_type</c> that announces <paramref name="package"/>.</summary>
    public static AuthType AuthTypeOf(SecurityPackage package) => package switch
    {
        SecurityPackage.Negotiate => AuthType.GssNegotiate,
        SecurityPackage.Kerberos => AuthType.GssKerberos,
        SecurityPackage.Ntlm => AuthType.WinNt,
        _ => throw new ArgumentOutOfRangeException(nameof(package), package, "unknown security package"),
    };
}
