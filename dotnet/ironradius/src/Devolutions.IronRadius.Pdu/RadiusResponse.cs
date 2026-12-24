namespace Devolutions.IronRadius.Pdu;

/// <summary>What a server answers, readable: the shared secret hides nothing in it.</summary>
public sealed class RadiusResponse(RadiusCode code)
{
    public RadiusCode Code { get; set; } = code;

    public List<RadiusAttribute> Attributes { get; init; } = [];

    /// <summary>The keys and passwords in it.</summary>
    public List<ProtectedValue> Protected { get; init; } = [];

    /// <summary><c>Reply-Message</c>, for the user: the question of a challenge, or why the login failed.</summary>
    public string? ReplyMessage => Attributes.Text(AttributeKind.ReplyMessage);

    /// <summary><c>State</c>, which the next request of the same login gives back.</summary>
    public RadiusAttribute? State => Attributes.Find(AttributeKind.State);

    /// <summary>
    /// <c>Prompt</c>: whether the answer to a challenge may be shown while it is typed. It may not when the server does not
    /// say.
    /// </summary>
    public bool MayEcho => Attributes.UInt32(AttributeKind.Prompt) == 1;

    /// <summary>
    /// <c>Session-Timeout</c>: how long an accepted session may last, or how long the user may take to answer a challenge.
    /// </summary>
    public TimeSpan? SessionTimeout =>
        Attributes.UInt32(AttributeKind.SessionTimeout) is { } seconds ? TimeSpan.FromSeconds((double)seconds) : null;

    /// <summary><c>MS-CHAP-Error</c> of a refusal: see <see cref="MsChap.Error"/>.</summary>
    public string? MsChapError => MsChap.Error(Attributes);
}
