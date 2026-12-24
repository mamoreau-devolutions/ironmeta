using System.Security.Cryptography;

namespace Devolutions.IronRadius.Pdu;

/// <summary>What to do with a packet that has no <c>Message-Authenticator</c>. A wrong one is always refused.</summary>
public enum MessageAuthenticatorPolicy
{
    /// <summary>Refuse it.</summary>
    Required,

    /// <summary>
    /// Accept it, for an old peer that never sends one. This gives up the protection against CVE-2024-3596 ("Blast-RADIUS"):
    /// without TLS, who can change the traffic on the way can turn a refused login into an accepted one, without knowing the
    /// shared secret. Packets with a <c>Proxy-State</c> that has no business there, which the known attack needs, are still
    /// refused.
    /// </summary>
    Optional,
}

/// <summary>
/// What a client asks, readable: the shared secret hides nothing in it, and the attributes that belong to one packet only
/// (<c>Message-Authenticator</c>, <c>Proxy-State</c>, <c>User-Password</c>) are not in the list.
/// </summary>
public sealed class RadiusRequest(RadiusCode code)
{
    public RadiusCode Code { get; } = code;

    /// <summary><c>User-Password</c>.</summary>
    public Secret? Password { get; set; }

    public List<RadiusAttribute> Attributes { get; init; } = [];

    /// <summary>How the request proves who the user is.</summary>
    public RadiusMethod Method
    {
        get
        {
            if (Attributes.Find(AttributeKind.EapMessage) is not null)
            {
                return RadiusMethod.Eap;
            }

            if (Attributes.FindMicrosoft(MsChap.Response1) is not null || Attributes.FindMicrosoft(MsChap.Response) is not null)
            {
                return RadiusMethod.MsChap;
            }

            if (Attributes.Find(AttributeKind.ChapPassword) is not null)
            {
                return RadiusMethod.Chap;
            }

            return Password is null ? RadiusMethod.None : RadiusMethod.Password;
        }
    }

    internal RadiusRequest Copy() => new(Code) { Password = Password, Attributes = [.. Attributes] };

    /// <summary>
    /// The packet, with new random numbers. <c>Message-Authenticator</c> comes first, except in accounting, whose packets have
    /// none (RFC 2869 section 5.19) and are protected by their authenticator.
    /// </summary>
    /// <exception cref="ArgumentException">Something is too long, or the secret is empty.</exception>
    public SealedRequest Seal(byte identifier, Secret secret)
    {
        ReceivedRequest.CheckSecret(secret);
        var packet = new RadiusPacket
        {
            Code = Code,
            Identifier = identifier,
            Authenticator = Authenticator.Zeros,
            Attributes = [.. Attributes],
        };
        if (Code == RadiusCode.AccountingRequest)
        {
            packet.Authenticator = Authenticator.Header(packet, Authenticator.Zeros, secret);
        }
        else
        {
            packet.Authenticator = RandomNumberGenerator.GetBytes(Authenticator.Length);
            if (Password is { } password)
            {
                packet.Attributes.Add(Hidden.HidePassword(password, secret, packet.Authenticator));
            }

            Authenticator.AddMessageAuthenticator(packet, packet.Authenticator, secret);
        }

        return new SealedRequest(packet);
    }
}

/// <summary>A request as it goes out, and what checks the answer.</summary>
public sealed class SealedRequest
{
    private readonly RadiusPacket _packet;
    private readonly byte[] _bytes;

    internal SealedRequest(RadiusPacket packet)
    {
        _packet = packet;
        _bytes = packet.Encode();
    }

    /// <summary>The packet. A retransmission sends the same bytes again, so that the server knows it.</summary>
    public ReadOnlyMemory<byte> Bytes => _bytes;

    /// <summary>The answer in <paramref name="bytes"/>.</summary>
    /// <exception cref="RadiusException">It is not the answer, whatever it says: keep waiting.</exception>
    public RadiusResponse Open(ReadOnlySpan<byte> bytes, Secret secret, MessageAuthenticatorPolicy policy)
    {
        ReceivedRequest.CheckSecret(secret);
        var packet = RadiusPacket.Decode(bytes);
        if (packet.Identifier != _packet.Identifier)
        {
            throw new RadiusException(
                RadiusError.WrongIdentifier, $"the answer is to request {packet.Identifier}, not {_packet.Identifier}");
        }

        var belongs = (_packet.Code, packet.Code) switch
        {
            (RadiusCode.AccessRequest, RadiusCode.AccessAccept or RadiusCode.AccessReject or RadiusCode.AccessChallenge) =>
                true,
            (RadiusCode.AccountingRequest, RadiusCode.AccountingResponse) => true,
            (RadiusCode.StatusServer, RadiusCode.AccessAccept or RadiusCode.AccountingResponse) => true,
            _ => false,
        };
        if (!belongs)
        {
            throw new RadiusException(RadiusError.UnexpectedCode, $"unexpected {packet.Code.GetName()}");
        }

        var expected = Authenticator.Header(packet, _packet.Authenticator, secret);
        if (!CryptographicOperations.FixedTimeEquals(expected, packet.Authenticator))
        {
            throw ReceivedRequest.WrongAuthenticator();
        }

        // Accounting has none by the RFCs; servers that send one still disagree about the authenticator in it.
        var isAccounting = packet.Code == RadiusCode.AccountingResponse;
        byte[][] authenticators = isAccounting ? [_packet.Authenticator, Authenticator.Zeros] : [_packet.Authenticator];
        var isThere = Authenticator.CheckMessageAuthenticator(packet, authenticators, secret);
        if (!isThere && !isAccounting && policy == MessageAuthenticatorPolicy.Required)
        {
            throw ReceivedRequest.MissingMessageAuthenticator();
        }

        // Our requests have none.
        if (packet.Attributes.Find(AttributeKind.ProxyState) is not null)
        {
            throw new RadiusException(
                RadiusError.UnexpectedProxyState, "the answer has a Proxy-State that the request did not have");
        }

        var attributes = packet.Attributes.Where(attribute => attribute.Kind != AttributeKind.MessageAuthenticator);
        var (plain, values) = Hidden.ShowAll(attributes, secret, _packet.Authenticator);
        return new RadiusResponse(packet.Code) { Attributes = plain, Protected = values };
    }
}

/// <summary>A request that came in and was checked, and what the answer needs.</summary>
public sealed class ReceivedRequest
{
    private readonly RadiusPacket _packet;

    /// <summary>They go back with the answer, in order.</summary>
    private readonly List<RadiusAttribute> _proxyStates;

    private ReceivedRequest(RadiusPacket packet, List<RadiusAttribute> proxyStates, RadiusRequest request)
    {
        _packet = packet;
        _proxyStates = proxyStates;
        Request = request;
    }

    /// <summary>
    /// The request. It always has a <c>CHAP-Challenge</c> when it has a <c>CHAP-Password</c>.
    /// </summary>
    public RadiusRequest Request { get; }

    /// <summary>Checks a packet from a client.</summary>
    /// <exception cref="RadiusException">Drop the packet.</exception>
    public static ReceivedRequest Open(ReadOnlySpan<byte> bytes, Secret secret, MessageAuthenticatorPolicy policy)
    {
        CheckSecret(secret);
        var packet = RadiusPacket.Decode(bytes);
        bool Has(AttributeKind kind) => packet.Attributes.Find(kind) is not null;
        switch (packet.Code)
        {
            case RadiusCode.AccessRequest or RadiusCode.StatusServer:
                var isRequired = policy == MessageAuthenticatorPolicy.Required
                    || packet.Code == RadiusCode.StatusServer
                    || Has(AttributeKind.EapMessage)
                    || Has(AttributeKind.ProxyState);
                if (!Authenticator.CheckMessageAuthenticator(packet, [packet.Authenticator], secret) && isRequired)
                {
                    throw MissingMessageAuthenticator();
                }

                break;
            case RadiusCode.AccountingRequest:
                var expected = Authenticator.Header(packet, Authenticator.Zeros, secret);
                if (!CryptographicOperations.FixedTimeEquals(expected, packet.Authenticator))
                {
                    throw WrongAuthenticator();
                }

                Authenticator.CheckMessageAuthenticator(packet, [Authenticator.Zeros, packet.Authenticator], secret);
                break;
            default:
                throw new RadiusException(RadiusError.UnexpectedCode, $"unexpected {packet.Code.GetName()}");
        }

        var request = new RadiusRequest(packet.Code);
        var proxyStates = new List<RadiusAttribute>();
        foreach (var attribute in packet.Attributes)
        {
            if (attribute.Kind == AttributeKind.UserPassword)
            {
                if (request.Password is not null)
                {
                    throw RadiusException.Malformed("Access-Request", "two passwords");
                }

                request.Password = Hidden.ShowPassword(attribute.Value, secret, packet.Authenticator);
            }
            else if (attribute.Kind == AttributeKind.ProxyState)
            {
                proxyStates.Add(attribute);
            }
            else if (attribute.Kind != AttributeKind.MessageAuthenticator)
            {
                request.Attributes.Add(attribute);
            }
        }

        if (Has(AttributeKind.ChapPassword) && !Has(AttributeKind.ChapChallenge))
        {
            request.Attributes.Add(new RadiusAttribute(AttributeKind.ChapChallenge, packet.Authenticator));
        }

        return new ReceivedRequest(packet, proxyStates, request);
    }

    /// <summary>The packet of the answer. It starts with <c>Message-Authenticator</c>, except in accounting.</summary>
    /// <exception cref="ArgumentException">Something is too long.</exception>
    public byte[] Seal(RadiusResponse response, Secret secret)
    {
        ArgumentNullException.ThrowIfNull(response);
        var isAccounting = response.Code == RadiusCode.AccountingResponse && Request.Code != RadiusCode.StatusServer;
        return Seal(response, secret, hasMessageAuthenticator: !isAccounting);
    }

    /// <summary>As an old server answers, without <c>Message-Authenticator</c>: for tests.</summary>
    internal byte[] SealWithoutMessageAuthenticator(RadiusResponse response, Secret secret) =>
        Seal(response, secret, hasMessageAuthenticator: false);

    internal static void CheckSecret(Secret secret)
    {
        ArgumentNullException.ThrowIfNull(secret);
        if (secret.IsEmpty)
        {
            throw new ArgumentException("the shared secret is empty, and protects nothing", nameof(secret));
        }
    }

    internal static RadiusException WrongAuthenticator() => new(
        RadiusError.WrongAuthenticator, "wrong authenticator: the shared secrets differ, or it is forged");

    internal static RadiusException MissingMessageAuthenticator() => new(
        RadiusError.MissingMessageAuthenticator, "no Message-Authenticator, which is required");

    private byte[] Seal(RadiusResponse response, Secret secret, bool hasMessageAuthenticator)
    {
        CheckSecret(secret);
        var packet = new RadiusPacket
        {
            Code = response.Code,
            Identifier = _packet.Identifier,
            Authenticator = _packet.Authenticator,
            Attributes =
            [
                .. response.Attributes,
                .. Hidden.HideAll(response.Protected, secret, _packet.Authenticator),
                .. _proxyStates,
            ],
        };
        if (hasMessageAuthenticator)
        {
            Authenticator.AddMessageAuthenticator(packet, _packet.Authenticator, secret);
        }

        packet.Authenticator = Authenticator.Header(packet, _packet.Authenticator, secret);
        return packet.Encode();
    }
}
