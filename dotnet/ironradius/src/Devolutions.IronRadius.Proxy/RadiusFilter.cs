using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius.Proxy;

/// <summary>What to do with a request.</summary>
public enum RadiusVerdict
{
    Forward,

    /// <summary>Refuse the login. Accounting has no refusal: it is dropped.</summary>
    Reject,

    /// <summary>No answer.</summary>
    Drop,
}

/// <summary>
/// Sees everything that goes through a <see cref="RadiusProxy"/>, and may change it: also the password, which is readable here.
/// </summary>
/// <remarks>
/// The name of the user counts in the hashes of MS-CHAPv2, and the password in those of CHAP and MS-CHAPv2: a request that uses
/// one of them cannot get another.
/// </remarks>
public interface IRadiusFilter
{
    /// <summary>With <see cref="RadiusVerdict.Reject"/>, there may be a message for the user.</summary>
    (RadiusVerdict Verdict, string? Message) OnRequest(RadiusPeer peer, RadiusRequest request) =>
        (RadiusVerdict.Forward, null);

    /// <summary><paramref name="request"/> is as it was sent on.</summary>
    void OnResponse(RadiusPeer peer, RadiusRequest request, RadiusResponse response)
    {
    }
}

/// <summary>A filter with rules. The default forwards everything.</summary>
public sealed record RadiusPolicy : IRadiusFilter
{
    /// <summary>Only these users, in any case, written as they log in.</summary>
    public IReadOnlyCollection<string>? Users { get; init; }

    /// <summary>
    /// Only these ways to log in. <see cref="RadiusMethod.None"/> and <see cref="RadiusMethod.Password"/> are what answers a
    /// challenge.
    /// </summary>
    public IReadOnlyCollection<RadiusMethod>? Methods { get; init; }

    /// <summary>Drop accounting.</summary>
    public bool RefuseAccounting { get; init; }

    /// <summary>What the server does not get to see.</summary>
    public IReadOnlyCollection<AttributeKind> RemoveFromRequests { get; init; } = [];

    /// <summary>What the client does not get to see.</summary>
    public IReadOnlyCollection<AttributeKind> RemoveFromResponses { get; init; } = [];

    public (RadiusVerdict Verdict, string? Message) OnRequest(RadiusPeer peer, RadiusRequest request)
    {
        ArgumentNullException.ThrowIfNull(request);
        if (request.Code == RadiusCode.AccountingRequest && RefuseAccounting)
        {
            return (RadiusVerdict.Drop, null);
        }

        if (request.Code == RadiusCode.AccessRequest)
        {
            var user = request.Attributes.Text(AttributeKind.UserName) ?? "";
            var isAllowed = Users?.Contains(user, StringComparer.OrdinalIgnoreCase) != false
                && Methods?.Contains(request.Method) != false;
            if (!isAllowed)
            {
                return (RadiusVerdict.Reject, null);
            }
        }

        request.Attributes.RemoveAll(attribute => RemoveFromRequests.Contains(attribute.Kind));
        return (RadiusVerdict.Forward, null);
    }

    public void OnResponse(RadiusPeer peer, RadiusRequest request, RadiusResponse response)
    {
        ArgumentNullException.ThrowIfNull(response);
        response.Attributes.RemoveAll(attribute => RemoveFromResponses.Contains(attribute.Kind));
    }
}
