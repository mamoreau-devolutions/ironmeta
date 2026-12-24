using System.Security.Cryptography;

namespace Devolutions.IronRadius.Pdu;

/// <summary>How a request proves who the user is.</summary>
public enum RadiusMethod
{
    None,
    Password,
    Chap,

    /// <summary>MS-CHAP, version 1 or 2.</summary>
    MsChap,
    Eap,
}

/// <summary>How the user proves who they are.</summary>
public sealed class RadiusCredential
{
    private readonly Secret? _password;
    private readonly byte[] _eap = [];
    private readonly RadiusMethod _method;

    private RadiusCredential(RadiusMethod method, Secret? password, byte[]? eap = null)
    {
        _method = method;
        _password = password;
        _eap = eap ?? [];
    }

    /// <summary>
    /// Nothing but the name, as when a server sends a code to the user's phone first.
    /// </summary>
    public static RadiusCredential None { get; } = new(RadiusMethod.None, null);

    /// <summary>
    /// PAP: the password itself, or a one-time code, hidden with the shared secret. Outside of TLS its protection is as good as
    /// that secret. The answer to a challenge goes this way.
    /// </summary>
    public static RadiusCredential Password(Secret password) => new(RadiusMethod.Password, Check(password));

    /// <summary>CHAP: a hash of the password, for which the server must know the password itself.</summary>
    public static RadiusCredential Chap(Secret password) => new(RadiusMethod.Chap, Check(password));

    /// <summary>
    /// MS-CHAPv2: the password as Windows has it, and the server proves that it knows it too.
    /// </summary>
    public static RadiusCredential MsChap2(Secret password) => new(RadiusMethod.MsChap, Check(password));

    /// <summary>A message of EAP, passed through as it is.</summary>
    public static RadiusCredential Eap(ReadOnlyMemory<byte> message) => new(RadiusMethod.Eap, null, message.ToArray());

    /// <summary>
    /// Adds the proof to the request, with new random numbers.
    /// </summary>
    /// <returns>What <c>MS-CHAP2-Success</c> must be when the server accepts; null for the other methods.</returns>
    internal string? AddTo(RadiusRequest request, string user)
    {
        switch (_method)
        {
            case RadiusMethod.Password:
                request.Password = _password;
                return null;
            case RadiusMethod.Chap:
                var random = RandomNumberGenerator.GetBytes(17);
                request.Attributes.AddRange(Pdu.Chap.Respond(_password!, random[0], random.AsSpan(1)));
                return null;
            case RadiusMethod.MsChap:
                random = RandomNumberGenerator.GetBytes(33);
                var (attributes, expected) = MsChap.Respond(
                    user, _password!, random[0], random.AsSpan(1, 16), random.AsSpan(17));
                request.Attributes.AddRange(attributes);
                return expected;
            case RadiusMethod.Eap:
                request.Attributes.AddRange(RadiusAttributes.SplitEap(_eap));
                return null;
            default:
                return null;
        }
    }

    /// <summary>For an <c>Access-Accept</c>, with what <see cref="AddTo"/> gave.</summary>
    internal static void CheckAccept(RadiusResponse response, string? expected)
    {
        if (expected is null)
        {
            return;
        }

        var reason = MsChap.CheckSuccess(response.Attributes, expected) switch
        {
            true => null,
            false => "its MS-CHAP2-Success is wrong",
            null => "there is no MS-CHAP2-Success",
        };
        if (reason is not null)
        {
            throw new RadiusException(
                RadiusError.ServerNotAuthenticated, $"the server did not prove that it knows the password: {reason}");
        }
    }

    private static Secret Check(Secret password)
    {
        ArgumentNullException.ThrowIfNull(password);
        return password;
    }
}
