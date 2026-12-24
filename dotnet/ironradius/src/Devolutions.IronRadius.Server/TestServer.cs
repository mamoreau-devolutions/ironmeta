using System.Security.Cryptography;
using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius.Server;

/// <summary>A question after the password, as MFA servers ask it.</summary>
/// <param name="Message">The <c>Reply-Message</c>.</param>
/// <param name="Answer">The right one.</param>
public sealed record TestQuestion(string Message, Secret Answer);

/// <summary>A user of a <see cref="TestServer"/>.</summary>
public sealed record TestUser(string Name, Secret Password)
{
    /// <summary>Asked one after the other.</summary>
    public IReadOnlyList<TestQuestion> Questions { get; init; } = [];

    /// <summary>What <c>Access-Accept</c> has.</summary>
    public IReadOnlyList<RadiusAttribute> Attributes { get; init; } = [];

    public IReadOnlyList<ProtectedValue> Protected { get; init; } = [];
}

/// <summary>
/// The handler of a RADIUS server in memory, for a <see cref="RadiusListener"/>, to test clients and proxies. It knows its users
/// by PAP, CHAP and MS-CHAPv2, asks its questions, and keeps what it was told.
/// </summary>
public sealed class TestServer(params IEnumerable<TestUser> users) : IRadiusHandler
{
    /// <summary>Logins that wait for an answer: more are not kept.</summary>
    private const int MaxLogins = 1000;

    private readonly Dictionary<string, TestUser> _users = users.ToDictionary(user => user.Name);

    /// <summary>By <c>State</c>, the user and the number of the question.</summary>
    private readonly Dictionary<RadiusAttribute, (TestUser User, int Question)> _logins = [];

    private readonly List<RadiusRequest> _requests = [];
    private int _ignored;

    /// <summary>How long it takes for each answer.</summary>
    public TimeSpan Delay { get; init; }

    /// <summary>The requests so far, those that got no answer too. A repeated packet is there once.</summary>
    public IReadOnlyList<RadiusRequest> Requests
    {
        get
        {
            lock (_requests)
            {
                return [.. _requests];
            }
        }
    }

    /// <summary>Does not answer the next requests.</summary>
    public void IgnoreNext(int count)
    {
        lock (_requests)
        {
            _ignored = count;
        }
    }

    public async Task<RadiusResponse?> HandleAsync(
        RadiusPeer peer,
        RadiusRequest request,
        CancellationToken cancellationToken)
    {
        lock (_requests)
        {
            _requests.Add(request);
            if (_ignored > 0)
            {
                _ignored--;
                return null;
            }
        }

        await Task.Delay(Delay, cancellationToken).ConfigureAwait(false);
        return request.Code == RadiusCode.AccountingRequest
            ? new RadiusResponse(RadiusCode.AccountingResponse)
            : LogIn(request);
    }

    private RadiusResponse LogIn(RadiusRequest request)
    {
        var name = request.Attributes.Text(AttributeKind.UserName) ?? "";
        if (!_users.TryGetValue(name, out var user))
        {
            return new RadiusResponse(RadiusCode.AccessReject);
        }

        var accept = new RadiusResponse(RadiusCode.AccessAccept);
        var next = 0;
        if (request.Attributes.Find(AttributeKind.State) is { } state)
        {
            // Each State counts once.
            (TestUser User, int Question) login;
            lock (_logins)
            {
                _logins.Remove(state, out login);
            }

            if (login.User != user || !user.Questions[login.Question].Answer.Equals(request.Password))
            {
                return new RadiusResponse(RadiusCode.AccessReject);
            }

            next = login.Question + 1;
        }
        else
        {
            var isRight = MsChap.Verify(request.Attributes, name, user.Password, out var success)
                ?? Chap.Verify(request.Attributes, user.Password)
                ?? user.Password.Equals(request.Password);
            if (!isRight)
            {
                const byte MsChapError = 2;
                var reject = new RadiusResponse(RadiusCode.AccessReject);
                reject.Attributes.Add(RadiusAttribute.ForVendor(
                    RadiusAttribute.Microsoft, MsChapError, "\u0001E=691 R=0 C=00000000000000000000000000000000 V=3"u8));
                return reject;
            }

            if (success is not null)
            {
                accept.Attributes.Add(success);
            }
        }

        if (next >= user.Questions.Count)
        {
            accept.Attributes.AddRange(user.Attributes);
            accept.Protected.AddRange(user.Protected);
            return accept;
        }

        var asked = new RadiusAttribute(AttributeKind.State, RandomNumberGenerator.GetBytes(16));
        lock (_logins)
        {
            if (_logins.Count >= MaxLogins)
            {
                _logins.Clear();
            }

            _logins.Add(asked, (user, next));
        }

        var challenge = new RadiusResponse(RadiusCode.AccessChallenge);
        challenge.Attributes.Add(new RadiusAttribute(AttributeKind.ReplyMessage, user.Questions[next].Message));
        challenge.Attributes.Add(asked);
        return challenge;
    }
}
