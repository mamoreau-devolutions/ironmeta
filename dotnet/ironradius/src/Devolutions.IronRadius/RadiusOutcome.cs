using Devolutions.IronRadius.Pdu;

namespace Devolutions.IronRadius;

/// <summary>What a server said to a login: one of the types in it.</summary>
public abstract record RadiusOutcome
{
    private RadiusOutcome(RadiusResponse response) => Response = response;

    public RadiusResponse Response { get; }

    public sealed record Accepted : RadiusOutcome
    {
        internal Accepted(RadiusResponse response)
            : base(response)
        {
        }
    }

    public sealed record Rejected : RadiusOutcome
    {
        internal Rejected(RadiusResponse response)
            : base(response)
        {
        }
    }

    /// <summary>
    /// The server wants more, such as a one-time code: its <see cref="RadiusResponse.ReplyMessage"/> is the question for the
    /// user. See <see cref="RadiusClient.AnswerAsync"/>.
    /// </summary>
    public sealed record Challenged : RadiusOutcome
    {
        internal Challenged(
            RadiusResponse response,
            string user,
            IReadOnlyList<RadiusAttribute> attributes,
            int server)
            : base(response)
        {
            User = user;
            Attributes = attributes;
            Server = server;
        }

        internal string User { get; }

        internal IReadOnlyList<RadiusAttribute> Attributes { get; }

        /// <summary>Only the server that asked knows its <c>State</c>.</summary>
        internal int Server { get; }
    }
}
