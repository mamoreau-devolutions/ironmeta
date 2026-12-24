using System.Globalization;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary><c>xs:dateTime</c>.</summary>
internal static class FeedTime
{
    private static readonly string[] Formats =
    [
        "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFK",
        "yyyy-MM-dd'T'HH:mm:ssK",
    ];

    /// <summary>
    /// A time without a zone is taken for UTC. Null when it is not a time, and for the year 1, with which servers say that
    /// they do not know.
    /// </summary>
    public static DateTimeOffset? Parse(string? text) =>
        DateTimeOffset.TryParseExact(
            text?.Trim(),
            Formats,
            CultureInfo.InvariantCulture,
            DateTimeStyles.AssumeUniversal | DateTimeStyles.AdjustToUniversal,
            out var time) && time.Year > 1
            ? time
            : null;

    /// <summary>In UTC, with the seven digits of Windows.</summary>
    public static string Format(DateTimeOffset time) =>
        time.UtcDateTime.ToString("yyyy-MM-dd'T'HH:mm:ss.fffffff'Z'", CultureInfo.InvariantCulture);
}
