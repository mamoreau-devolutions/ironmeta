using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Security;
using System.Text;

namespace Devolutions.IronWmi.Events;

/// <summary>
/// The last event that was read of each channel of a query. Its text (<see cref="ToString"/>, <see cref="Parse"/>) is for the
/// caller to store. It belongs to the server and the query that it comes from.
/// </summary>
public sealed class EventBookmark : IEquatable<EventBookmark>
{
    private const string Version = "1";

    internal EventBookmark(IReadOnlyList<EventPosition> positions) => Positions = positions;

    /// <summary>Those of the channels; that of the last event is the first.</summary>
    internal IReadOnlyList<EventPosition> Positions { get; }

    /// <summary>Reads what <see cref="ToString"/> gave.</summary>
    /// <exception cref="FormatException">It is not the text of a bookmark.</exception>
    public static EventBookmark Parse(string text) =>
        TryParse(text, out var bookmark) ? bookmark : throw new FormatException("not the text of a bookmark");

    /// <inheritdoc cref="Parse"/>
    public static bool TryParse([NotNullWhen(true)] string? text, [NotNullWhen(true)] out EventBookmark? bookmark)
    {
        bookmark = null;
        var parts = text?.Split('|') ?? [];
        if (parts.Length % 3 != 1 || parts[0] != Version)
        {
            return false;
        }

        var positions = new List<EventPosition>();
        for (var i = 1; i < parts.Length; i += 3)
        {
            if (!ulong.TryParse(parts[i + 1], NumberStyles.None, CultureInfo.InvariantCulture, out var record))
            {
                return false;
            }

            positions.Add(new EventPosition(parts[i], record, parts[i + 2]));
        }

        bookmark = new EventBookmark(positions);
        return true;
    }

    /// <inheritdoc />
    public override string ToString()
    {
        // No name of a channel has a '|'.
        var text = new StringBuilder(Version);
        foreach (var position in Positions)
        {
            text.Append(CultureInfo.InvariantCulture, $"|{position.Channel}|{position.Record}|{position.Time}");
        }

        return text.ToString();
    }

    /// <inheritdoc />
    public bool Equals(EventBookmark? other) => other is not null && Positions.SequenceEqual(other.Positions);

    /// <inheritdoc />
    public override bool Equals(object? obj) => Equals(obj as EventBookmark);

    /// <inheritdoc />
    public override int GetHashCode() => Positions.Count == 0 ? 0 : Positions[0].GetHashCode();

    /// <summary>The bookmark after an event.</summary>
    internal EventBookmark After(EventPosition position) =>
        new([position, .. Positions.Where(p => p.Channel != position.Channel)]);

    /// <summary>The <c>BookmarkList</c> of [MS-EVEN6] 2.2.14, or null when there is nothing to say.</summary>
    internal string? ToXml()
    {
        if (Positions.Count == 0)
        {
            return null;
        }

        var xml = new StringBuilder("<BookmarkList>");
        var current = " IsCurrent='true'";
        foreach (var position in Positions)
        {
            var channel = SecurityElement.Escape(position.Channel);
            xml.Append(CultureInfo.InvariantCulture, $"<Bookmark Channel='{channel}' RecordId='{position.Record}'{current}/>");
            current = "";
        }

        return xml.Append("</BookmarkList>").ToString();
    }
}

/// <param name="Channel">The channel.</param>
/// <param name="Record">The number of the event; 0 is before the oldest one.</param>
/// <param name="Time">
/// The time of that event, as the server writes it: a log that starts its numbers again has another event there. Empty when it is
/// not known.
/// </param>
internal sealed record EventPosition(string Channel, ulong Record, string Time);
