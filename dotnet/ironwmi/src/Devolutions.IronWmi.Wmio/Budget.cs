namespace Devolutions.IronWmi.Wmio;

/// <summary>
/// The bound on what one object decodes to: heap references can share a string, an array, a set of qualifiers or an embedded
/// object, at every level of nesting, so that a few kilobytes would otherwise decode to gigabytes.
/// </summary>
public static class Budget
{
    /// <summary>
    /// The octets of strings, arrays, qualifiers and embedded objects decoded, in all, for one object (a shared one counts each
    /// time it is referenced). An item of an array counts for 4 octets at least.
    /// </summary>
    public const int MaxDecodedBytes = 64 * 1024 * 1024;
}

/// <summary>
/// What is left of <see cref="Budget.MaxDecodedBytes"/> for the object being decoded. Each public decoder creates one
/// and passes it down, so the outermost decoding always starts full.
/// </summary>
internal sealed class DecodeBudget
{
    private readonly DecodeBudget? _page;
    private long _left;

    /// <param name="page">That of the message the object is in, if any: what the object spends counts there too.</param>
    public DecodeBudget(DecodeBudget? page = null)
    {
        _page = page;
        _left = Budget.MaxDecodedBytes;
    }

    private DecodeBudget(long left) => _left = left;

    /// <summary>What was spent so far.</summary>
    public long Spent { get; private set; }

    /// <summary>
    /// For all the objects of a message of <paramref name="length"/> octets. Objects that share nothing decode to a few times
    /// their length, however many there are.
    /// </summary>
    public static DecodeBudget ForPage(long length) => new(Budget.MaxDecodedBytes + (8 * length));

    /// <summary>Counts <paramref name="octets"/> decoded against the budget of the current object.</summary>
    public void Spend(string context, long octets)
    {
        if (_left < octets)
        {
            throw DecodeException.Unsupported(
                context,
                "objects decoding to too many octets of strings, arrays, qualifiers and embedded objects");
        }

        _page?.Spend(context, octets);
        _left -= octets;
        Spent += octets;
    }
}
