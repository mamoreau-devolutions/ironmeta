namespace Devolutions.IronWmi.Wmio;

/// <summary>
/// The bound on what one object decodes to: heap references can share a string or an embedded object, at every level
/// of nesting, so that a few kilobytes would otherwise decode to gigabytes.
/// </summary>
public static class Budget
{
    /// <summary>
    /// The octets of strings and embedded objects decoded, in all, for one object (a shared string or embedded object
    /// counts each time it is referenced).
    /// </summary>
    public const int MaxDecodedBytes = 64 * 1024 * 1024;
}

/// <summary>
/// What is left of <see cref="Budget.MaxDecodedBytes"/> for the object being decoded. Each public decoder creates one
/// and passes it down, so the outermost decoding always starts full.
/// </summary>
internal sealed class DecodeBudget
{
    private long _left = Budget.MaxDecodedBytes;

    /// <summary>Counts <paramref name="octets"/> decoded against the budget of the current object.</summary>
    public void Spend(string context, long octets)
    {
        if (_left < octets)
        {
            throw DecodeException.Unsupported(
                context,
                $"an object decoding to more than {Budget.MaxDecodedBytes} octets of strings and embedded objects");
        }

        _left -= octets;
    }
}
