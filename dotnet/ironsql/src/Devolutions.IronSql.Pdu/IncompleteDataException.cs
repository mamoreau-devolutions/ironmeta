using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>
/// The input ends in the middle of a message. A streaming decoder retries from the same position with more data; anywhere
/// else it is a format error like any other.
/// </summary>
public sealed class IncompleteDataException : WireFormatException
{
    public IncompleteDataException(string message)
        : base(message)
    {
    }
}
