namespace Devolutions.IronSql.Pdu;

/// <summary>A message or a value cannot be written: it is out of the bounds of the protocol or of its SQL type.</summary>
public sealed class EncodeException : Exception
{
    public EncodeException(string message)
        : base(message)
    {
    }

    internal static EncodeException Field(string context, string field, string reason) =>
        new($"{context}: invalid {field}: {reason}");
}
