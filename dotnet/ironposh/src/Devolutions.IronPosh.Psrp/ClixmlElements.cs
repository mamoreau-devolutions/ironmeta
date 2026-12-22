namespace Devolutions.IronPosh.Psrp;

/// <summary>The element names of CLIXML.</summary>
internal static class ClixmlElements
{
    public static string Name(PsPrimitiveKind kind) => kind switch
    {
        PsPrimitiveKind.Null => "Nil",
        PsPrimitiveKind.String => "S",
        PsPrimitiveKind.Char => "C",
        PsPrimitiveKind.Boolean => "B",
        PsPrimitiveKind.DateTime => "DT",
        PsPrimitiveKind.TimeSpan => "TS",
        PsPrimitiveKind.Byte => "By",
        PsPrimitiveKind.SByte => "SB",
        PsPrimitiveKind.UInt16 => "U16",
        PsPrimitiveKind.Int16 => "I16",
        PsPrimitiveKind.UInt32 => "U32",
        PsPrimitiveKind.Int32 => "I32",
        PsPrimitiveKind.UInt64 => "U64",
        PsPrimitiveKind.Int64 => "I64",
        PsPrimitiveKind.Single => "Sg",
        PsPrimitiveKind.Double => "Db",
        PsPrimitiveKind.Decimal => "D",
        PsPrimitiveKind.Bytes => "BA",
        PsPrimitiveKind.Guid => "G",
        PsPrimitiveKind.Uri => "URI",
        PsPrimitiveKind.Version => "Version",
        PsPrimitiveKind.Xml => "XD",
        PsPrimitiveKind.ScriptBlock => "SBK",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    public static PsPrimitiveKind? Primitive(string name) => name switch
    {
        "Nil" => PsPrimitiveKind.Null,
        "S" => PsPrimitiveKind.String,
        "C" => PsPrimitiveKind.Char,
        "B" => PsPrimitiveKind.Boolean,
        "DT" => PsPrimitiveKind.DateTime,
        "TS" => PsPrimitiveKind.TimeSpan,
        "By" => PsPrimitiveKind.Byte,
        "SB" => PsPrimitiveKind.SByte,
        "U16" => PsPrimitiveKind.UInt16,
        "I16" => PsPrimitiveKind.Int16,
        "U32" => PsPrimitiveKind.UInt32,
        "I32" => PsPrimitiveKind.Int32,
        "U64" => PsPrimitiveKind.UInt64,
        "I64" => PsPrimitiveKind.Int64,
        "Sg" => PsPrimitiveKind.Single,
        "Db" => PsPrimitiveKind.Double,
        "D" => PsPrimitiveKind.Decimal,
        "BA" => PsPrimitiveKind.Bytes,
        "G" => PsPrimitiveKind.Guid,
        "URI" => PsPrimitiveKind.Uri,
        "Version" => PsPrimitiveKind.Version,
        "XD" => PsPrimitiveKind.Xml,
        "SBK" => PsPrimitiveKind.ScriptBlock,
        _ => null,
    };

    public static string Name(PsCollectionKind kind) => kind switch
    {
        PsCollectionKind.List => "LST",
        PsCollectionKind.Stack => "STK",
        PsCollectionKind.Queue => "QUE",
        PsCollectionKind.Enumerable => "IE",
        _ => throw new ArgumentOutOfRangeException(nameof(kind)),
    };

    public static PsCollectionKind? Collection(string name) => name switch
    {
        "LST" => PsCollectionKind.List,
        "STK" => PsCollectionKind.Stack,
        "QUE" => PsCollectionKind.Queue,
        "IE" => PsCollectionKind.Enumerable,
        _ => null,
    };
}
