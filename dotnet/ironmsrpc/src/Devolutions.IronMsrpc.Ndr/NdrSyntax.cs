namespace Devolutions.IronMsrpc.Ndr;

/// <summary>The transfer syntaxes this library implements.</summary>
public enum NdrSyntax
{
    /// <summary>NDR 2.0 (C706 chapter 14), 32-bit counts and pointers.</summary>
    Ndr20,

    /// <summary>NDR64 (MS-RPCE 2.2.5): 64-bit counts and pointers, 32-bit enums, padded structures.</summary>
    Ndr64,
}

/// <summary>What differs between the transfer syntaxes, and how a presentation context names them.</summary>
public static class NdrSyntaxExtensions
{
    /// <summary>UUID of the NDR 2.0 transfer syntax (version 2).</summary>
    public static readonly Guid Ndr20Uuid = new("8a885d04-1ceb-11c9-9fe8-08002b104860");

    /// <summary>Version of the NDR 2.0 transfer syntax.</summary>
    public const uint Ndr20Version = 2;

    /// <summary>UUID of the NDR64 transfer syntax (version 1).</summary>
    public static readonly Guid Ndr64Uuid = new("71710533-beba-4937-8319-b5dbef9ccc36");

    /// <summary>Version of the NDR64 transfer syntax.</summary>
    public const uint Ndr64Version = 1;

    /// <summary>Size and alignment of a pointer, and of array counts and offsets.</summary>
    public static int PointerSize(this NdrSyntax syntax) => syntax == NdrSyntax.Ndr64 ? 8 : 4;

    /// <summary>Size and alignment of an enumerated value.</summary>
    public static int EnumSize(this NdrSyntax syntax) => syntax == NdrSyntax.Ndr64 ? 4 : 2;

    /// <summary>The transfer syntax a presentation context names, or null when it is another one.</summary>
    public static NdrSyntax? FromId(Guid uuid, uint version) =>
        uuid == Ndr20Uuid && version == Ndr20Version ? NdrSyntax.Ndr20
        : uuid == Ndr64Uuid && version == Ndr64Version ? NdrSyntax.Ndr64
        : null;
}
