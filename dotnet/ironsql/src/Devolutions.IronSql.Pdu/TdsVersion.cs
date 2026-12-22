namespace Devolutions.IronSql.Pdu;

/// <summary>A TDS protocol version, as LOGIN7 and LOGINACK carry it.</summary>
public readonly record struct TdsVersion(uint Value)
{
    public static readonly TdsVersion V7_0 = new(0x7000_0000);
    public static readonly TdsVersion V7_1 = new(0x7100_0000);
    public static readonly TdsVersion V7_1Rev1 = new(0x7100_0001);
    public static readonly TdsVersion V7_2 = new(0x7209_0002);
    public static readonly TdsVersion V7_3A = new(0x730A_0003);
    public static readonly TdsVersion V7_3B = new(0x730B_0003);
    public static readonly TdsVersion V7_4 = new(0x7400_0004);

    /// <summary>TDS 8.0 is identified by ALPN; servers ignore the value in LOGIN7.</summary>
    public static readonly TdsVersion V8_0 = new(0x0800_0000);

    /// <summary>The ALPN protocol identifier of TDS 8.0 ([MS-TDS] 1.7).</summary>
    public static ReadOnlySpan<byte> Tds8Alpn => "tds/8.0"u8;

    /// <summary>The major protocol revision (0x70 to 0x74).</summary>
    public byte Major => (byte)(Value >> 24);

    /// <summary>TDS 7.2 or later: 64-bit row counts, 32-bit user types, PLP values.</summary>
    public bool Is72OrLater => this == V8_0 || Major >= 0x72;

    /// <summary>TDS 7.3 or later: date and time types, NBCROW.</summary>
    public bool Is73OrLater => this == V8_0 || Major >= 0x73;

    /// <summary>TDS 7.4 or later: feature extensions.</summary>
    public bool Is74OrLater => this == V8_0 || Major >= 0x74;

    public override string ToString() => Value switch
    {
        0x7000_0000 => "7.0",
        0x7100_0000 or 0x7100_0001 => "7.1",
        0x7209_0002 => "7.2",
        0x730A_0003 => "7.3A",
        0x730B_0003 => "7.3B",
        0x7400_0004 => "7.4",
        0x0800_0000 => "8.0",
        _ => $"0x{Value:X8}",
    };
}
