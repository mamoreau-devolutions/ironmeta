using System.Buffers.Binary;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

/// <summary>Whether equal plaintexts give equal ciphertexts (Always Encrypted).</summary>
public enum ColumnEncryptionType : byte
{
    /// <summary>They do: equality lookups, joins and indexes work.</summary>
    Deterministic = 1,
    Randomized = 2,
}

/// <summary>A column encryption key, encrypted with one column master key (<c>EncryptionKeyValue</c>).</summary>
/// <param name="KeyStoreName">The provider: <c>MSSQL_CERTIFICATE_STORE</c>, <c>AZURE_KEY_VAULT</c>...</param>
/// <param name="KeyPath">The master key in that store, such as <c>CurrentUser/My/thumbprint</c>.</param>
/// <param name="Algorithm">How the key is encrypted: <c>RSA_OAEP</c>.</param>
public sealed record EncryptionKeyValue(byte[] EncryptedKey, string KeyStoreName, string KeyPath, string Algorithm);

/// <summary>A column encryption key and its encrypted values (<c>EK_INFO</c>).</summary>
public sealed record EncryptionKeyInfo(
    uint DatabaseId,
    uint CekId,
    uint CekVersion,
    ulong CekMetadataVersion,
    EncryptionKeyValue[] Values)
{
    private const string Name = "EK_INFO";

    /// <summary>Reads a <c>CekTable</c>.</summary>
    public static EncryptionKeyInfo[] DecodeTable(ref TdsReader reader)
    {
        var keys = new EncryptionKeyInfo[reader.ReadUInt16()];
        for (var i = 0; i < keys.Length; i++)
        {
            keys[i] = Decode(ref reader);
        }

        return keys;
    }

    /// <summary>Writes a <c>CekTable</c>.</summary>
    public static void EncodeTable(WireWriter writer, IReadOnlyList<EncryptionKeyInfo> keys)
    {
        writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(keys.Count, Name, "EkValueCount"));
        foreach (var key in keys)
        {
            key.Encode(writer);
        }
    }

    private static EncryptionKeyInfo Decode(ref TdsReader reader)
    {
        var databaseId = reader.ReadUInt32();
        var id = reader.ReadUInt32();
        var version = reader.ReadUInt32();
        var metadataVersion = reader.ReadUInt64();
        var values = new EncryptionKeyValue[reader.ReadByte()];
        for (var i = 0; i < values.Length; i++)
        {
            values[i] = new EncryptionKeyValue(
                reader.ReadUsVarByte().ToArray(),
                reader.ReadBVarChar(),
                reader.ReadUsVarChar(),
                reader.ReadBVarChar());
        }

        return new EncryptionKeyInfo(databaseId, id, version, metadataVersion, values);
    }

    private void Encode(WireWriter writer)
    {
        writer.WriteUInt32LittleEndian(DatabaseId);
        writer.WriteUInt32LittleEndian(CekId);
        writer.WriteUInt32LittleEndian(CekVersion);
        writer.WriteUInt64LittleEndian(CekMetadataVersion);
        if (Values.Length > byte.MaxValue)
        {
            throw EncodeException.Field(Name, "Count", "too many key values");
        }

        writer.WriteByte((byte)Values.Length);
        foreach (var value in Values)
        {
            writer.WriteUsVarByte(value.EncryptedKey, Name);
            writer.WriteBVarChar(value.KeyStoreName, Name);
            writer.WriteUsVarChar(value.KeyPath, Name);
            writer.WriteBVarChar(value.Algorithm, Name);
        }
    }
}

/// <summary>The algorithm of an encrypted column, output parameter or parameter.</summary>
/// <param name="Id">0 for a custom algorithm, whose <paramref name="Name"/> is then set.</param>
public sealed record CipherAlgorithm(byte Id, ColumnEncryptionType EncryptionType, string? Name = null)
{
    /// <summary>AEAD_AES_256_CBC_HMAC_SHA256, the algorithm of SQL Server.</summary>
    public const byte AeadAes256CbcHmacSha256 = 2;

    internal static CipherAlgorithm Decode(ref TdsReader reader)
    {
        var id = reader.ReadByte();
        var name = id == 0 ? reader.ReadBVarChar() : null;
        return new CipherAlgorithm(id, (ColumnEncryptionType)reader.ReadByte(), name);
    }

    internal void Encode(WireWriter writer)
    {
        writer.WriteByte(Id);
        if (Id == 0)
        {
            writer.WriteBVarChar(Name ?? "", nameof(CipherAlgorithm));
        }

        writer.WriteByte((byte)EncryptionType);
    }
}

/// <summary>How a column or an output parameter is encrypted (<c>CryptoMetaData</c>).</summary>
/// <param name="BaseType">The type of the plaintext.</param>
/// <param name="Ordinal">The index of the key in the key table, for columns.</param>
/// <param name="Key">The key, for columns.</param>
public sealed record CryptoMetadata(
    TypeInfo BaseType,
    CipherAlgorithm Algorithm,
    byte NormalizationVersion,
    uint UserType = 0,
    ushort Ordinal = 0,
    EncryptionKeyInfo? Key = null)
{
    /// <summary>
    /// Reads the metadata of a column, whose key is in <paramref name="keys"/>; or of an output parameter, which names no
    /// key, when that is null.
    /// </summary>
    public static CryptoMetadata Decode(ref TdsReader reader, EncryptionKeyInfo[]? keys)
    {
        var ordinal = keys is null ? (ushort)0 : reader.ReadUInt16();
        if (keys is not null && ordinal >= keys.Length)
        {
            throw new WireFormatException($"CryptoMetaData: no key {ordinal} in the key table");
        }

        var userType = reader.ReadUInt32();
        var baseType = TypeInfo.Decode(ref reader);
        var algorithm = CipherAlgorithm.Decode(ref reader);
        return new CryptoMetadata(baseType, algorithm, reader.ReadByte(), userType, ordinal, keys?[ordinal]);
    }

    public void Encode(WireWriter writer, bool withOrdinal)
    {
        if (withOrdinal)
        {
            writer.WriteUInt16LittleEndian(Ordinal);
        }

        writer.WriteUInt32LittleEndian(UserType);
        BaseType.Encode(writer);
        Algorithm.Encode(writer);
        writer.WriteByte(NormalizationVersion);
    }
}

/// <summary>How an RPC parameter is encrypted (<c>ParamCipherInfo</c>).</summary>
/// <param name="BaseType">The type of the plaintext.</param>
public sealed record ParamCipherInfo(
    TypeInfo BaseType,
    CipherAlgorithm Algorithm,
    uint DatabaseId,
    uint CekId,
    uint CekVersion,
    ulong CekMetadataVersion,
    byte NormalizationVersion)
{
    /// <summary>The type an encrypted value travels as: <c>varbinary(max)</c>.</summary>
    public static readonly TypeInfo CiphertextType = new(DataType.BigVarBinary, TypeLength.Plp);

    public static ParamCipherInfo Decode(ref TdsReader reader) => new(
        TypeInfo.DecodeParameter(ref reader),
        CipherAlgorithm.Decode(ref reader),
        reader.ReadUInt32(),
        reader.ReadUInt32(),
        reader.ReadUInt32(),
        reader.ReadUInt64(),
        reader.ReadByte());

    public void Encode(WireWriter writer)
    {
        BaseType.Encode(writer);
        Algorithm.Encode(writer);
        writer.WriteUInt32LittleEndian(DatabaseId);
        writer.WriteUInt32LittleEndian(CekId);
        writer.WriteUInt32LittleEndian(CekVersion);
        writer.WriteUInt64LittleEndian(CekMetadataVersion);
        writer.WriteByte(NormalizationVersion);
    }
}

/// <summary>
/// The form values have when they are encrypted (normalization version 1, as in the drivers of SQL Server): integers and
/// bits on 8 bytes, money on 8, decimals on 17, times in units of 100 ns, strings and binaries as they are, without the
/// padding of fixed-length types.
/// </summary>
public static class ValueNormalization
{
    /// <summary>The version this class implements.</summary>
    public const byte Version = 1;

    public static byte[] Normalize(SqlValue value, TypeInfo baseType)
    {
        var type = baseType.Type switch
        {
            DataType.Char => DataType.VarChar,
            DataType.BigChar => DataType.BigVarChar,
            DataType.NChar => DataType.NVarChar,
            DataType.Binary => DataType.VarBinary,
            DataType.BigBinary => DataType.BigVarBinary,
            var other => other,
        };
        var raw = ValueEncoder.EncodeRaw(baseType with { Type = type }, value);

        // The server only sees the ciphertext: nobody checks this after us.
        if (baseType.Length.Kind == LengthKind.UShort && raw.Length > baseType.Length.Value)
        {
            throw EncodeException.Field(nameof(ValueNormalization), "value", $"too long for {baseType.SqlTypeName()}");
        }

        if (type is DataType.Flt4 or DataType.Flt8 or DataType.FltN && !IsFinite(raw))
        {
            throw EncodeException.Field(nameof(ValueNormalization), "value", $"out of the range of {baseType.SqlTypeName()}");
        }

        switch (type)
        {
            case DataType.Bit or DataType.BitN or DataType.Int1:
                return Int64Bytes(raw[0]);
            case DataType.Int2 or DataType.Int4 or DataType.Int8 or DataType.IntN:
                return raw.Length switch
                {
                    1 => Int64Bytes(raw[0]),
                    2 => Int64Bytes(BinaryPrimitives.ReadInt16LittleEndian(raw)),
                    4 => Int64Bytes(BinaryPrimitives.ReadInt32LittleEndian(raw)),
                    _ => raw,
                };
            case DataType.Money or DataType.Money4 or DataType.MoneyN when raw.Length == 4:
                var money = new byte[8];
                long amount = BinaryPrimitives.ReadInt32LittleEndian(raw);
                BinaryPrimitives.WriteInt32LittleEndian(money, (int)(amount >> 32));
                BinaryPrimitives.WriteInt32LittleEndian(money.AsSpan(4), (int)amount);
                return money;
            case DataType.Decimal or DataType.Numeric or DataType.DecimalN or DataType.NumericN:
                Array.Resize(ref raw, 17);
                return raw;
            case DataType.TimeN or DataType.DateTime2N or DataType.DateTimeOffsetN:
                var timeSize = TdsTime.WireSize(baseType.Scale);
                return [.. ScaleTime(raw.AsSpan(0, timeSize), baseType.Scale), .. raw.AsSpan(timeSize)];
            case DataType.Flt4 or DataType.Flt8 or DataType.FltN or DataType.Money or DataType.MoneyN
                or DataType.DateTime or DataType.DateTim4 or DataType.DateTimN or DataType.Guid or DataType.DateN
                or DataType.VarChar or DataType.BigVarChar or DataType.NVarChar or DataType.VarBinary
                or DataType.BigVarBinary:
                return raw;
            default:
                throw EncodeException.Field(nameof(ValueNormalization), "type", $"{type} values cannot be encrypted");
        }
    }

    /// <summary>The value of a decrypted plaintext, padded again when its type has a fixed length.</summary>
    public static SqlValue Denormalize(ReadOnlySpan<byte> plaintext, TypeInfo baseType)
    {
        var length = plaintext.Length;
        var declared = baseType.Length.Kind is LengthKind.Fixed or LengthKind.Byte or LengthKind.UShort
            ? (int)baseType.Length.Value
            : 0;
        switch (baseType.Type)
        {
            case DataType.Bit or DataType.BitN:
                Expect(length == 8, baseType, length);
                return SqlValue.Bit(BinaryPrimitives.ReadInt64LittleEndian(plaintext) != 0);
            case DataType.Int1 or DataType.Int2 or DataType.Int4 or DataType.Int8 or DataType.IntN:
                Expect(length == 8 && (declared is 1 or 2 or 4 or 8), baseType, length);
                return ValueDecoder.DecodeRaw(baseType, plaintext[..declared]);
            case DataType.Money or DataType.Money4 or DataType.MoneyN:
                Expect(length == 8, baseType, length);
                var amount = ValueDecoder.ReadMoney(plaintext);
                if (declared != 4)
                {
                    return SqlValue.Money(new TdsMoney(amount));
                }

                Expect(amount is >= int.MinValue and <= int.MaxValue, baseType, length);
                return SqlValue.SmallMoney(new TdsMoney(amount));
            case DataType.Decimal or DataType.Numeric or DataType.DecimalN or DataType.NumericN:
                Expect(length == 17, baseType, length);
                return ValueDecoder.DecodeRaw(
                    baseType,
                    plaintext[..(1 + TdsDecimal.MagnitudeSize(baseType.Precision))]);
            case DataType.TimeN or DataType.DateTime2N or DataType.DateTimeOffsetN:
                Expect(
                    length == baseType.Type switch
                    {
                        DataType.TimeN => 5,
                        DataType.DateTime2N => 8,
                        _ => 10,
                    },
                    baseType,
                    length);
                return ValueDecoder.DecodeRaw(
                    baseType,
                    [.. UnscaleTime(plaintext[..5], baseType.Scale), .. plaintext[5..]]);
            case DataType.Char or DataType.BigChar or DataType.NChar or DataType.Binary or DataType.BigBinary:
                var padded = new byte[Math.Max(declared, length)];
                plaintext.CopyTo(padded);
                if (baseType.Type is DataType.Char or DataType.BigChar)
                {
                    padded.AsSpan(length).Fill((byte)' ');
                }
                else if (baseType.Type == DataType.NChar)
                {
                    for (var i = length; i < padded.Length; i += 2)
                    {
                        padded[i] = (byte)' ';
                    }
                }

                return ValueDecoder.DecodeRaw(baseType, padded);
            default:
                return ValueDecoder.DecodeRaw(baseType, plaintext);
        }
    }

    private static bool IsFinite(ReadOnlySpan<byte> raw) => raw.Length == 4
        ? float.IsFinite(BinaryPrimitives.ReadSingleLittleEndian(raw))
        : double.IsFinite(BinaryPrimitives.ReadDoubleLittleEndian(raw));

    private static byte[] Int64Bytes(long value)
    {
        var bytes = new byte[8];
        BinaryPrimitives.WriteInt64LittleEndian(bytes, value);
        return bytes;
    }

    private static byte[] ScaleTime(ReadOnlySpan<byte> raw, byte scale)
    {
        Span<byte> bytes = stackalloc byte[8];
        bytes.Clear();
        raw.CopyTo(bytes);
        var time = TdsTime.Create(BinaryPrimitives.ReadUInt64LittleEndian(bytes), scale);
        return Int64Bytes(time?.Ticks ?? 0)[..5];
    }

    private static byte[] UnscaleTime(ReadOnlySpan<byte> normalized, byte scale)
    {
        Span<byte> bytes = stackalloc byte[8];
        bytes.Clear();
        normalized.CopyTo(bytes);
        var time = TdsTime.FromTicks(BinaryPrimitives.ReadInt64LittleEndian(bytes))
            ?? throw new WireFormatException("decrypted value: time out of range");
        return Int64Bytes(time.Rescale(scale).Increments)[..TdsTime.WireSize(scale)];
    }

    private static void Expect(bool condition, TypeInfo type, int length)
    {
        if (!condition)
        {
            throw new WireFormatException($"decrypted value: {length} bytes for a {type.Type}");
        }
    }
}
