using System.Buffers.Binary;
using System.Collections.Concurrent;
using System.Runtime.Versioning;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSql.Pdu;

namespace Devolutions.IronSql.Connector;

/// <summary>
/// The cipher of Always Encrypted cells, AEAD_AES_256_CBC_HMAC_SHA256, with the keys derived from a column encryption key.
/// </summary>
/// <remarks>
/// A cell is <c>0x01 || HMAC-SHA256 tag || IV || AES-256-CBC ciphertext</c>. The IV derives from the plaintext for
/// deterministic encryption.
/// </remarks>
public sealed class CellKey
{
    private const byte Version = 0x01;
    private const int TagSize = 32;
    private const int BlockSize = 16;
    private const int HeaderSize = 1 + TagSize + BlockSize;

    private readonly byte[] _encryptionKey;
    private readonly byte[] _macKey;
    private readonly byte[] _ivKey;

    public CellKey(ReadOnlySpan<byte> columnEncryptionKey)
    {
        if (columnEncryptionKey.Length != 32)
        {
            throw new ColumnEncryptionException(
                $"a column encryption key has 32 bytes, not {columnEncryptionKey.Length}");
        }

        _encryptionKey = Derive(columnEncryptionKey, "encryption");
        _macKey = Derive(columnEncryptionKey, "MAC");
        _ivKey = Derive(columnEncryptionKey, "IV");
    }

    /// <summary>Encrypts a normalized plaintext.</summary>
    public byte[] Encrypt(ReadOnlySpan<byte> plaintext, ColumnEncryptionType type)
    {
        Span<byte> iv = stackalloc byte[TagSize];
        switch (type)
        {
            case ColumnEncryptionType.Deterministic:
                HMACSHA256.HashData(_ivKey, plaintext, iv);
                break;
            case ColumnEncryptionType.Randomized:
                RandomNumberGenerator.Fill(iv);
                break;
            default:
                throw new ColumnEncryptionException($"unknown encryption type {(byte)type}");
        }

        iv = iv[..BlockSize];
        using var aes = Aes.Create();
        aes.Key = _encryptionKey;
        var cell = new byte[HeaderSize + aes.GetCiphertextLengthCbc(plaintext.Length)];
        cell[0] = Version;
        iv.CopyTo(cell.AsSpan(1 + TagSize));
        aes.EncryptCbc(plaintext, iv, cell.AsSpan(HeaderSize));
        Tag(cell).CopyTo(cell, 1);
        return cell;
    }

    /// <summary>Authenticates and decrypts a cell; returns the normalized plaintext.</summary>
    public byte[] Decrypt(ReadOnlySpan<byte> cell)
    {
        if (cell.Length < HeaderSize + BlockSize || (cell.Length - HeaderSize) % BlockSize != 0)
        {
            throw new ColumnEncryptionException("the encrypted value is truncated");
        }

        if (cell[0] != Version)
        {
            throw new ColumnEncryptionException($"unknown version {cell[0]} of an encrypted value");
        }

        if (!CryptographicOperations.FixedTimeEquals(Tag(cell), cell.Slice(1, TagSize)))
        {
            throw new ColumnEncryptionException("the encrypted value does not authenticate: is it another key?");
        }

        using var aes = Aes.Create();
        aes.Key = _encryptionKey;
        try
        {
            return aes.DecryptCbc(cell[HeaderSize..], cell.Slice(1 + TagSize, BlockSize));
        }
        catch (CryptographicException e)
        {
            throw new ColumnEncryptionException("the padding of an authenticated value is wrong", e);
        }
    }

    /// <summary>The tag of a cell: over its version, IV and ciphertext, then the length of the version.</summary>
    private byte[] Tag(ReadOnlySpan<byte> cell)
    {
        using var hmac = IncrementalHash.CreateHMAC(HashAlgorithmName.SHA256, _macKey);
        hmac.AppendData(cell[..1]);
        hmac.AppendData(cell[(1 + TagSize)..]);
        hmac.AppendData([1]);
        return hmac.GetHashAndReset();
    }

    private static byte[] Derive(ReadOnlySpan<byte> key, string use) => HMACSHA256.HashData(
        key,
        Encoding.Unicode.GetBytes(
            $"Microsoft SQL Server cell {use} key with encryption algorithm:AEAD_AES_256_CBC_HMAC_SHA256 and key length:256"));
}

/// <summary>Decrypts column encryption keys with the column master keys of one key store.</summary>
public interface IKeyStoreProvider
{
    /// <summary>The name SQL Server records: <c>MSSQL_CERTIFICATE_STORE</c>, <c>AZURE_KEY_VAULT</c>...</summary>
    string Name { get; }

    /// <summary>Decrypts a key that was encrypted with the master key at <paramref name="keyPath"/>.</summary>
    /// <exception cref="ColumnEncryptionException">The master key cannot be found or does not decrypt it.</exception>
    byte[] DecryptColumnEncryptionKey(string keyPath, string algorithm, ReadOnlySpan<byte> encryptedKey);
}

/// <summary>
/// The format of encrypted column encryption keys: <c>0x01 || path length || ciphertext length || path (UTF-16) ||
/// RSA-OAEP-SHA1 ciphertext || signature</c>, the signature being RSA PKCS#1 v1.5 with SHA-256 over everything before it.
/// </summary>
public static class RsaColumnMasterKey
{
    /// <summary>The only algorithm of the standard key stores.</summary>
    public const string Algorithm = "RSA_OAEP";

    private const byte Version = 0x01;
    private const int HeaderSize = 5;

    /// <summary>
    /// Encrypts and signs a column encryption key, as <c>CREATE COLUMN ENCRYPTION KEY ... ENCRYPTED_VALUE</c> takes it.
    /// </summary>
    public static byte[] Encrypt(string keyPath, ReadOnlySpan<byte> columnEncryptionKey, RSA masterKey)
    {
        var path = Encoding.Unicode.GetBytes(keyPath);
        if (path.Length > ushort.MaxValue)
        {
            throw new ColumnEncryptionException("the path of the key is too long");
        }

        var ciphertext = masterKey.Encrypt(columnEncryptionKey, RSAEncryptionPadding.OaepSHA1);
        var signed = new byte[HeaderSize + path.Length + ciphertext.Length];
        signed[0] = Version;
        BinaryPrimitives.WriteUInt16LittleEndian(signed.AsSpan(1), (ushort)path.Length);
        BinaryPrimitives.WriteUInt16LittleEndian(signed.AsSpan(3), checked((ushort)ciphertext.Length));
        path.CopyTo(signed, HeaderSize);
        ciphertext.CopyTo(signed, HeaderSize + path.Length);
        return [.. signed, .. masterKey.SignData(signed, HashAlgorithmName.SHA256, RSASignaturePadding.Pkcs1)];
    }

    /// <summary>Checks the signature of an encrypted key, then decrypts it.</summary>
    public static byte[] Decrypt(string algorithm, ReadOnlySpan<byte> encryptedKey, RSA masterKey)
    {
        if (!algorithm.Equals(Algorithm, StringComparison.OrdinalIgnoreCase))
        {
            throw new ColumnEncryptionException(
                $"column encryption keys encrypted with {algorithm} are not supported, only with {Algorithm}");
        }

        if (encryptedKey.Length < HeaderSize)
        {
            throw Truncated();
        }

        if (encryptedKey[0] != Version)
        {
            throw new ColumnEncryptionException($"unknown version {encryptedKey[0]} of an encrypted key");
        }

        var start = HeaderSize + BinaryPrimitives.ReadUInt16LittleEndian(encryptedKey[1..]);
        var length = BinaryPrimitives.ReadUInt16LittleEndian(encryptedKey[3..]);
        if (encryptedKey.Length < start + length)
        {
            throw Truncated();
        }

        var signature = encryptedKey[(start + length)..];
        try
        {
            if (signature.Length != length
                || !masterKey.VerifyData(
                    encryptedKey[..(start + length)],
                    signature,
                    HashAlgorithmName.SHA256,
                    RSASignaturePadding.Pkcs1))
            {
                throw new ColumnEncryptionException(
                    "the signature of the encrypted key is wrong: is it another master key?");
            }

            return masterKey.Decrypt(encryptedKey.Slice(start, length), RSAEncryptionPadding.OaepSHA1);
        }
        catch (CryptographicException e)
        {
            throw new ColumnEncryptionException("the master key does not decrypt the column encryption key", e);
        }

        static ColumnEncryptionException Truncated() => new("the encrypted column encryption key is truncated");
    }
}

/// <summary>A key store of RSA master keys that the application holds, by key path (without case).</summary>
/// <param name="name">The key store it answers for.</param>
public sealed class RsaKeyStoreProvider(string name) : IKeyStoreProvider
{
    private readonly ConcurrentDictionary<string, RSA> _keys = new(StringComparer.OrdinalIgnoreCase);

    public string Name { get; } = name;

    /// <summary>Adds a master key, which stays the caller's to dispose.</summary>
    public RsaKeyStoreProvider Add(string keyPath, RSA masterKey)
    {
        _keys[keyPath] = masterKey;
        return this;
    }

    public byte[] DecryptColumnEncryptionKey(string keyPath, string algorithm, ReadOnlySpan<byte> encryptedKey)
    {
        if (!_keys.TryGetValue(keyPath, out var key))
        {
            throw new ColumnEncryptionException($"no column master key {keyPath} in {Name}");
        }

        lock (key)
        {
            return RsaColumnMasterKey.Decrypt(algorithm, encryptedKey, key);
        }
    }
}

/// <summary>
/// The Windows certificate store: key paths are <c>CurrentUser/My/&lt;thumbprint&gt;</c> or
/// <c>LocalMachine/My/&lt;thumbprint&gt;</c>.
/// </summary>
[SupportedOSPlatform("windows")]
public sealed class CertificateStoreProvider : IKeyStoreProvider
{
    public const string StoreName = "MSSQL_CERTIFICATE_STORE";

    public string Name => StoreName;

    public byte[] DecryptColumnEncryptionKey(string keyPath, string algorithm, ReadOnlySpan<byte> encryptedKey)
    {
        // The location and the store may be left out, as in SqlClient.
        var parts = keyPath.Split('/');
        var location = parts.Length < 3 ? StoreLocation.LocalMachine : parts[0].ToLowerInvariant() switch
        {
            "currentuser" => StoreLocation.CurrentUser,
            "localmachine" => StoreLocation.LocalMachine,
            _ => throw Unknown(),
        };
        if (parts.Length > 3 || (parts.Length > 1 && !parts[^2].Equals("My", StringComparison.OrdinalIgnoreCase)))
        {
            throw Unknown();
        }

        using var store = new X509Store(System.Security.Cryptography.X509Certificates.StoreName.My, location);
        store.Open(OpenFlags.ReadOnly | OpenFlags.OpenExistingOnly);
        foreach (var certificate in store.Certificates.Find(X509FindType.FindByThumbprint, parts[^1], validOnly: false))
        {
            using (certificate)
            {
                using var key = certificate.GetRSAPrivateKey();
                if (key is not null)
                {
                    return RsaColumnMasterKey.Decrypt(algorithm, encryptedKey, key);
                }
            }
        }

        throw Unknown();

        ColumnEncryptionException Unknown() => new($"no column master key {keyPath} in the certificate store");
    }
}

/// <summary>
/// Always Encrypted for connections: the key stores, and the column encryption keys they decrypted, which connections to
/// several servers may share. Thread-safe.
/// </summary>
public sealed class ColumnEncryption
{
    private readonly IReadOnlyList<IKeyStoreProvider> _providers;

    /// <summary>
    /// The keys by what they were decrypted from: the ids are a server's own.
    /// </summary>
    private readonly ConcurrentDictionary<(string Store, string Path, string Algorithm, string Key), CellKey> _keys = new();

    /// <summary>
    /// Uses <paramref name="providers"/>, and on Windows the certificate store when none of them answers for it.
    /// </summary>
    public ColumnEncryption(params IKeyStoreProvider[] providers)
    {
        _providers = OperatingSystem.IsWindows() && Find(providers, CertificateStoreProvider.StoreName) is null
            ? [.. providers, new CertificateStoreProvider()]
            : [.. providers];
    }

    /// <summary>The key of the cells of a column, decrypted by the first provider that can.</summary>
    public CellKey GetCellKey(EncryptionKeyInfo info)
    {
        foreach (var value in info.Values)
        {
            if (_keys.TryGetValue(CacheKey(value), out var key))
            {
                return key;
            }
        }

        var errors = new List<string>();
        Exception? cause = null;
        foreach (var value in info.Values)
        {
            if (Find(_providers, value.KeyStoreName) is not { } provider)
            {
                errors.Add($"no provider for the key store {value.KeyStoreName}");
                continue;
            }

            try
            {
                var plain = provider.DecryptColumnEncryptionKey(value.KeyPath, value.Algorithm, value.EncryptedKey);
                var key = new CellKey(plain);
                CryptographicOperations.ZeroMemory(plain);
                _keys[CacheKey(value)] = key;
                return key;
            }
            catch (Exception e)
            {
                // A provider of the application, such as one of a remote vault, may throw anything.
                cause ??= e;
                errors.Add($"{value.KeyStoreName} {value.KeyPath}: {e.Message}");
            }
        }

        throw new ColumnEncryptionException(
            $"cannot decrypt column encryption key {info.CekId} of database {info.DatabaseId}: {string.Join("; ", errors)}",
            cause);
    }

    /// <summary>
    /// Decrypts the value of a column, or of an output parameter, whose metadata carries no <paramref name="key"/>.
    /// </summary>
    public SqlValue DecryptValue(CryptoMetadata crypto, EncryptionKeyInfo? key, SqlValue value)
    {
        if (value.IsNull)
        {
            return value;
        }

        if (value.Kind != SqlValueKind.Binary)
        {
            throw new ColumnEncryptionException("an encrypted value is not binary");
        }

        CheckCipher(crypto);
        var info = crypto.Key ?? key ?? throw new ColumnEncryptionException("an encrypted value comes without its key");
        try
        {
            return ValueNormalization.Denormalize(GetCellKey(info).Decrypt(value.AsBinary()), crypto.BaseType);
        }
        catch (WireFormatException e)
        {
            throw new ColumnEncryptionException($"a decrypted value is malformed: {e.Message}", e);
        }
    }

    /// <summary>Decrypts the values of the encrypted columns of a row, in place.</summary>
    public void DecryptRow(IReadOnlyList<ColumnMetadata> columns, Span<SqlValue> values)
    {
        for (var i = 0; i < values.Length; i++)
        {
            if (columns[i].Crypto is { } crypto)
            {
                try
                {
                    values[i] = DecryptValue(crypto, null, values[i]);
                }
                catch (ColumnEncryptionException e)
                {
                    throw new ColumnEncryptionException($"column {columns[i].Name}: {e.Message}", e);
                }
            }
        }
    }

    /// <summary>Checks that the values of encrypted columns can be encrypted, which decrypts their keys.</summary>
    public void PrepareToEncrypt(IReadOnlyList<ColumnMetadata> columns)
    {
        foreach (var column in columns)
        {
            if (column.Crypto is { } crypto)
            {
                try
                {
                    CheckCipher(crypto);
                    GetCellKey(crypto);
                }
                catch (ColumnEncryptionException e)
                {
                    throw new ColumnEncryptionException($"column {column.Name}: {e.Message}", e);
                }
            }
        }
    }

    /// <summary>
    /// Encrypts the values of the encrypted columns of a row, in place. NULL is not encrypted.
    /// </summary>
    /// <exception cref="EncodeException">A value does not fit in its column, which no server can check.</exception>
    public void EncryptRow(IReadOnlyList<ColumnMetadata> columns, Span<SqlValue> values)
    {
        for (var i = 0; i < values.Length; i++)
        {
            if (columns[i].Crypto is { } crypto && !values[i].IsNull)
            {
                byte[] plaintext;
                try
                {
                    plaintext = ValueNormalization.Normalize(values[i], crypto.BaseType);
                }
                catch (EncodeException e)
                {
                    throw new EncodeException($"column {columns[i].Name}: {e.Message}");
                }

                values[i] = SqlValue.Binary(GetCellKey(crypto).Encrypt(plaintext, crypto.Algorithm.EncryptionType));
            }
        }
    }

    /// <summary>
    /// The columns as the application sees them: encrypted ones have the type of their plaintext.
    /// </summary>
    public static IReadOnlyList<ColumnMetadata> PlaintextColumns(IReadOnlyList<ColumnMetadata> columns) =>
        columns.All(column => column.Crypto is null)
            ? columns
            : columns
                .Select(column => column.Crypto is { } crypto
                    ? column with { Type = crypto.BaseType, UserType = crypto.UserType }
                    : column)
                .ToArray();

    /// <summary>
    /// Decrypts an output parameter. Its metadata names no key: it is the one <paramref name="plan"/> gives for it.
    /// </summary>
    public ReturnValueToken DecryptReturnValue(ReturnValueToken value, ParameterEncryption? plan)
    {
        if (value.Crypto is not { } crypto)
        {
            return value;
        }

        if (plan?.Find(value.Name) is not { } parameter || !plan.Keys.TryGetValue(parameter.KeyOrdinal, out var key))
        {
            throw new ColumnEncryptionException(
                $"output parameter {value.Name}: sp_describe_parameter_encryption did not give its key");
        }

        return value with
        {
            Value = DecryptValue(crypto, key, value.Value),
            Type = crypto.BaseType,
            UserType = crypto.UserType,
            Crypto = null,
        };
    }

    /// <summary>Encrypts the parameters of a call that <paramref name="plan"/> says are for encrypted columns.</summary>
    public RpcCall EncryptParameters(RpcCall call, ParameterEncryption plan)
    {
        var parameters = call.Parameters.Select(Encrypt).ToArray();
        return call.Id is { } id
            ? new RpcCall(id, parameters) { Options = call.Options }
            : new RpcCall(call.Name!, parameters) { Options = call.Options };

        RpcParam Encrypt(RpcParam parameter)
        {
            if (parameter.Value is not ParamValue.Scalar scalar || plan.Find(parameter.Name) is not { } target)
            {
                return parameter;
            }

            if (target.Algorithm != CipherAlgorithm.AeadAes256CbcHmacSha256)
            {
                throw new ColumnEncryptionException(
                    $"parameter {parameter.Name}: unknown cell encryption algorithm {target.Algorithm}");
            }

            if (!plan.Keys.TryGetValue(target.KeyOrdinal, out var key))
            {
                throw new ColumnEncryptionException(
                    $"parameter {parameter.Name}: sp_describe_parameter_encryption did not give its key");
            }

            byte[]? ciphertext = null; // NULL is not encrypted.
            if (!scalar.Value.IsNull)
            {
                try
                {
                    ciphertext = GetCellKey(key).Encrypt(
                        ValueNormalization.Normalize(scalar.Value, scalar.Type),
                        target.EncryptionType);
                }
                catch (EncodeException e)
                {
                    throw new ColumnEncryptionException($"parameter {parameter.Name}: {e.Message}", e);
                }
            }

            var cipher = new ParamCipherInfo(
                scalar.Type,
                new CipherAlgorithm(target.Algorithm, target.EncryptionType),
                key.DatabaseId,
                key.CekId,
                key.CekVersion,
                key.CekMetadataVersion,
                ValueNormalization.Version);
            return parameter with
            {
                Value = new ParamValue.Encrypted(ciphertext, cipher),
                Status = parameter.Status | ParamStatus.Encrypted,
            };
        }
    }

    private static void CheckCipher(CryptoMetadata crypto)
    {
        if (crypto.Algorithm.Id != CipherAlgorithm.AeadAes256CbcHmacSha256
            || crypto.NormalizationVersion != ValueNormalization.Version)
        {
            throw new ColumnEncryptionException(
                $"unknown cell encryption: algorithm {crypto.Algorithm.Id}, normalization {crypto.NormalizationVersion}");
        }
    }

    private CellKey GetCellKey(CryptoMetadata crypto) =>
        GetCellKey(crypto.Key ?? throw new ColumnEncryptionException("an encrypted column comes without its key"));

    private static IKeyStoreProvider? Find(IReadOnlyList<IKeyStoreProvider> providers, string name) =>
        providers.FirstOrDefault(provider => provider.Name.Equals(name, StringComparison.OrdinalIgnoreCase));

    private static (string, string, string, string) CacheKey(EncryptionKeyValue value) => (
        value.KeyStoreName,
        value.KeyPath,
        value.Algorithm,
        Convert.ToHexString(SHA256.HashData(value.EncryptedKey)));
}

/// <summary>A parameter that goes to an encrypted column.</summary>
public sealed record EncryptedParameter(
    string Name,
    byte Algorithm,
    ColumnEncryptionType EncryptionType,
    int KeyOrdinal,
    byte NormalizationVersion);

/// <summary>
/// What <c>sp_describe_parameter_encryption</c> says about a statement: the parameters to encrypt, and their keys.
/// </summary>
public sealed class ParameterEncryption
{
    private ParameterEncryption(
        IReadOnlyDictionary<int, EncryptionKeyInfo> keys,
        IReadOnlyList<EncryptedParameter> parameters)
    {
        Keys = keys;
        Parameters = parameters;
    }

    /// <summary>The keys by ordinal.</summary>
    public IReadOnlyDictionary<int, EncryptionKeyInfo> Keys { get; }

    public IReadOnlyList<EncryptedParameter> Parameters { get; }

    /// <summary>The call that asks about a statement and the declarations of its parameters.</summary>
    public static RpcCall Describe(string sql, string declarations) => new(
        "sp_describe_parameter_encryption",
        new RpcParam("@tsql", sql),
        new RpcParam("@params", declarations));

    /// <summary>
    /// Reads the two result sets of the call: the keys (ordinal, database id, key id, version, metadata version, encrypted
    /// value, key store, key path, algorithm; one row for each encrypted value), then the parameters (ordinal, name,
    /// algorithm, encryption type, key ordinal, normalization version).
    /// </summary>
    public static ParameterEncryption FromResults(
        IEnumerable<IReadOnlyList<SqlValue>> keyRows,
        IEnumerable<IReadOnlyList<SqlValue>> parameterRows)
    {
        try
        {
            var keys = new Dictionary<int, EncryptionKeyInfo>();
            foreach (var row in keyRows)
            {
                var ordinal = Get<int>(row, 0);
                var value = new EncryptionKeyValue(
                    Get<byte[]>(row, 5),
                    Get<string>(row, 6),
                    Get<string>(row, 7),
                    Get<string>(row, 8));
                keys[ordinal] = new EncryptionKeyInfo(
                    (uint)Get<int>(row, 1),
                    (uint)Get<int>(row, 2),
                    (uint)Get<int>(row, 3),
                    BinaryPrimitives.ReadUInt64LittleEndian(Get<byte[]>(row, 4)),
                    keys.TryGetValue(ordinal, out var known) ? [.. known.Values, value] : [value]);
            }

            var parameters = parameterRows
                .Where(row => Get<byte>(row, 3) != 0) // Plaintext.
                .Select(row => new EncryptedParameter(
                    Get<string>(row, 1),
                    Get<byte>(row, 2),
                    (ColumnEncryptionType)Get<byte>(row, 3),
                    Get<int>(row, 4),
                    Get<byte>(row, 5)))
                .ToArray();
            return new ParameterEncryption(keys, parameters);
        }
        catch (Exception e) when (e is InvalidCastException or OverflowException or ArgumentOutOfRangeException)
        {
            throw new ColumnEncryptionException("sp_describe_parameter_encryption returned something unexpected", e);
        }

        static T Get<T>(IReadOnlyList<SqlValue> row, int index) => index < row.Count
            ? SqlConvert.To<T>(row[index])
            : throw new InvalidCastException("a column is missing");
    }

    /// <summary>A parameter to encrypt, by its name, with or without <c>@</c>, without case; null for others.</summary>
    public EncryptedParameter? Find(string name) => Parameters.FirstOrDefault(parameter =>
        parameter.Name.TrimStart('@').Equals(name.TrimStart('@'), StringComparison.OrdinalIgnoreCase));
}
