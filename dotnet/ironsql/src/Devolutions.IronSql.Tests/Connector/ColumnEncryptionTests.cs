using System.Security.Cryptography;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Xunit;

namespace Devolutions.IronSql.Tests.Connector;

public class ColumnEncryptionTests
{
    private const string Store = "MSSQL_CERTIFICATE_STORE";
    private const string Path = "CurrentUser/My/0123456789ABCDEF0123456789ABCDEF01234567";

    private static readonly TdsDate Date = TdsDate.FromYmd(2024, 2, 29)!.Value;

    /// <summary>
    /// Values SqlClient encrypted deterministically with the column encryption key <c>0x42</c> × 32.
    /// </summary>
    private static readonly (string Declaration, SqlValue Value, string Ciphertext)[] SqlClientVectors =
    [
        (
            "nvarchar(11)",
            "héllo wörld",
            "01B048E512AC3A146D13371B670425C2651C9D81B7A331532C0E7BE234ACC3BDC8BE9C4C91926A6B983BCEE100AEE8B6"
            + "C0021618A443F702D63C57608344C62B5BB458B6D37B8A7C1CFA71179FD303AB23"),
        (
            "varchar(20)",
            "café",
            "0152F9AFFC4541DA5060E928C64EBB065CB75BDFD4608C181DB5268D35552651FAD47E27CF3BF19BF271020711BD109E"
            + "9FC022757B858A4318E4CA2396DB3C79A4"),
        (
            "char(5)",
            "ab   ",
            "01253EC222E1C6765E040EE3FA20DA9B4D14609B70E0BA5043F32D1DD44D5ED71AA804B1F6848EEE287976651E8AF0D2"
            + "047821A92E9C929545DB38347253BD2DAC"),
        (
            "int",
            -123_456,
            "018CA5205BD16FDC211F9563A2F7BAA32D5301AC42726D3A9E632C6F0A380FA91BDF0D6E1EA51E6511EF5E2FAD26D188"
            + "9E1DEA5A37B8968FBA005F44FA73BC1F24"),
        (
            "bigint",
            9_007_199_254_740_993,
            "01E8CCE9C45755106737CA6A6E4AAC6FDF281FABDB1A5AC7487B3FB075941C4852774EE00CF6D8C1B64B4F5CCDCB17DF"
            + "753D29576792D876C533881F12CE44602F"),
        (
            "tinyint",
            (byte)200,
            "0114EAFFA81B6FC879984DD9EE26E2B384967C499696544A099A7233A3CA2A5FBB432EFC1BBBC05AAD97FD96EAD70EED"
            + "D791FD191F331A4054F5DD306DA249B078"),
        (
            "smallint",
            (short)-300,
            "01253B2424C42F2A9655187D4803C988B0A7352A6BFED3BD336FBE24DFC62BA8E4449CDF1BF173AE1E538E5BD6F4DB13"
            + "2C86C0A7C150CBAF9AEB2C2B7275601049"),
        (
            "bit",
            true,
            "01F4D08824EF4DF05ECFFEB8FD6C541251F17B2A672AA69DAB0B8BE7CAF29666C55554660DC840654C1635FD5EF56612"
            + "8267328542103243411E38DAAAF49FF036"),
        (
            "float",
            3.25,
            "010D97BA757B2EFADF5C88506C6125F9482042342BC65A331E58E4FBA50D97BC1BBBAA66009D51C23ADE38FF04283030"
            + "AC5DD2FF155BF8C4A4D631FEBB94DD4258"),
        (
            "real",
            -1.5f,
            "01ACB74EEC597C6E2D9452E1834C64A96F70A5C6E709C696FB230F7359E60C02C83E4C55DDAE49E31095CD79D43423C5"
            + "4A872833A65B4A6E49BD9F26900801B2E1"),
        (
            "money",
            SqlValue.Money(new TdsMoney(123_456)),
            "01D940ABF70637EB9C513F36A87040C5C29D88FEA861AD7AF2DE3346B2CB2734DAC39A5BBDFF3DB044B4C8F16E0C6235"
            + "AA30B3EF6A488CEA67430A0C2DEFEAF098"),
        (
            "smallmoney",
            SqlValue.SmallMoney(new TdsMoney(-25_000)),
            "0166F9927E54B70B3BCF96F8A16F91B49B7CD7601AC2AE80F43F4730E003AF522B09739089883CB8BE60F1D004EF775D"
            + "09C3021125A6BAD08A0017894E34E5A9DF"),
        (
            "decimal(10,2)",
            SqlValue.Decimal(new TdsDecimal(-123_456, 10, 2)),
            "018854B2C107896646A113EB2C4FF90ED5ED7536EA4E9A5099FD47DBC8EBC3CE38F5A81653D8DE09065047AD951E7EBA"
            + "DC3665AB689F44582809099F119E6233A3A1A5E5C7A3A9E5F60946B029E4BB0741"),
        (
            "numeric(38,6)",
            SqlValue.Decimal(new TdsDecimal(123_456_789_012_345_678, 38, 6)),
            "010E24BE0516A30873CB3BF9B5FEF796A111D2229F0446F59CF20FEC373ECFD65230A6E6E5B366A28791197C85D64701"
            + "6E30BB77B17FC54F542B4109EEE5B5956F0EAB6D2A15CDDC6E5AAC1E1153173B33"),
        (
            "date",
            SqlValue.Date(Date),
            "01F7F4BE109650306C90B689185B68B1801A10920842EA2D982A30030ADA5F02E5ED3C3D5076C84C49C8D1140837BD04"
            + "48E03D9ECCB6B645FFDC8DBA66D85F7986"),
        (
            "time(7)",
            SqlValue.Time(TdsTime.Create(495_301_234_567, 7)!.Value),
            "01FB9DEFECC2B325DF9B1BA18D8EA50BF103BC74BBA1C0097667049F6C759B7308DC8B113EDE9FB3A47F7AE81903D351"
            + "41C9478A6D5381C1428F63132814D528FC"),
        (
            "time(3)",
            SqlValue.Time(TdsTime.Create(3_723_456, 3)!.Value),
            "0154700ED2649EEBEF9D6999CCC2FDF9A5424E58E5CD93D611ED389D8760212BF22E124D5010EB53E73F2BE6A1D6A839"
            + "88EFB69CE89872A6ABD4F8DA3A7190029F"),
        (
            "datetime2(3)",
            SqlValue.DateTime2(new TdsDateTime2(Date, TdsTime.Create(49_530_123, 3)!.Value)),
            "01281DDDD7E545F821A5E95FDF0EA617FAACA4AD4C4BBE7E537AD18223BB9E898FB1E34D4AD26E91BB37BF918B14931D"
            + "C6DB92D0DAB08A0A0FFE26743FB45E5EF1"),
        (
            "datetimeoffset(7)",
            SqlValue.DateTimeOffset(new TdsDateTimeOffset(
                new TdsDateTime2(Date, TdsTime.Create(675_301_234_567, 7)!.Value),
                -300)),
            "01FB0FF7F5C538349A7725DBFD1DECE065AAA1C27CF5ECEB2E3084AFE300C724248266578898172EB8C14853C6F4911E"
            + "E3F0609F300DA892112E42F11845EF27D9"),
        (
            "datetime",
            SqlValue.DateTime(new TdsDateTime(45349, (49_530 * 300) + 37)),
            "015F3E7477195DEFD59D85B3B218B58DA66F5A3847F3320E01CB173CF89BB5EB88D476AFE391A20D05A9989526E042F0"
            + "97978F8203E7CF7661E1DB299995ED7066"),
        (
            "smalldatetime",
            SqlValue.SmallDateTime(new TdsSmallDateTime(45349, 825)),
            "0170F41F31EE795E0A2F01E014D315912C774644483F68915CD1E134F8CCAFF5EE39B742FCAC78A9C0F5D3E5B9508CD9"
            + "F776A5123B85F3620E0C181A46DFB349EF"),
        (
            "uniqueidentifier",
            Guid.Parse("6F9619FF-8B86-D011-B42D-00C04FC964FF"),
            "01D5F1945D61E755E8040904652FB06BC229FBA109CE99ABF91AC090BB414BF85964CCF19EFD48FCA6B5FE3CA2A03688"
            + "2ECABF1EF0DBE2459AA118E87B937B74C22CC99DFE1DA39A0FA9EC2857D96CA10D"),
        (
            "binary(4)",
            new byte[] { 1, 2, 0, 0 },
            "01278B778F93BB2DF460E7D3833FC4CD68D7C82C6EDD61D74823C151A0D7C28A2F4C17C80A80CCA00CAFFFB420BCDBD4"
            + "9303141D124FFE68F2463188D504EE66F2"),
        (
            "varbinary(10)",
            new byte[] { 0xDE, 0xAD, 0xBE, 0xEF },
            "01CCC0F55D68B60AF739BC29CF6988EA2DFF91902DFAE8655A017AA31936D0A43BAD55374984CA090D37743792B902F5"
            + "A44364E62BEB70EF1714FB847B37CA483A"),
    ];

    [Fact]
    public void Cells()
    {
        var key = new CellKey(Repeat(7));
        var a = key.Encrypt("hello"u8, ColumnEncryptionType.Deterministic);
        Assert.Equal(a, key.Encrypt("hello"u8, ColumnEncryptionType.Deterministic));
        Assert.Equal(1 + 32 + 16 + 16, a.Length);
        Assert.Equal("hello"u8, key.Decrypt(a));
        var random = key.Encrypt("hello"u8, ColumnEncryptionType.Randomized);
        Assert.NotEqual(a, random);
        Assert.Equal("hello"u8, key.Decrypt(random));

        Assert.Throws<ColumnEncryptionException>(() => new CellKey(Repeat(8)).Decrypt(a));
        for (var i = 0; i < a.Length; i++)
        {
            var tampered = (byte[])a.Clone();
            tampered[i] ^= 1;
            Assert.Throws<ColumnEncryptionException>(() => key.Decrypt(tampered));
            Assert.Throws<ColumnEncryptionException>(() => key.Decrypt(a.AsSpan(0, i)));
        }
    }

    [Fact]
    public void ColumnEncryptionKeysAreSigned()
    {
        using var master = RSA.Create(2048);
        using var other = RSA.Create(2048);
        var encrypted = RsaColumnMasterKey.Encrypt(Path, Repeat(9), master);
        Assert.Equal(Repeat(9), RsaColumnMasterKey.Decrypt("rsa_oaep", encrypted, master));
        Assert.Throws<ColumnEncryptionException>(() => RsaColumnMasterKey.Decrypt("RSA_OAEP", encrypted, other));
        Assert.Throws<ColumnEncryptionException>(() => RsaColumnMasterKey.Decrypt("RSA1_5", encrypted, master));
        foreach (var length in new[] { 0, 4, 5, 100, encrypted.Length - 1 })
        {
            Assert.Throws<ColumnEncryptionException>(
                () => RsaColumnMasterKey.Decrypt("RSA_OAEP", encrypted.AsSpan(0, length), master));
        }

        encrypted[10] ^= 1;
        Assert.Throws<ColumnEncryptionException>(() => RsaColumnMasterKey.Decrypt("RSA_OAEP", encrypted, master));
    }

    [Fact]
    public void ParametersAndColumnsRoundTrip()
    {
        using var master = RSA.Create(2048);
        var encryption = new ColumnEncryption(new RsaKeyStoreProvider(Store).Add(Path.ToLowerInvariant(), master));
        var encryptedKey = RsaColumnMasterKey.Encrypt(Path, Repeat(3), master);
        SqlValue[] key =
        [
            0, 5, 1, 1, new byte[] { 42, 0, 0, 0, 0, 0, 0, 0 }, encryptedKey, Store, Path, "RSA_OAEP",
        ];
        var plan = ParameterEncryption.FromResults(
            [key],
            [[1, "@ssn", (byte)2, (byte)1, 0, (byte)1], [2, "@id", (byte)2, (byte)0, 0, (byte)1]]);
        Assert.Null(plan.Find("@id"));

        SqlValue ssn = "123-45-6789";
        var call = encryption.EncryptParameters(
            new RpcCall(ProcId.SpExecuteSql, new RpcParam("@SSN", ssn), new RpcParam("@id", 1), new RpcParam("@ssn", SqlValue.Null)),
            plan);
        var sent = Assert.IsType<ParamValue.Encrypted>(call.Parameters[0].Value);
        Assert.Equal(1u, sent.Cipher.CekId);
        Assert.Equal(42u, sent.Cipher.CekMetadataVersion);
        Assert.True(call.Parameters[0].Status.HasFlag(ParamStatus.Encrypted));
        Assert.IsType<ParamValue.Scalar>(call.Parameters[1].Value);
        Assert.Null(Assert.IsType<ParamValue.Encrypted>(call.Parameters[2].Value).Ciphertext);

        // What comes back in a column, and in an output parameter, which does not name its key.
        var crypto = new CryptoMetadata(sent.Cipher.BaseType, sent.Cipher.Algorithm, 1, Key: plan.Keys[0]);
        ColumnMetadata[] columns =
        [
            new("ssn", ParamCipherInfo.CiphertextType) { Crypto = crypto },
            new("id", TypeInfo.FromSqlType("int")!),
            new("none", ParamCipherInfo.CiphertextType) { Crypto = crypto },
        ];
        SqlValue[] row = [sent.Ciphertext, 1, SqlValue.Null];
        encryption.DecryptRow(columns, row);
        Assert.Equal([ssn, 1, SqlValue.Null], row);
        Assert.Equal(sent.Cipher.BaseType, ColumnEncryption.PlaintextColumns(columns)[0].Type);

        var output = new ReturnValueToken("@ssn", ParamCipherInfo.CiphertextType, sent.Ciphertext)
        {
            Crypto = crypto with { Key = null },
        };
        Assert.Equal(ssn, encryption.DecryptReturnValue(output, plan).Value);
        Assert.Throws<ColumnEncryptionException>(() => encryption.DecryptReturnValue(output, null));

        // No provider holds the key.
        var info = plan.Keys[0] with { Values = [new EncryptionKeyValue(encryptedKey, "OTHER", Path, "RSA_OAEP")] };
        var error = Assert.Throws<ColumnEncryptionException>(() => new ColumnEncryption().GetCellKey(info));
        Assert.Contains("no provider", error.Message);
    }

    /// <summary>
    /// Two servers number their keys alike: the one a connection decrypted is not used for the other.
    /// </summary>
    [Fact]
    public void KeysOfTwoServersWithTheSameIds()
    {
        using var master = RSA.Create(2048);
        var encryption = new ColumnEncryption(new RsaKeyStoreProvider(Store).Add(Path, master));
        var first = Info(3);
        var one = encryption.GetCellKey(first);
        var other = encryption.GetCellKey(Info(4));
        var cell = other.Encrypt("hello"u8, ColumnEncryptionType.Randomized);
        Assert.Throws<ColumnEncryptionException>(() => one.Decrypt(cell));
        Assert.Equal("hello"u8, new CellKey(Repeat(4)).Decrypt(cell));
        Assert.Same(one, encryption.GetCellKey(first));

        EncryptionKeyInfo Info(byte cek) => new(5, 1, 1, 42, [
            new EncryptionKeyValue(RsaColumnMasterKey.Encrypt(Path, Repeat(cek), master), Store, Path, "RSA_OAEP"),
        ]);
    }

    /// <summary>A key store of the application that fails in its own way does not hide the next one.</summary>
    [Fact]
    public void Another_key_store_when_one_fails()
    {
        using var master = RSA.Create(2048);
        var encryption = new ColumnEncryption(new BrokenVault(), new RsaKeyStoreProvider(Store).Add(Path, master));
        var broken = new EncryptionKeyValue([1], BrokenVault.StoreName, "key", "RSA_OAEP");
        var good = new EncryptionKeyValue(RsaColumnMasterKey.Encrypt(Path, Repeat(3), master), Store, Path, "RSA_OAEP");
        Assert.NotNull(encryption.GetCellKey(new EncryptionKeyInfo(5, 1, 1, 42, [broken, good])));

        var error = Assert.Throws<ColumnEncryptionException>(
            () => encryption.GetCellKey(new EncryptionKeyInfo(5, 2, 1, 42, [broken])));
        Assert.IsType<TimeoutException>(error.InnerException);
    }

    [Fact]
    public void InteroperatesWithSqlClient()
    {
        var key = new CellKey(Repeat(0x42));
        foreach (var (declaration, value, ciphertext) in SqlClientVectors)
        {
            // What was sent: fixed-length values are read back padded.
            var sent = declaration switch
            {
                "char(5)" => "ab",
                "binary(4)" => new byte[] { 1, 2 },
                _ => value,
            };
            var type = TypeInfo.FromSqlType(declaration)!;
            var cell = Convert.FromHexString(ciphertext);
            var plaintext = key.Decrypt(cell);
            Assert.True(value == ValueNormalization.Denormalize(plaintext, type), declaration);
            Assert.Equal(plaintext, ValueNormalization.Normalize(sent, type));
            Assert.Equal(cell, key.Encrypt(plaintext, ColumnEncryptionType.Deterministic));
        }
    }

    private static byte[] Repeat(byte value) => Enumerable.Repeat(value, 32).ToArray();

    private sealed class BrokenVault : IKeyStoreProvider
    {
        public const string StoreName = "BROKEN_VAULT";

        public string Name => StoreName;

        public byte[] DecryptColumnEncryptionKey(string keyPath, string algorithm, ReadOnlySpan<byte> encryptedKey) =>
            throw new TimeoutException("the vault does not answer");
    }
}
