using System.Security.Cryptography;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSql.Pdu;

[Flags]
public enum OptionFlags1 : byte
{
    None = 0,
    ByteOrder68000 = 0x01,
    CharsetEbcdic = 0x02,
    FloatVax = 0x04,
    FloatNd5000 = 0x08,
    DumpLoadOff = 0x10,
    UseDbOn = 0x20,
    InitDbFatal = 0x40,
    SetLangOn = 0x80,
}

[Flags]
public enum OptionFlags2 : byte
{
    None = 0,
    InitLangFatal = 0x01,
    OdbcOn = 0x02,
    UserServer = 0x10,
    UserRemUser = 0x20,
    UserSqlRepl = 0x40,
    IntegratedSecurityOn = 0x80,
}

[Flags]
public enum LoginTypeFlags : byte
{
    None = 0,
    SqlTsql = 0x01,
    OleDbOn = 0x10,
    ReadOnlyIntent = 0x20,
}

[Flags]
public enum OptionFlags3 : byte
{
    None = 0,
    ChangePassword = 0x01,
    SendYukonBinaryXml = 0x02,
    UserInstance = 0x04,
    UnknownCollationHandling = 0x08,
    Extension = 0x10,
}

/// <summary>Identifiers of <c>FeatureExt</c> and <c>FEATUREEXTACK</c>.</summary>
public static class FeatureId
{
    public const byte SessionRecovery = 0x01;
    public const byte FedAuth = 0x02;
    public const byte ColumnEncryption = 0x04;
    public const byte GlobalTransactions = 0x05;
    public const byte AzureSqlSupport = 0x08;
    public const byte DataClassification = 0x09;
    public const byte Utf8Support = 0x0A;
    public const byte AzureSqlDnsCaching = 0x0B;
    public const byte JsonSupport = 0x0D;
    public const byte VectorSupport = 0x0E;
    public const byte EnhancedRoutingSupport = 0x0F;
    public const byte UserAgent = 0x10;
    public const byte Terminator = 0xFF;
}

/// <summary>An option of the <c>FeatureExt</c> block of LOGIN7: its identifier and raw data.</summary>
public sealed class FeatureExt(byte id, byte[] data)
{
    /// <summary><c>bFedAuthLibrary</c> of a token the client already has.</summary>
    private const byte FedAuthSecurityToken = 0x01;

    /// <summary><c>bFedAuthLibrary</c> of a token the client gets once the server names its authority.</summary>
    private const byte FedAuthAdal = 0x02;

    /// <summary>The ADAL workflow of a user name and password.</summary>
    public const byte WorkflowUserPassword = 0x01;

    /// <summary>The ADAL workflow of integrated authentication.</summary>
    public const byte WorkflowIntegrated = 0x02;

    /// <summary>The ADAL workflow of everything else: managed identities, service principals, interactive logins.</summary>
    public const byte WorkflowOther = 0x03;

    public byte Id { get; } = id;

    public byte[] Data { get; } = data;

    /// <summary>Session recovery data; empty for a new session.</summary>
    public static FeatureExt SessionRecovery(byte[] data) => new(FeatureId.SessionRecovery, data);

    /// <summary>An access token the client already has, as UTF-16LE.</summary>
    public static FeatureExt FedAuthToken(bool echo, ReadOnlySpan<byte> token, ReadOnlySpan<byte> nonce)
    {
        var writer = new WireWriter(5 + token.Length + nonce.Length);
        writer.WriteByte((byte)((FedAuthSecurityToken << 1) | (echo ? 1 : 0)));
        writer.WriteLVarByte(token);
        writer.WriteBytes(nonce);
        var data = writer.ToArray();
        writer.Clear();
        return new FeatureExt(FeatureId.FedAuth, data);
    }

    /// <summary>A token to get once the server has sent FEDAUTHINFO.</summary>
    public static FeatureExt FedAuthDeferred(bool echo, byte workflow) =>
        new(FeatureId.FedAuth, [(byte)((FedAuthAdal << 1) | (echo ? 1 : 0)), workflow]);

    public static FeatureExt ColumnEncryption(byte version) => new(FeatureId.ColumnEncryption, [version]);

    public static FeatureExt GlobalTransactions() => new(FeatureId.GlobalTransactions, []);

    public static FeatureExt AzureSqlSupport(byte flags) => new(FeatureId.AzureSqlSupport, [flags]);

    public static FeatureExt DataClassification(byte version) => new(FeatureId.DataClassification, [version]);

    public static FeatureExt Utf8Support() => new(FeatureId.Utf8Support, [1]);

    public static FeatureExt AzureSqlDnsCaching() => new(FeatureId.AzureSqlDnsCaching, []);

    public static FeatureExt JsonSupport(byte version) => new(FeatureId.JsonSupport, [version]);

    public static FeatureExt VectorSupport(byte version) => new(FeatureId.VectorSupport, [version]);

    public static FeatureExt EnhancedRoutingSupport() => new(FeatureId.EnhancedRoutingSupport, []);

    public static FeatureExt UserAgent(string agent)
    {
        var writer = new WireWriter();
        writer.WriteUsVarChar(agent, "USERAGENT");
        return new FeatureExt(FeatureId.UserAgent, writer.ToArray());
    }

    /// <summary>The identifier alone: the data may be a token.</summary>
    public override string ToString() => $"feature 0x{Id:x2} ({Data.Length} bytes)";
}

/// <summary>LOGIN7 ([MS-TDS] 2.2.6.4).</summary>
public sealed class Login7
{
    private const string Name = "LOGIN7";

    /// <summary>The size of the fixed part, up to and including <c>cbSSPILong</c>.</summary>
    public const int FixedPartSize = 94;

    /// <summary>The largest LOGIN7 stream: 128K-1 bytes.</summary>
    public const int MaxLength = (128 * 1024) - 1;

    public TdsVersion TdsVersion { get; set; } = TdsVersion.V7_4;

    public uint PacketSize { get; set; } = Packet.DefaultSize;

    public uint ClientProgVer { get; set; }

    public uint ClientPid { get; set; }

    public uint ConnectionId { get; set; }

    public OptionFlags1 OptionFlags1 { get; set; } =
        OptionFlags1.UseDbOn | OptionFlags1.InitDbFatal | OptionFlags1.SetLangOn;

    public OptionFlags2 OptionFlags2 { get; set; } = OptionFlags2.InitLangFatal | OptionFlags2.OdbcOn;

    public LoginTypeFlags TypeFlags { get; set; }

    public OptionFlags3 OptionFlags3 { get; set; } = OptionFlags3.UnknownCollationHandling;

    public int ClientTimeZone { get; set; }

    public uint ClientLcid { get; set; } = 0x0409;

    public string HostName { get; set; } = "";

    public string UserName { get; set; } = "";

    public string Password { get; set; } = "";

    public string AppName { get; set; } = "";

    public string ServerName { get; set; } = "";

    /// <summary>The client interface library (<c>CltIntName</c>).</summary>
    public string LibraryName { get; set; } = "ironsql";

    public string Language { get; set; } = "";

    public string Database { get; set; } = "";

    /// <summary>6 bytes, usually a MAC address.</summary>
    public byte[] ClientId { get; set; } = new byte[6];

    /// <summary>The first token of integrated authentication.</summary>
    public byte[] Sspi { get; set; } = [];

    public string AttachDbFile { get; set; } = "";

    public string ChangePassword { get; set; } = "";

    public List<FeatureExt> Features { get; set; } = [];

    /// <summary>
    /// Where the password ends in the encoded record: it follows the host and user names. With login-only encryption, only
    /// the first packet of the message is encrypted.
    /// </summary>
    public int PasswordEnd => FixedPartSize + (2 * (HostName.Length + UserName.Length + Password.Length));

    /// <summary>The password obfuscation of LOGIN7: swaps the nibbles, then XORs with 0xA5.</summary>
    public static void ObfuscatePassword(Span<byte> utf16)
    {
        foreach (ref var b in utf16)
        {
            b = (byte)(((b << 4) | (b >> 4)) ^ 0xA5);
        }
    }

    /// <summary>Reverts <see cref="ObfuscatePassword"/>.</summary>
    public static void DeobfuscatePassword(Span<byte> bytes)
    {
        foreach (ref var b in bytes)
        {
            var x = b ^ 0xA5;
            b = (byte)((x << 4) | (x >> 4));
        }
    }

    public byte[] Encode()
    {
        var writer = new WireWriter(1024);
        Encode(writer);
        var bytes = writer.ToArray();
        writer.Clear();
        return bytes;
    }

    /// <summary>Writes the record. The writer then holds the password, obfuscated only.</summary>
    public void Encode(WireWriter writer)
    {
        var useFeatures = Features.Count > 0 && TdsVersion.Is74OrLater;
        var start = writer.Length;
        writer.WriteUInt32LittleEndian(0); // Length, patched at the end.
        writer.WriteUInt32LittleEndian(TdsVersion.Value);
        writer.WriteUInt32LittleEndian(PacketSize);
        writer.WriteUInt32LittleEndian(ClientProgVer);
        writer.WriteUInt32LittleEndian(ClientPid);
        writer.WriteUInt32LittleEndian(ConnectionId);
        writer.WriteByte((byte)OptionFlags1);
        writer.WriteByte((byte)(OptionFlags2 | (Sspi.Length > 0 ? OptionFlags2.IntegratedSecurityOn : 0)));
        writer.WriteByte((byte)TypeFlags);
        writer.WriteByte((byte)(OptionFlags3
            | (useFeatures ? OptionFlags3.Extension : 0)
            | (ChangePassword.Length > 0 ? OptionFlags3.ChangePassword : 0)));
        writer.WriteInt32LittleEndian(ClientTimeZone);
        writer.WriteUInt32LittleEndian(ClientLcid);

        // The OffsetLength block: offsets in bytes, lengths in characters (or bytes for the extension and SSPI).
        var offset = FixedPartSize;
        void Field(int length, int bytes)
        {
            // Behind an SSPI token of 64 KB or more, an offset may not fit: it does not matter for an empty field.
            writer.WriteUInt16LittleEndian(
                length == 0 ? (ushort)Math.Min(offset, ushort.MaxValue) : TdsStrings.ToUInt16(offset, Name, "ib"));
            writer.WriteUInt16LittleEndian(TdsStrings.ToUInt16(length, Name, "cch"));
            offset += bytes;
        }

        void Text(string text) => Field(text.Length, text.Length * 2);

        Text(HostName);
        Text(UserName);
        Text(Password);
        Text(AppName);
        Text(ServerName);
        var extensionOffset = offset;
        Field(useFeatures ? 4 : 0, useFeatures ? 4 : 0);
        Text(LibraryName);
        Text(Language);
        Text(Database);
        if (ClientId.Length != 6)
        {
            throw EncodeException.Field(Name, "ClientID", "not 6 bytes");
        }

        writer.WriteBytes(ClientId);
        var longSspi = Sspi.Length >= ushort.MaxValue;
        Field(longSspi ? ushort.MaxValue : Sspi.Length, Sspi.Length);
        Text(AttachDbFile);
        Text(ChangePassword);
        writer.WriteUInt32LittleEndian(longSspi ? (uint)Sspi.Length : 0);

        writer.WriteUtf16(HostName);
        writer.WriteUtf16(UserName);
        WritePassword(writer, Password);
        writer.WriteUtf16(AppName);
        writer.WriteUtf16(ServerName);
        writer.WriteZeros(useFeatures ? 4 : 0); // ibFeatureExtLong, patched below.
        writer.WriteUtf16(LibraryName);
        writer.WriteUtf16(Language);
        writer.WriteUtf16(Database);
        writer.WriteBytes(Sspi);
        writer.WriteUtf16(AttachDbFile);
        WritePassword(writer, ChangePassword);

        if (useFeatures)
        {
            writer.Patch32(start + extensionOffset, offset);
            foreach (var feature in Features)
            {
                writer.WriteByte(feature.Id);
                writer.WriteLVarByte(feature.Data);
            }

            writer.WriteByte(FeatureId.Terminator);
        }

        writer.Patch32(start, writer.Length - start);
    }

    public static Login7 Decode(ReadOnlySpan<byte> bytes)
    {
        var reader = new TdsReader(bytes);
        var length = reader.ReadUInt32();
        if (length > bytes.Length || length < FixedPartSize)
        {
            throw new WireFormatException($"{Name}: inconsistent length");
        }

        var message = bytes[..(int)length];
        reader = new TdsReader(message);
        reader.Skip(4);
        var login = new Login7
        {
            TdsVersion = new TdsVersion(reader.ReadUInt32()),
            PacketSize = reader.ReadUInt32(),
            ClientProgVer = reader.ReadUInt32(),
            ClientPid = reader.ReadUInt32(),
            ConnectionId = reader.ReadUInt32(),
            OptionFlags1 = (OptionFlags1)reader.ReadByte(),
            OptionFlags2 = (OptionFlags2)reader.ReadByte(),
            TypeFlags = (LoginTypeFlags)reader.ReadByte(),
            OptionFlags3 = (OptionFlags3)reader.ReadByte(),
            ClientTimeZone = reader.ReadInt32(),
            ClientLcid = reader.ReadUInt32(),
        };

        login.HostName = ReadText(message, ref reader);
        login.UserName = ReadText(message, ref reader);
        login.Password = ReadPassword(message, ref reader);
        login.AppName = ReadText(message, ref reader);
        login.ServerName = ReadText(message, ref reader);
        int extensionOffset = reader.ReadUInt16();
        int extensionLength = reader.ReadUInt16();
        login.LibraryName = ReadText(message, ref reader);
        login.Language = ReadText(message, ref reader);
        login.Database = ReadText(message, ref reader);
        login.ClientId = reader.ReadBytes(6).ToArray();
        int sspiOffset = reader.ReadUInt16();
        long sspiLength = reader.ReadUInt16();
        login.AttachDbFile = ReadText(message, ref reader);
        login.ChangePassword = ReadPassword(message, ref reader);
        var sspiLong = reader.ReadUInt32();
        if (sspiLength == ushort.MaxValue && sspiLong > 0)
        {
            sspiLength = sspiLong;
        }

        login.Sspi = Slice(message, sspiOffset, sspiLength).ToArray();

        if ((login.OptionFlags3 & OptionFlags3.Extension) != 0 && extensionLength >= 4)
        {
            var featureOffset = new TdsReader(Slice(message, extensionOffset, 4)).ReadUInt32();
            if (featureOffset != 0)
            {
                login.Features = ReadFeatures(Slice(message, featureOffset, Math.Max(0, length - (long)featureOffset)));
            }
        }

        return login;
    }

    /// <summary>What identifies the login, without its secrets.</summary>
    public override string ToString() =>
        $"LOGIN7 {{ version {TdsVersion}, user {UserName}, host {HostName}, app {AppName}, database {Database} }}";

    private static List<FeatureExt> ReadFeatures(ReadOnlySpan<byte> block)
    {
        var features = new List<FeatureExt>();
        var reader = new TdsReader(block).Split(block.Length);
        while (true)
        {
            var id = reader.ReadByte();
            if (id == FeatureId.Terminator)
            {
                return features;
            }

            features.Add(new FeatureExt(id, reader.ReadLVarByte().ToArray()));
        }
    }

    private static ReadOnlySpan<byte> Slice(ReadOnlySpan<byte> message, long offset, long length) =>
        offset + length <= message.Length
            ? message.Slice((int)offset, (int)length)
            : throw new WireFormatException($"{Name}: field out of bounds");

    private static string ReadText(ReadOnlySpan<byte> message, ref TdsReader reader)
    {
        int offset = reader.ReadUInt16();
        return TdsStrings.DecodeUtf16(Slice(message, offset, reader.ReadUInt16() * 2));
    }

    private static string ReadPassword(ReadOnlySpan<byte> message, ref TdsReader reader)
    {
        int offset = reader.ReadUInt16();
        var bytes = Slice(message, offset, reader.ReadUInt16() * 2).ToArray();
        DeobfuscatePassword(bytes);
        var password = TdsStrings.DecodeUtf16(bytes);
        CryptographicOperations.ZeroMemory(bytes);
        return password;
    }

    private static void WritePassword(WireWriter writer, string password)
    {
        var start = writer.Length;
        writer.WriteUtf16(password);
        ObfuscatePassword(writer.Patch(start, writer.Length - start));
    }
}
