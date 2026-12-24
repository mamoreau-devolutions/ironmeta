using System.Globalization;

using Devolutions.IronMeta.Core;

namespace Devolutions.IronGpo.Pdu;

/// <summary><c>gpt.ini</c>, in the folder of a policy.</summary>
public sealed class GptIni
{
    private const string General = "General";
    private const string VersionKey = "Version";

    private GpoVersion _version;

    /// <summary>That of a new policy.</summary>
    public GptIni(GpoVersion version)
    {
        Ini = new IniFile(TextEncoding.Ansi);
        Version = version;
    }

    private GptIni(IniFile ini, GpoVersion version)
    {
        Ini = ini;
        _version = version;
    }

    /// <summary>All that is in the file.</summary>
    public IniFile Ini { get; }

    public GpoVersion Version
    {
        get => _version;
        set
        {
            Ini.Set(General, VersionKey, value.ToUInt32().ToString(CultureInfo.InvariantCulture));
            _version = value;
        }
    }

    /// <exception cref="WireFormatException">It has no version, which is required, or is not text.</exception>
    public static GptIni Parse(ReadOnlySpan<byte> bytes)
    {
        var ini = IniFile.Parse(bytes);
        var version = ini.Get(General, VersionKey) ?? throw new WireFormatException("gpt.ini has no version.");
        return new GptIni(ini, GpoVersion.Parse(version));
    }

    public byte[] ToBytes() => Ini.ToBytes();
}
