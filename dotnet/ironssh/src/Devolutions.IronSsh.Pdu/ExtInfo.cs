using System.Text;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronSsh.Pdu;

/// <summary>One extension of <see cref="ExtInfo"/>; the format of its value depends on its name.</summary>
public sealed record Extension(string Name, byte[] Value)
{
    /// <summary>The public key algorithms the server accepts for user authentication, a name-list.</summary>
    public const string ServerSigAlgs = "server-sig-algs";

    /// <summary>Compression algorithms enabled only after authentication.</summary>
    public const string DelayCompression = "delay-compression";

    public const string NoFlowControl = "no-flow-control";

    /// <summary>Whether the server should elevate the session (Windows).</summary>
    public const string Elevation = "elevation";

    public const string PublicKeyHostbound = "publickey-hostbound@openssh.com";

    public const string Ping = "ping@openssh.com";

    /// <summary>An extension whose value is a name-list. It has no length of its own: the value already has one.</summary>
    public static Extension WithNameList(string name, NameList list)
    {
        list.Validate();
        return new Extension(name, Encoding.ASCII.GetBytes(list.ToString()));
    }
}

/// <summary>
/// <c>SSH_MSG_EXT_INFO</c> (RFC 8308), right after the first <see cref="NewKeys"/>, and by a server before
/// <see cref="UserauthSuccess"/>.
/// </summary>
public sealed record ExtInfo(IReadOnlyList<Extension> Extensions) : Message
{
    public override byte Number => MessageNumber.ExtInfo;

    /// <summary>The <c>server-sig-algs</c> list, when present and valid.</summary>
    public NameList? ServerSigAlgs
    {
        get
        {
            try
            {
                return Get(Extension.ServerSigAlgs) is { } extension ? NameList.Parse(extension.Value) : null;
            }
            catch (WireFormatException)
            {
                return null;
            }
        }
    }

    public Extension? Get(string name) => Extensions.FirstOrDefault(e => e.Name == name);

    internal static ExtInfo Read(ref WireReader reader)
    {
        // The count is not trusted for an allocation: each extension takes at least 8 bytes.
        var count = reader.ReadUInt32BigEndian();
        var extensions = new List<Extension>();
        for (uint i = 0; i < count; i++)
        {
            extensions.Add(new Extension(reader.ReadSshString(), reader.ReadSshBytes().ToArray()));
        }

        return new ExtInfo(extensions);
    }

    private protected override void WriteFields(WireWriter writer)
    {
        writer.WriteUInt32BigEndian((uint)Extensions.Count);
        foreach (var extension in Extensions)
        {
            writer.WriteSshString(extension.Name);
            writer.WriteSshBytes(extension.Value);
        }
    }
}
