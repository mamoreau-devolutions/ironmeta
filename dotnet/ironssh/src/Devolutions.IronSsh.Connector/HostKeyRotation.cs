using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;

namespace Devolutions.IronSsh.Connector;

/// <summary>
/// Host key rotation (OpenSSH <c>PROTOCOL</c>, section 2.5): after authentication the server lists all its host keys, and
/// the client asks it to prove that it holds the ones it does not know.
/// </summary>
internal static class HostKeyRotation
{
    /// <summary>The global request that lists the server's host keys (no reply).</summary>
    public const string ListRequest = "hostkeys-00@openssh.com";

    /// <summary>The global request that asks the server to sign with some of them.</summary>
    public const string ProveRequest = "hostkeys-prove-00@openssh.com";

    /// <summary>The most keys a list may hold; OpenSSH servers have a handful.</summary>
    private const int MaxKeys = 64;

    /// <summary>A sequence of <c>string</c>s, as both requests and the proof carry them.</summary>
    public static byte[] EncodeStrings(IEnumerable<byte[]> items)
    {
        var writer = new WireWriter();
        foreach (var item in items)
        {
            writer.WriteSshBytes(item);
        }

        return writer.ToArray();
    }

    public static List<byte[]> DecodeStrings(ReadOnlySpan<byte> data)
    {
        var reader = new WireReader(data);
        var items = new List<byte[]>();
        while (reader.Remaining > 0)
        {
            if (items.Count == MaxKeys)
            {
                throw SshConnectionException.Protocol("too many host keys");
            }

            items.Add(reader.ReadSshBytes().ToArray());
        }

        return items;
    }

    /// <summary>What a host key signs to prove that it is the server's.</summary>
    public static byte[] DataToSign(byte[] sessionId, byte[] key) =>
        EncodeStrings([Encoding.ASCII.GetBytes(ProveRequest), sessionId, key]);

    /// <summary>Checks the server's proof for one key: with its own algorithm, or SHA-2 for RSA.</summary>
    public static void VerifyProof(HostKey key, byte[] sessionId, byte[] signature)
    {
        var algorithm = ReadAlgorithm(signature);
        key.Verify(algorithm, DataToSign(sessionId, key.Blob), signature);
    }

    private static string ReadAlgorithm(byte[] signature)
    {
        var reader = new WireReader(signature);
        return reader.ReadSshString();
    }
}
