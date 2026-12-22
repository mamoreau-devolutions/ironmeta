using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronSsh.Crypto;
using Devolutions.IronSsh.Pdu;
using static Devolutions.IronSsh.Tests.Crypto.KeyTests;

namespace Devolutions.IronSsh.Tests;

/// <summary>OpenSSH certificates of any kind, which <see cref="UserKey.SignUserCertificate"/> does not issue.</summary>
internal static class TestCertificate
{
    public const uint User = 1;
    public const uint Host = 2;

    public static byte[] Create(
        UserKey key,
        UserKey authority,
        uint kind,
        string[] principals,
        ulong validAfter = 0,
        ulong validBefore = ulong.MaxValue)
    {
        var algorithm = authority.KeyType.SignatureAlgorithms[0];
        return Write(w =>
        {
            w.WriteSshString(key.KeyType.Name + KeyType.CertificateSuffix);
            w.WriteSshBytes(new byte[32]);
            w.WriteBytes(key.PublicKeyBlob.AsSpan(4 + key.KeyType.Name.Length));
            w.WriteUInt64BigEndian(1);
            w.WriteUInt32BigEndian(kind);
            w.WriteSshString("id");
            w.WriteSshBytes(Write(list =>
            {
                foreach (var principal in principals)
                {
                    list.WriteSshBytes(Encoding.UTF8.GetBytes(principal));
                }
            }));
            w.WriteUInt64BigEndian(validAfter);
            w.WriteUInt64BigEndian(validBefore);
            w.WriteSshBytes([]);
            w.WriteSshBytes([]);
            w.WriteSshBytes([]);
            w.WriteSshBytes(authority.PublicKeyBlob);
            w.WriteSshBytes(authority.Sign(algorithm, w.ToArray()));
        });
    }
}
