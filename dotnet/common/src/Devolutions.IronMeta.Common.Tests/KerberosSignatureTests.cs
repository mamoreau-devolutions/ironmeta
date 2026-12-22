using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

public sealed class KerberosSignatureTests
{
    /// <summary>The vectors of RFC 3961 A.1.</summary>
    [Theory]
    [InlineData("012345", "be072631276b1955")]
    [InlineData("password", "78a07b6caf85fa")]
    [InlineData("Rough Consensus, and Running Code", "bb6ed30870b7f0e0")]
    [InlineData("password", "59e4a8ca7c0385c3c37b3f6d2000247cb6e6bd5b3e")]
    [InlineData("MASSACHVSETTS INSTITVTE OF TECHNOLOGY", "db3b0d8f0b061e603282b308a50841229ad798fab9540c1b")]
    [InlineData("Q", "518a54a2 15a8452a 518a54a2 15a8452a 518a54a2 15")]
    [InlineData("ba", "fb25d531 ae897449 9f52fd92 ea9857c4 ba24cf29 7e")]
    [InlineData("kerberos", "6b657262 65726f73")]
    [InlineData("kerberos", "6b657262 65726f73 7b9b5b2b 93132b93")]
    [InlineData("kerberos", "8372c236 344e5f15 50cd0747 e15d62ca 7a5a3bce a4")]
    [InlineData("kerberos", "6b657262 65726f73 7b9b5b2b 93132b93 5c9bdcda d95c9899 c4cae4de e6d6cae4")]
    public void FoldsAsTheRfcDoes(string input, string expected)
    {
        var output = new byte[expected.Replace(" ", "").Length / 2];
        KerberosSignature.Fold(Encoding.ASCII.GetBytes(input), output);
        Assert.Equal(expected.Replace(" ", ""), Convert.ToHexStringLower(output));
    }

    /// <summary>The vectors of RFC 3962 B, whose last step is the key derivation.</summary>
    [Theory]
    [InlineData(1, 16, "42263c6e89f4fc28b8df68ee09799f15")]
    [InlineData(1, 32, "fe697b52bc0d3ce14432ba036a92e65bbb52280990a2fa27883998d72af30161")]
    [InlineData(1200, 16, "4c01cd46d632d01e6dbe230a01ed642a")]
    [InlineData(1200, 32, "55a6ac740ad17b4846941051e1e8b0a7548d93b0ab30a8bc3ff16280382b8c2a")]
    public void DerivesKeysAsTheRfcDoes(int iterations, int length, string expected)
    {
        var key = Rfc2898DeriveBytes.Pbkdf2(
            "password", "ATHENA.MIT.EDUraeburn"u8, iterations, HashAlgorithmName.SHA1, length);
        Assert.Equal(expected, Convert.ToHexStringLower(KerberosSignature.DeriveKey(key, "kerberos"u8)));
    }

    [Fact]
    public void RefusesWhatIsNotAesOrNotTheServers()
    {
        Assert.Throws<NotSupportedException>(() => KerberosSignature.Sign(new byte[24], 1, "data"u8));

        // A client's own token, sent back to it.
        var key = new byte[32];
        var token = KerberosSignature.Sign(key, 1, "data"u8);
        Assert.Equal(KerberosSignature.TokenLength, token.Length);
        Assert.False(KerberosSignature.Verify(key, "data"u8, token));
        token[2] |= 1;
        Assert.False(KerberosSignature.Verify(key, "data"u8, token));
        Assert.False(KerberosSignature.Verify(key, "data"u8, default));
    }
}
