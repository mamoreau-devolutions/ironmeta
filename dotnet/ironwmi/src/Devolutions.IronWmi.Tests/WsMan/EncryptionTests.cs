using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class EncryptionTests
{
    [Fact]
    public void Roundtrip()
    {
        var body = Encryption.Encode(Encryption.Protocol.Spnego, 5, [1, 2, 3], "sealed--x"u8);
        var parsed = Encryption.Decode(body);
        Assert.Equal(new byte[] { 1, 2, 3 }, parsed.Signature.ToArray());
        Assert.Equal("sealed--x"u8.ToArray(), parsed.Sealed.ToArray());
        Assert.Equal(5, parsed.PlainLength);
        Assert.Contains("HTTP-Kerberos-session-encrypted", Encryption.ContentType(Encryption.Protocol.Kerberos));
    }

    [Fact]
    public void EncodesTheRustFraming()
    {
        var body = Encryption.Encode(Encryption.Protocol.Kerberos, 12, [0xAA], [0xBB, 0xCC]);
        var expected = Encoding.ASCII.GetBytes(
                "--Encrypted Boundary\r\n\tContent-Type: application/HTTP-Kerberos-session-encrypted\r\n"
                + "\tOriginalContent: type=application/soap+xml;charset=UTF-8;Length=12\r\n"
                + "--Encrypted Boundary\r\n\tContent-Type: application/octet-stream\r\n")
            .Concat(new byte[] { 1, 0, 0, 0, 0xAA, 0xBB, 0xCC })
            .Concat(Encoding.ASCII.GetBytes("--Encrypted Boundary--\r\n"))
            .ToArray();
        Assert.Equal(expected, body);
        Assert.Equal(
            "multipart/encrypted;protocol=\"application/HTTP-CredSSP-session-encrypted\";boundary=\"Encrypted Boundary\"",
            Encryption.ContentType(Encryption.Protocol.CredSsp));
    }

    [Fact]
    public void DecodesEveryPart()
    {
        var first = Encryption.Encode(Encryption.Protocol.CredSsp, 3, [1], [2, 2]);
        var second = Encryption.Encode(Encryption.Protocol.CredSsp, 4, [3, 3], [4]);

        // multipart/x-multi-encrypted: the parts follow one another, the closing boundary only at the end.
        var head = first.AsSpan(0, first.Length - "--Encrypted Boundary--\r\n".Length).ToArray();
        var parts = Encryption.DecodeAll(head.Concat(second).ToArray());
        Assert.Equal(2, parts.Count);
        Assert.Equal([1], parts[0].Signature.ToArray());
        Assert.Equal([2, 2], parts[0].Sealed.ToArray());
        Assert.Equal(3, parts[0].PlainLength);
        Assert.Equal([3, 3], parts[1].Signature.ToArray());
        Assert.Equal([4], parts[1].Sealed.ToArray());
        Assert.Equal(4, parts[1].PlainLength);
        Assert.Throws<WsManException>(() => Encryption.DecodeAll("no parts"u8.ToArray()));
    }

    [Theory]
    [InlineData("")]
    [InlineData("Length=")]
    [InlineData("Length=5")]
    [InlineData("Length=x\r\n")]
    [InlineData("Length=99999999999999999999999\r\n")]
    [InlineData("Length=4294967296\r\napplication/octet-stream\r\n\u0001\u0000\u0000\u0000abc--Encrypted Boundary")]
    [InlineData("Length=5\r\n")]
    [InlineData("Length=5\r\napplication/octet-stream\r\n")]
    [InlineData("Length=5\r\napplication/octet-stream\r\n\u0001\u0000\u0000")]
    [InlineData("Length=5\r\napplication/octet-stream\r\n\u0009\u0000\u0000\u0000abc--Encrypted Boundary")]
    [InlineData("Length=5\r\napplication/octet-stream\r\n\u0001\u0000\u0000\u0000abc")]
    [InlineData("Length=5\r\napplication/octet-stream\r\n\u00ff\u00ff\u00ff\u00ffabc--Encrypted Boundary")]
    public void MalformedBodiesAreRefused(string text)
    {
        var body = Encoding.Latin1.GetBytes(text);
        var e = Assert.ThrowsAny<WireFormatException>(() => Encryption.Decode(body));
        Assert.IsType<WsManException>(e);
        Assert.ThrowsAny<WireFormatException>(() => Encryption.DecodeAll(body));
    }

    [Fact]
    public void TheSignatureLengthIsCheckedAgainstThePart()
    {
        // The signature must fit before the closing boundary is looked for after it.
        var body = Encoding.Latin1.GetBytes("Length=5\r\napplication/octet-stream\r\n\u0004\u0000\u0000\u0000ab--xy--Encrypted Boundary");
        var part = Encryption.Decode(body);
        Assert.Equal("ab--"u8.ToArray(), part.Signature.ToArray());
        Assert.Equal("xy"u8.ToArray(), part.Sealed.ToArray());
        Assert.Throws<WsManException>(() => Encryption.Decode(
            Encoding.Latin1.GetBytes("Length=5\r\napplication/octet-stream\r\n\u0020\u0000\u0000\u0000ab--Encrypted Boundary")));
    }

    [Fact]
    public void RandomBodiesOnlyThrowWireFormatException()
    {
        var random = new Random(2);
        var seed = Encryption.Encode(Encryption.Protocol.Spnego, 10, [1, 2, 3, 4], [5, 6, 7, 8, 9]);
        for (var i = 0; i < 5000; i++)
        {
            var body = (byte[])seed.Clone();
            for (var j = random.Next(1, 4); j > 0; j--)
            {
                body[random.Next(body.Length)] = (byte)random.Next(256);
            }

            var cut = body.AsMemory(0, random.Next(body.Length + 1));
            try
            {
                Encryption.DecodeAll(cut);
            }
            catch (WireFormatException)
            {
            }
        }
    }
}
