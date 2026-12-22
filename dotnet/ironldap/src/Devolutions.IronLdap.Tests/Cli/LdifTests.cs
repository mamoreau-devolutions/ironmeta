using System.Text;
using Devolutions.IronLdap.Cli;
using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Cli;

public class LdifTests
{
    [Fact]
    public void ByteOrderMark()
    {
        var record = Assert.Single(Ldif.Parse("\uFEFFdn: CN=Bob,DC=x\nchangetype: delete\n"));
        Assert.Equal(new DelRequest("CN=Bob,DC=x"), record);
    }

    [Theory]
    [InlineData("\n")]
    [InlineData("\r\n")]
    public void Records(string end)
    {
        const string Text = """
            version: 1
            # a comment
             that goes on
            dn: CN=Bob,DC=example,DC=com
            objectClass: user
            description:: aGVsbG8g
            descr
             iption: world

            dn: CN=Bob,DC=example,DC=com
            changetype: modify
            add: mail
            mail: bob@example.com
            -
            delete: title
            -

            dn: CN=Bob,DC=example,DC=com
            changetype: modrdn
            newrdn: CN=Robert
            deleteoldrdn: 1

            dn: CN=Robert,DC=example,DC=com
            changetype: delete
            """;
        var records = Ldif.Parse(Text.ReplaceLineEndings(end));
        Assert.Equal(4, records.Count);
        var add = Assert.IsType<AddRequest>(records[0]);
        Assert.Equal(["hello ", "world"], add.Attributes[1].Values.Select(Encoding.UTF8.GetString));
        var modify = Assert.IsType<ModifyRequest>(records[1]);
        Assert.Equal([ModifyOperation.Add, ModifyOperation.Delete], modify.Changes.Select(c => c.Operation));
        Assert.Empty(modify.Changes[1].Modification.Values);
        Assert.Equal(new ModifyDnRequest("CN=Bob,DC=example,DC=com", "CN=Robert", true), records[2]);
        Assert.Equal(new DelRequest("CN=Robert,DC=example,DC=com"), records[3]);
    }

    [Theory]
    [InlineData("cn: x", "starts with dn:")]
    [InlineData("dn CN=x", "no `:`")]
    [InlineData("dn:: a", "invalid base64")]
    [InlineData("dn:: //8=", "not UTF-8")]
    [InlineData("dn: CN=x\ncontrol: 1.2.3 true\nchangetype: delete", "controls are not supported")]
    [InlineData("dn: CN=x\ncn: x\nchangetype: add", "changetype must follow dn")]
    [InlineData("dn: CN=x\njpegPhoto:< file:///x", "URL values")]
    [InlineData("dn: CN=x\nchangetype: delete\ncn: x", "in a delete")]
    [InlineData("dn: CN=x\nchangetype: modify\nremove: cn", "unknown modification remove")]
    [InlineData("dn: CN=x\nchangetype: modify\nadd: cn\nsn: x", "sn in a change of cn")]
    [InlineData("dn: CN=x\nchangetype: modrdn\nnewrdn: CN=y", "needs deleteoldrdn")]
    [InlineData("dn: CN=x\nchangetype: modrdn\nnewrdn: CN=y\ndeleteoldrdn: yes", "is 0 or 1")]
    [InlineData("dn: CN=x\nchangetype: other", "unknown changetype other")]
    public void Malformed(string text, string message)
    {
        var error = Assert.Throws<FormatException>(() => Ldif.Parse($"\n\n{text}"));
        Assert.StartsWith("record at line 3: ", error.Message, StringComparison.Ordinal);
        Assert.Contains(message, error.Message, StringComparison.Ordinal);
    }

    [Fact]
    public void SafeStringsAreAscii()
    {
        Assert.Equal("plain: text", Print("plain: text", false));
        Assert.Equal("", Print("", false));
        Assert.All(
            new[] { "Zo\u00EB", "\u00C9lise", " a", "a ", ":a", "<a", "a\nb" },
            value => Assert.Null(Print(value, false)));
        Assert.Equal("Zo\u00EB", Print("Zo\u00EB", true));
        Assert.Null(Tool.Printable([0xFF], true));

        static string? Print(string value, bool isUnicode) =>
            Tool.Printable(Encoding.UTF8.GetBytes(value), isUnicode);
    }
}
