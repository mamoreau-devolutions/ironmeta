using Devolutions.IronLdap.Pdu;
using Xunit;

namespace Devolutions.IronLdap.Tests.Pdu;

public class FilterTests
{
    private static byte[] Encode(Filter filter)
    {
        var writer = new BerWriter();
        filter.Encode(writer);
        return writer.ToArray();
    }

    private static Filter Decode(byte[] bytes)
    {
        var reader = new BerReader(bytes);
        var filter = Filter.Decode(ref reader);
        Assert.True(reader.IsEmpty);
        return filter;
    }

    private static byte[] Hex(string text) => Convert.FromHexString(text.Replace(" ", "", StringComparison.Ordinal));

    /// <summary>
    /// Filters the grammar forbids, refused rather than decoded into a different filter.
    /// </summary>
    [Theory]
    [InlineData("A2 06 87 01 61 87 01 62")] // `not` with two filters (RFC 4511 4.5.1)
    [InlineData("A4 0C 04 02 63 6E 30 06 82 01 61 81 01 62")] // `final` before `any` (4.5.1.7.2)
    [InlineData("A4 0C 04 02 63 6E 30 06 80 01 61 80 01 62")] // two `initial`
    [InlineData("A4 0C 04 02 63 6E 30 06 81 01 61 80 01 62")] // `initial` after `any`
    [InlineData("A4 0C 04 02 63 6E 30 06 82 01 61 82 01 62")] // two `final`
    [InlineData("A4 08 04 02 63 6E 30 02 81 00")] // an empty piece
    [InlineData("A4 06 04 02 63 6E 30 00")] // no piece
    [InlineData("A9 03 83 01 78")] // an extensible match with neither rule nor type (4.5.1.7.7)
    [InlineData("A7 00")] // `present` in the constructed form
    [InlineData("83 00")] // an equality match in the primitive one
    [InlineData("04 00")] // a universal tag
    [InlineData("AA 00")] // an unknown choice
    public void RefusesWhatTheGrammarForbids(string hex) =>
        Assert.Throws<LdapFormatException>(() => Decode(Hex(hex)));

    [Theory]
    [InlineData("A2 03 87 01 61", "(!(a=*))")]
    [InlineData("A4 0C 04 02 63 6E 30 06 80 01 61 82 01 62", "(cn=a*b)")]
    [InlineData("A9 06 82 01 61 83 01 78", "(a:=x)")]
    public void AcceptsTheSameShapesWhenValid(string hex, string text) =>
        Assert.Equal(text, Decode(Hex(hex)).ToString());

    [Theory]
    [InlineData("(cn=Babs Jensen)")]
    [InlineData("(!(cn=Tim Howes))")]
    [InlineData("(&(objectClass=Person)(|(sn=Jensen)(cn=Babs J*)))")]
    [InlineData("(o=univ*of*mich*)")]
    [InlineData("(seeAlso=)")]
    [InlineData("(cn:caseExactMatch:=Fred Flintstone)")]
    [InlineData("(cn:=Betty Rubble)")]
    [InlineData("(sn:dn:2.4.6.8.10:=Barney Rubble)")]
    [InlineData("(o:dn:=Ace Industry)")]
    [InlineData("(:1.2.3:=Wilma Flintstone)")]
    [InlineData("(:dn:2.4.6.8.10:=Dino)")]
    [InlineData("(o=Parens R Us \\28for all your parenthetical needs\\29)")]
    [InlineData("(cn=*\\2a*)")]
    [InlineData("(filename=C:\\5cMyFile)")]
    [InlineData("(sn=Lu\u010Di\u0107)")]
    [InlineData("(sn=\U0001F600)")]
    [InlineData("(sn=\\c2\\85)")]
    [InlineData("(userAccountControl:1.2.840.113556.1.4.803:=2)")]
    [InlineData("(cn=*mid*)")]
    [InlineData("(cn=*end)")]
    [InlineData("(cn=a*b*c)")]
    [InlineData("(cn~=approx)")]
    [InlineData("(age>=21)")]
    [InlineData("(age<=65)")]
    [InlineData("(&)")]
    [InlineData("(|)")]
    [InlineData("(bin=\\00\\00\\00\\04)")]
    public void StringsRoundTrip(string text)
    {
        var filter = Filter.Parse(text);
        Assert.Equal(text, filter.ToString());
        Assert.Equal(text, Decode(Encode(filter)).ToString());
    }

    [Fact]
    public void BinaryValues()
    {
        var filter = Assert.IsType<Filter.EqualityMatch>(Filter.Parse("(bin=\\00\\00\\00\\04)"));
        Assert.Equal([0, 0, 0, 4], filter.Value);

        // Invalid UTF-8 is escaped byte by byte.
        var binary = Filter.Equal("objectGUID", [0xFF, (byte)'a', 0x2A]);
        Assert.Equal("(objectGUID=\\ffa\\2a)", binary.ToString());
        Assert.Equal(Encode(binary), Encode(Filter.Parse(binary.ToString())));
    }

    [Fact]
    public void Shapes()
    {
        Assert.Equal("(cn=admin)", Filter.Parse("cn=admin").ToString());
        Assert.Equal("cn", Assert.IsType<Filter.Present>(Filter.Parse("  (cn=*)  ")).Attribute);
        var substrings = Assert.IsType<Filter.Substrings>(Filter.Parse("(cn=a*b*c)"));
        Assert.Equal("a"u8.ToArray(), substrings.Initial);
        Assert.Equal("b"u8.ToArray(), Assert.Single(substrings.Any));
        Assert.Equal("c"u8.ToArray(), substrings.Final);
        Assert.Equal(
            Filter.AllOf(Filter.Equal("a", "1"), !Filter.Equal("b", "2")).ToString(),
            Filter.Parse("(&(a=1)(!(b=2)))").ToString());
        Assert.Equal("(cn=a\\2a\\29\\28|)", Filter.Parse($"(cn={Filter.Escape("a*)(|")})").ToString());
    }

    [Theory]
    [InlineData("")]
    [InlineData("(")]
    [InlineData("()")]
    [InlineData("(cn)")]
    [InlineData("(cn=a")]
    [InlineData("(cn=a))")]
    [InlineData("(=a)")]
    [InlineData("(cn=a\\4)")]
    [InlineData("(cn=**)")]
    [InlineData("(cn=a\\zz)")]
    [InlineData("(cn=\\+f)")] // RFC 4515 3: exactly two hex digits
    [InlineData("(cn=a(b)")]
    [InlineData("(:=a)")]
    [InlineData("(&(cn=a)")]
    [InlineData("(c n=a)")]
    public void ParseErrors(string text) => Assert.Throws<FilterParseException>(() => Filter.Parse(text));

    [Fact]
    public void ErrorsAreLocated()
    {
        Assert.Equal(10, Assert.Throws<FilterParseException>(() => Filter.Parse("(&(cn=a)(b\\=c))")).Position);
        Assert.Throws<FilterParseException>(() => Filter.Parse("(cn=\uD800)"));
    }

    [Fact]
    public void NestingIsBounded()
    {
        static string Nested(int count) =>
            string.Concat(Enumerable.Repeat("(!", count)) + "(cn=a)" + new string(')', count);

        var deepest = Filter.Parse(Nested(Filter.MaxDepth));
        Assert.Equal(Nested(Filter.MaxDepth), Decode(Encode(deepest)).ToString());
        Assert.Throws<FilterParseException>(() => Filter.Parse(Nested(Filter.MaxDepth + 1)));
        Assert.Throws<ArgumentException>(() => Encode(!deepest));

        var writer = new BerWriter();
        writer.WriteOctetString(BerTag.Context(2, true), Encode(deepest));
        Assert.Throws<LdapFormatException>(() => Decode(writer.ToArray()));
    }

    /// <summary>
    /// The name of an attribute comes from the client too: whatever it holds, the text is not that of another filter.
    /// </summary>
    [Theory]
    [InlineData("a=1)(b")]
    [InlineData("cn~")]
    [InlineData("cn>")]
    [InlineData("cn<")]
    [InlineData("cn:")]
    [InlineData("cn:dn:1.2:")]
    [InlineData("cn\0")]
    [InlineData("a*")]
    [InlineData("a b")]
    [InlineData("a\\29")]
    public void HostileAttributeNames(string name)
    {
        Filter[] filters =
        [
            Filter.Equal(name, "x"),
            new Filter.Present(name),
            new Filter.Substrings(name, "x"u8.ToArray(), [], null),
            new Filter.ExtensibleMatch(null, name, "x"u8.ToArray(), false),
            new Filter.ExtensibleMatch(name, "sn", "x"u8.ToArray(), false),
        ];
        foreach (var filter in filters)
        {
            var text = Filter.AllOf(Decode(Encode(filter))).ToString();
            Assert.Throws<FilterParseException>(() => Filter.Parse(text));
        }

        // The rule named dn is not the mark for the attributes of the DN.
        var rule = new Filter.ExtensibleMatch("dn", "cn", "x"u8.ToArray(), false).ToString();
        Assert.Throws<FilterParseException>(() => Filter.Parse(rule));
    }

    /// <summary>Spaces around a filter are ignored, but not those of an escaped value at its end.</summary>
    [Theory]
    [InlineData(" a ")]
    [InlineData(" ")]
    [InlineData("a\u3000")]
    [InlineData("a\u00A0")]
    public void EscapedValuesKeepTheirSpaces(string value)
    {
        var filter = Assert.IsType<Filter.EqualityMatch>(Filter.Parse($"cn={Filter.Escape(value)}"));
        Assert.Equal(value, System.Text.Encoding.UTF8.GetString(filter.Value));
    }

    /// <summary>What a lenient parse accepts can be sent.</summary>
    [Fact]
    public void LenientNestingIsBounded()
    {
        static string Nested(int count) =>
            string.Concat(Enumerable.Repeat("(!", count)) + "cn=a" + new string(')', count);

        Encode(Filter.ParseLenient(Nested(Filter.MaxDepth)));
        Assert.Throws<FilterParseException>(() => Filter.ParseLenient(Nested(Filter.MaxDepth + 1)));
    }

    [Fact]
    public void KnownVectors()
    {
        // As encoded by OpenLDAP's ldapsearch.
        byte[] expected =
        [
            0xA0, 0x22, 0xA3, 0x13, 0x04, 0x0B, .. "objectClass"u8, 0x04, 0x04, .. "user"u8,
            0xA4, 0x0B, 0x04, 0x02, .. "cn"u8, 0x30, 0x05, 0x80, 0x03, .. "adm"u8,
        ];
        Assert.Equal(expected, Encode(Filter.Parse("(&(objectClass=user)(cn=adm*))")));
        Assert.Equal("(&(objectClass=user)(cn=adm*))", Decode(expected).ToString());
        Assert.Equal([0x87, 0x0B, .. "objectClass"u8], Encode(Filter.MatchAll));
        Assert.Equal(
            Hex("A9 0F 81 03 31 2E 32 82 02 63 6E 83 01 78 84 01 FF"),
            Encode(Filter.Parse("(cn:dn:1.2:=x)")));
    }

    /// <summary>What users write: the forms in Remote Desktop Manager's own tests, and those of other tools.</summary>
    [Theory]
    [InlineData("(&(a=1)(b=2))", "(&(a=1)(b=2))")]
    [InlineData("&(a=*b*)(!c:1.2.840.113556.1.4.803:=2)", "(&(a=*b*)(!(c:1.2.840.113556.1.4.803:=2)))")]
    [InlineData("a:1.2.840.113556.1.4.803:=2", "(a:1.2.840.113556.1.4.803:=2)")]
    [InlineData("(!a=1)", "(!(a=1))")]
    [InlineData("!a=1", "(!(a=1))")]
    [InlineData("!(a=1)", "(!(a=1))")]
    [InlineData(" ( & (a=1)\r\n\t( | (b=2) (!c=x y) ) ) ", "(&(a=1)(|(b=2)(!(c=x y))))")]
    [InlineData("(!(&(a=1)(!b=2)))", "(!(&(a=1)(!(b=2))))")]
    [InlineData("(a= 1 )", "(a= 1 )")]
    public void LenientFilters(string text, string expected) =>
        Assert.Equal(expected, Filter.ParseLenient(text).ToString());

    /// <summary>Nothing is ignored: the filter would match other entries than its author means.</summary>
    [Theory]
    [InlineData("(&(a=1)((b=2)(!c=3)))")]
    [InlineData("((a=1))")]
    [InlineData("&(a=1")]
    [InlineData("(&(a=1)")]
    [InlineData("&(a=1)b=2")]
    [InlineData("(a=1)(b=2)")]
    [InlineData("!!a=1")]
    [InlineData("asdf(sdf")]
    [InlineData("!")]
    [InlineData("")]
    public void LenientFiltersRefuseTheRest(string text) =>
        Assert.Throws<FilterParseException>(() => Filter.ParseLenient(text));

    [Theory]
    [InlineData("&(a=1)(b=2)")]
    [InlineData("(!a=1)")]
    [InlineData("(& (a=1))")]
    public void StrictFiltersStayStrict(string text) =>
        Assert.Throws<FilterParseException>(() => Filter.Parse(text));
}
