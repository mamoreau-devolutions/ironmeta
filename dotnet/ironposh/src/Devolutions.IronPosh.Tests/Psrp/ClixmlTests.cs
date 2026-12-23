using System.Net;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Xunit;

namespace Devolutions.IronPosh.Tests.Psrp;

public class ClixmlTests
{
    public static TheoryData<PsValue, string> Primitives => new()
    {
        { PsValue.Null, "<Nil />" },
        { "test", "<S>test</S>" },
        { "", "<S></S>" },
        { "  \t\r\n", "<S>  _x0009__x000D__x000A_</S>" },
        { "a<b>&\"c\"", "<S>a&lt;b&gt;&amp;\"c\"</S>" },
        { "_x000A_", "<S>_x005F_x000A_</S>" },
        { "\ud83d\ude00\u0001é", "<S>_xD83D__xDE00__x0001_é</S>" },
        { true, "<B>true</B>" },
        { false, "<B>false</B>" },
        { 'a', "<C>97</C>" },
        { (byte)200, "<By>200</By>" },
        { (sbyte)-5, "<SB>-5</SB>" },
        { (short)-300, "<I16>-300</I16>" },
        { ushort.MaxValue, "<U16>65535</U16>" },
        { 42, "<I32>42</I32>" },
        { uint.MaxValue, "<U32>4294967295</U32>" },
        { long.MinValue, "<I64>-9223372036854775808</I64>" },
        { ulong.MaxValue, "<U64>18446744073709551615</U64>" },
        { 1.5f, "<Sg>1.5</Sg>" },
        { double.PositiveInfinity, "<Db>INF</Db>" },
        { 0.1, "<Db>0.1</Db>" },
        { 12.50m, "<D>12.50</D>" },
        { new DateTime(2024, 2, 29, 1, 2, 3, DateTimeKind.Utc), "<DT>2024-02-29T01:02:03Z</DT>" },
        { new TimeSpan(1, 2, 3, 4), "<TS>P1DT2H3M4S</TS>" },
        { new byte[] { 1, 2, 3 }, "<BA>AQID</BA>" },
        { Guid.Parse("0F5D0C40-7C1A-4F54-8F4A-6C0F4A9B2D11"), "<G>0f5d0c40-7c1a-4f54-8f4a-6c0f4a9b2d11</G>" },
        { new Uri("https://example.com/a?b=c"), "<URI>https://example.com/a?b=c</URI>" },
        { new Version(2, 3), "<Version>2.3</Version>" },
        { PsPrimitive.Xml("<a b=\"c\" />"), "<XD>&lt;a b=\"c\" /&gt;</XD>" },
        { PsPrimitive.ScriptBlock("$_"), "<SBK>$_</SBK>" },
    };

    [Theory]
    [MemberData(nameof(Primitives))]
    public void Primitives_have_the_text_of_PowerShell(PsValue value, string xml)
    {
        Assert.Equal(xml, ClixmlWriter.Write(value));
        var read = ClixmlReader.Read(xml);
        Assert.Equal(value, read);
        Assert.Equal(((PsPrimitive)value).Value, ((PsPrimitive)read).Value);
    }

    [Fact]
    public void Primitives_give_values_of_dotnet()
    {
        Assert.Equal(TimeSpan.FromHours(26), PsValue.From(TimeSpan.FromHours(26)).ToClrValue());
        Assert.Equal(1.5f, PsValue.From(1.5f).ToClrValue());
        Assert.Equal(12.50m, PsValue.From(12.50m).ToClrValue());
        Assert.Equal("P9999999999Y", ClixmlReader.Read("<TS>P9999999999Y</TS>").ToClrValue());
        Assert.Null(PsValue.Null.ToClrValue());
    }

    [Theory]
    [InlineData("")]
    [InlineData("text")]
    [InlineData("<S>a")]
    [InlineData("<S>a<S>b</S></S>")]
    [InlineData("<Unknown>1</Unknown>")]
    [InlineData("<I32>1.5</I32>")]
    [InlineData("<I32>4294967296</I32>")]
    [InlineData("<B>yes</B>")]
    [InlineData("<BA>???</BA>")]
    [InlineData("<Ref RefId=\"0\" />")]
    [InlineData("<Ref />")]
    [InlineData("<Obj RefId=\"0\"><TNRef RefId=\"0\" /></Obj>")]
    [InlineData("<Obj RefId=\"0\"><DCT><En><I32 N=\"Key\">1</I32></En></DCT></Obj>")]
    [InlineData("<Obj RefId=\"0\"><MS><What N=\"a\" /></MS></Obj>")]
    [InlineData("<Obj><Ref RefId=\"1\" /></Obj>")]
    [InlineData("<Obj><LST /><Obj><DCT /></Obj></Obj>")]
    [InlineData("<Obj><DCT /><Obj><LST /></Obj></Obj>")]
    [InlineData("<!DOCTYPE S [<!ENTITY a \"b\">]><S>&a;</S>")]
    public void What_is_not_CLIXML_is_an_error(string xml) =>
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(xml));

    [Fact]
    public void Objects_too_deep_are_an_error()
    {
        Assert.NotNull(ClixmlReader.Read(Nested(ClixmlReader.MaxDepth)));
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(Nested(ClixmlReader.MaxDepth + 1)));
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(Nested(100_000)));

        static string Nested(int depth) =>
            string.Concat(Enumerable.Repeat("<Obj><MS><Obj N=\"a\"><LST>", depth / 2))
            + (depth % 2 == 1 ? "<Obj />" : "")
            + string.Concat(Enumerable.Repeat("</LST></Obj></MS></Obj>", depth / 2));
    }

    [Fact]
    public void Text_that_is_not_UTF_8_is_an_error_and_a_byte_order_mark_is_not()
    {
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(new byte[] { 0x3C, 0x53, 0x3E, 0xFF, 0x3C, 0x2F, 0x53, 0x3E }));
        Assert.Equal((PsValue)"a", ClixmlReader.Read((byte[])[0xEF, 0xBB, 0xBF, .. "<S>a</S>"u8]));
    }

    [Fact]
    public void Elements_are_limited()
    {
        var text = "<Obj><LST>" + string.Concat(Enumerable.Repeat("<S/>", 20)) + "</LST><MS><S N=\"a\"/></MS></Obj>";
        Assert.Equal(20, ((PsCollection)ClixmlReader.Read(text, maxElements: 25)).Count);
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(text, maxElements: 24));
        Assert.Throws<PsrpException>(() => ClixmlReader.Read(Encoding.UTF8.GetBytes(text), maxElements: 24));
    }

    /// <summary>With the same hash for all, a message of two megabytes took a minute to read.</summary>
    [Fact]
    public void Keys_that_are_bytes_have_different_hashes()
    {
        var hashes = Enumerable.Range(0, 1000).Select(i => ((PsValue)BitConverter.GetBytes(i)).GetHashCode()).ToHashSet();
        Assert.InRange(hashes.Count, 990, 1000);
        Assert.Equal(((PsValue)new byte[] { 1, 2 }).GetHashCode(), ((PsValue)new byte[] { 1, 2 }).GetHashCode());
        var dictionary = new PsDictionary { { new byte[] { 1, 2 }, "a" } };
        Assert.Equal("a", dictionary[(PsValue)new byte[] { 1, 2 }]?.AsString());
    }

    [Fact]
    public void Objects_survive()
    {
        var shared = PsObject.Create(("Name", "shared"));
        var value = PsObject.Create(
            ("Zebra", 1),
            ("apple", PsCollection.ArrayList(1, "two", PsValue.Null, shared)),
            ("Table", new PsDictionary { { 1, "one" }, { "two", shared } }),
            ("Stack", new PsCollection { Kind = PsCollectionKind.Stack }),
            ("Enum", PsObject.Enum("System.DayOfWeek", 2, "Tuesday")),
            ("Note\n", new PsObject { BaseValue = "text", DisplayText = "a\nb" }));
        value.Properties.SetAdapted("Id", 5);
        value.TypeNames = ["Some.Type`1", "System.Object"];

        var read = ClixmlReader.Read(ClixmlWriter.Write(value));

        Assert.True(PsValue.DeepEquals(value, read));
        Assert.Equal(["Id", "Zebra", "apple", "Table", "Stack", "Enum", "Note\n"], ((PsObject)read).Properties.Select(p => p.Name));
        Assert.Same(((PsCollection)read["apple"]!)[3], read["table"]!["TWO"]);
        Assert.Equal(2, read["enum"]!.AsInt32());
        Assert.Equal("Tuesday", read["Enum"]!.ToString());
        Assert.True(((PsObject)read["Enum"]!).IsEnum);
    }

    [Fact]
    public void Objects_may_refer_to_themselves()
    {
        var parent = PsObject.Create(("Name", "parent"));
        var child = PsObject.Create(("Parent", parent));
        parent.Properties.Set("Child", child);

        var read = ClixmlReader.Read(ClixmlWriter.Write(parent));

        Assert.Same(read, read["Child"]!["Parent"]);
        Assert.True(PsValue.DeepEquals(parent, read));
        Assert.NotNull(read.ToString());
    }

    /// <summary>What <c>Get-ItemProperty</c> of Windows PowerShell gives for a key of the registry, shortened.</summary>
    [Fact]
    public void Wrapped_objects_are_one_object()
    {
        var value = Assert.IsType<PsObject>(ClixmlReader.Read(
            """
            <Obj RefId="0"><TN RefId="0"><T>System.Management.Automation.PSCustomObject</T><T>System.Object</T></TN><ToString>text</ToString>
            <Obj RefId="1"><TNRef RefId="0" /><MS><Obj N="Lines" RefId="2"><LST><S>one</S></LST></Obj><I32 N="Number">1</I32><Ref N="Me" RefId="1" /></MS></Obj>
            <MS><Ref N="Lines" RefId="2" /><I32 N="Number">2</I32><S N="More">x</S></MS></Obj>
            """));
        Assert.Equal(("text", 2, "x"), (value.ToString(), value["Number"]!.AsInt32(), value["More"]!.AsString()));
        Assert.Equal("one", Assert.Single((PsCollection)value["Lines"]!).AsString());
        Assert.Same(value, value["Me"]);
        Assert.Equal("System.Management.Automation.PSCustomObject", value.TypeNames[0]);
    }

    /// <summary>PowerShell refers to an object that it already wrote when that is wrapped later.</summary>
    [Fact]
    public void Wrapped_references_are_read()
    {
        var list = (PsCollection)ClixmlReader.Read(
            """
            <Obj RefId="0"><LST><Obj RefId="1"><TN RefId="0"><T>A</T></TN><MS><I32 N="x">1</I32></MS></Obj><Obj RefId="2"><Ref RefId="1" /><MS><I32 N="y">2</I32></MS></Obj>
            <Obj RefId="3"><DCT><En><S N="Key">k</S><S N="Value">v</S></En></DCT></Obj><Obj RefId="4"><Ref RefId="3" /></Obj>
            <Obj RefId="5"><QUE><I32>5</I32></QUE></Obj><Obj RefId="6"><Obj RefId="7"><Ref RefId="5" /></Obj><MS><I32 N="note">3</I32></MS></Obj></LST></Obj>
            """);
        Assert.Null(list[0]["y"]);
        Assert.Equal((1, 2, "A"), (list[1]["x"]!.AsInt32(), list[1]["y"]!.AsInt32(), ((PsObject)list[1]).TypeNames[0]));
        Assert.Equal("v", Assert.IsType<PsDictionary>(list[3])["k"]!.AsString());
        var queue = Assert.IsType<PsCollection>(list[5]);
        Assert.Equal((PsCollectionKind.Queue, 5, 3), (queue.Kind, queue[0].AsInt32(), queue["note"]!.AsInt32()));
    }

    [Fact]
    public void Wrapped_references_do_not_multiply_without_end()
    {
        var items = string.Concat(Enumerable.Repeat("<Nil />", 20_000));
        var wrappers = string.Concat(Enumerable.Repeat("<Obj><Ref RefId=\"1\" /></Obj>", 20_000));
        Assert.Throws<PsrpException>(() => ClixmlReader.Read($"<Obj><LST><Obj RefId=\"1\"><LST>{items}</LST></Obj>{wrappers}</LST></Obj>"));

        // An object that wraps itself is only itself.
        Assert.Empty(((PsCollection)ClixmlReader.Read("<Obj RefId=\"1\"><LST /><Ref RefId=\"1\" /></Obj>")));
    }

    [Fact]
    public void Different_values_are_not_equal()
    {
        var left = new PsDictionary { { 1, PsObject.Create(("a", 1)) }, { 2, PsObject.Create(("a", 2)) } };
        var same = new PsDictionary { { 2, PsObject.Create(("a", 2)) }, { 1, PsObject.Create(("a", 1)) } };
        var swapped = new PsDictionary { { 1, PsObject.Create(("a", 2)) }, { 2, PsObject.Create(("a", 1)) } };

        Assert.True(PsValue.DeepEquals(left, same));
        Assert.False(PsValue.DeepEquals(left, swapped));
        Assert.False(PsValue.DeepEquals(PsObject.Create(("a", 1)), PsObject.Create(("a", 1L))));
        Assert.False(PsValue.DeepEquals(PsObject.Create(("a", 1)), PsObject.Create(("A", 1))));
        Assert.False(PsValue.DeepEquals(null, PsValue.Null));
    }

    [Fact]
    public void Type_names_are_written_once()
    {
        var xml = ClixmlWriter.Write(PsCollection.Array(PsCollection.Array(1), PsCollection.Array(2)));
        Assert.Equal(2, xml.Split("<TNRef RefId=\"0\" />").Length - 1);
        Assert.Single(xml.Split("<TN ")[1..]);
    }

    [Fact]
    public void Values_come_from_dotnet_objects()
    {
        var value = PsValue.From(new Dictionary<string, object?>
        {
            ["Names"] = new[] { "a", "b" },
            ["Day"] = DayOfWeek.Tuesday,
            ["None"] = null,
        });

        Assert.Equal(["a", "b"], Assert.IsType<PsCollection>(value["names"]).Select<PsValue, string?>(v => v.AsString()));
        Assert.Equal(2, value["Day"]!.AsInt32());
        Assert.True(value["None"]!.IsNull);
        Assert.Throws<NotSupportedException>(() => PsValue.From(new object()));
    }

    [Fact]
    public void Output_of_a_real_session_is_read()
    {
        var folder = ClixmlReader.Read(Vectors.Text("directory_info.xml"));

        Assert.True(((PsObject)folder).Is("System.IO.DirectoryInfo"));
        Assert.Equal("ADMF", folder.ToString());
        Assert.Equal(@"C:\Users\Administrator\Documents\ADMF", folder["FullName"]!.AsString());
        Assert.True(folder["Exists"]!.AsBoolean());
        Assert.Equal(
            new DateTime(2023, 8, 31, 18, 40, 37, DateTimeKind.Utc).AddTicks(592148),
            folder["CreationTimeUtc"]!.ToClrValue());
        Assert.Equal("C", folder["PSDrive"]!["Name"]!.AsString());
        Assert.Same(folder["PSDrive"], ((PsCollection)folder["PSProvider"]!["Drives"]!)[0]);
        Assert.True(PsValue.DeepEquals(folder, ClixmlReader.Read(ClixmlWriter.Write(folder))));
    }

    [Fact]
    public void Completions_of_a_real_session_are_read()
    {
        var completion = ClixmlReader.Read(Vectors.Text("command_completion.xml"));

        Assert.Equal(7, completion["ReplacementLength"]!.AsInt32());
        var matches = Assert.IsType<PsCollection>(completion["CompletionMatches"]);
        Assert.Equal(7, matches.Count);
        Assert.Equal("Get-ServerBpaResult", matches[0]["CompletionText"]!.AsString());
        Assert.Equal("\r\nGet-ServerBpaResult \r\n", matches[0]["ToolTip"]!.AsString());
        Assert.All<PsValue>(matches, m => Assert.True(((PsObject)m).Is("System.Management.Automation.CompletionResult")));
    }

    [Fact]
    public void Documents_have_several_values()
    {
        const string Text = "#< CLIXML\r\n<Objs Version=\"1.1.0.1\" xmlns=\"http://schemas.microsoft.com/powershell/2004/04\">"
            + "<S S=\"Error\">bad_x000D__x000A_</S><Obj S=\"progress\" RefId=\"0\"><MS><I32 N=\"a\">1</I32></MS></Obj></Objs>";
        var values = ClixmlReader.ReadDocument(Text);
        Assert.Equal("bad\r\n", values[0].AsString());
        Assert.Equal(1, values[1]["a"]!.AsInt32());
        Assert.Throws<PsrpException>(() => ClixmlReader.ReadDocument("<S>a</S>"));
    }

    [Fact]
    public void Credentials_need_the_session_key()
    {
        var value = PsValue.From(new NetworkCredential("user", "p\u00e4ss", "DOMAIN"));
        Assert.True(ClixmlWriter.HasSecureString(PsCollection.Array(value)));
        Assert.False(ClixmlWriter.HasSecureString(PsCollection.Array("a")));
        Assert.Throws<InvalidOperationException>(() => ClixmlWriter.Write(value));

        using var key = SessionKey.Generate();
        var xml = ClixmlWriter.Write(value, key);
        var read = PsCredential.TryRead(ClixmlReader.Read(xml, key));

        Assert.Equal(@"DOMAIN\user", read!.UserName);
        Assert.Equal("p\u00e4ss", read.Password.Reveal());
        Assert.Equal("p\u00e4ss", new NetworkCredential("", read.Password.ToSecureString()).Password);
        Assert.DoesNotContain("p\u00e4ss", read.ToString());

        var encrypted = PsCredential.TryRead(ClixmlReader.Read(xml))!.Password;
        Assert.True(encrypted.IsEncrypted);
        Assert.Throws<InvalidOperationException>(encrypted.Reveal);
        using var other = SessionKey.Generate();
        AssertFailsOrDiffers(() => PsCredential.TryRead(ClixmlReader.Read(xml, other))!.Password.Reveal());

        // The padding of the wrong key is valid once in 256 times.
        static void AssertFailsOrDiffers(Func<string> read)
        {
            try
            {
                Assert.NotEqual("p\u00e4ss", read());
            }
            catch (PsrpException)
            {
            }
        }
    }
}
