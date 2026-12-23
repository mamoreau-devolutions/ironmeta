using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>Instances as CIM-XML text: the vector and cases of Rust's <c>tests/cim_xml.rs</c>.</summary>
public class CimXmlTextTests
{
    private static InstanceType Create(params (string Name, CimType Type, CimValue? Value)[] properties)
    {
        var instance = InstanceType.OfClass(new ClassPart
        {
            Name = "Iw_All",
            Properties = [.. properties.Select((p, i) => new Property(p.Name, p.Type.Base, (ushort)i, 0) { CimType = p.Type })],
        });
        foreach (var (name, _, value) in properties)
        {
            if (value is null)
            {
                instance.SetNull(name);
            }
            else
            {
                instance.Set(name, value);
            }
        }

        return instance;
    }

    private static CimType Scalar(CimBaseType type) => new(type, false);

    private static CimType ArrayOf(CimBaseType type) => new(type, true);

    private static CimValue Text(string value) => new CimValue.String(value);

    private static CimValue List(params CimValue[] items) => new CimValue.Array(items);

    [Fact]
    public void EveryType()
    {
        var inner = new CimValue.Object(ObjectBlock.Instance(Create(("Id", Scalar(CimBaseType.String), Text("inner")))));
        var all = Create(
            ("ABoolean", ArrayOf(CimBaseType.Boolean), List(new CimValue.Boolean(true), new CimValue.Boolean(false))),
            ("AObject", ArrayOf(CimBaseType.Object), List(inner, inner)),
            ("AReal64", ArrayOf(CimBaseType.Real64), List(
                new CimValue.Real64(0.1), new CimValue.Real64(1e300), new CimValue.Real64(-2.5e-7), new CimValue.Real64(0))),
            ("AReference", ArrayOf(CimBaseType.Reference), List(
                Text("\\\\srv\\root\\cimv2:Win32_Process.Handle=\"4\""), Text("Win32_X=@"))),
            ("AString", ArrayOf(CimBaseType.String), List(Text(""), Text("a b"), Text("<"))),
            ("AUint8", ArrayOf(CimBaseType.Uint8), List(new CimValue.Uint8(1), new CimValue.Uint8(255))),
            ("PBoolean", Scalar(CimBaseType.Boolean), new CimValue.Boolean(true)),
            ("PChar16", Scalar(CimBaseType.Char16), new CimValue.Char16(65)),
            ("PDateTime", Scalar(CimBaseType.DateTime), Text("20261220084529.557429-300")),
            ("PNull", Scalar(CimBaseType.String), null),
            ("PObject", Scalar(CimBaseType.Object), inner),
            ("PReal32", Scalar(CimBaseType.Real32), new CimValue.Real32(1.5f)),
            ("PReference", Scalar(CimBaseType.Reference), Text("Win32_Service.Name=\"a\\\"b\\\\c\",Number=-5,Flag=TRUE")),
            ("PSint64", Scalar(CimBaseType.Sint64), new CimValue.Sint64(long.MinValue)),
            ("PSint8", Scalar(CimBaseType.Sint8), new CimValue.Sint8(-5)),
            ("PString", Scalar(CimBaseType.String), Text("line1\r\nline2\t & <x> \"q\" ']]> \u00e9 ")),
            ("PUint32", Scalar(CimBaseType.Uint32), new CimValue.Uint32(uint.MaxValue)),
            ("PUint64", Scalar(CimBaseType.Uint64), new CimValue.Uint64(ulong.MaxValue)));
        var expected = File.ReadAllText(System.IO.Path.Combine(AppContext.BaseDirectory, "vectors", "wmio", "cim_xml.xml"));
        Assert.Equal(
            expected.ReplaceLineEndings("\n").TrimEnd(),
            all.ToCimXml().Replace("<PROPERTY", "\n<PROPERTY", StringComparison.Ordinal));
    }

    [Theory]
    [InlineData("Win32_X", """<CLASSNAME NAME="Win32_X"></CLASSNAME>""")]
    [InlineData(
        "Win32_X='a:b'",
        """<INSTANCENAME CLASSNAME="Win32_X"><KEYVALUE VALUETYPE="string">a:b</KEYVALUE></INSTANCENAME>""")]
    [InlineData(
        "root/cimv2:Win32_X.A=1",
        """<LOCALINSTANCEPATH><LOCALNAMESPACEPATH><NAMESPACE NAME="root"></NAMESPACE><NAMESPACE NAME="cimv2"></NAMESPACE></LOCALNAMESPACEPATH><INSTANCENAME CLASSNAME="Win32_X"><KEYBINDING NAME="A"><KEYVALUE VALUETYPE="numeric">1</KEYVALUE></KEYBINDING></INSTANCENAME></LOCALINSTANCEPATH>""")]
    [InlineData(
        @"\\.\root:Win32_X",
        """<CLASSPATH><NAMESPACEPATH><HOST>.</HOST><LOCALNAMESPACEPATH><NAMESPACE NAME="root"></NAMESPACE></LOCALNAMESPACEPATH></NAMESPACEPATH><CLASSNAME NAME="Win32_X"></CLASSNAME></CLASSPATH>""")]
    public void References(string path, string expected) => Assert.Equal(
        $"""<INSTANCE CLASSNAME="Iw_All"><PROPERTY.REFERENCE NAME="R"><VALUE.REFERENCE>{expected}</VALUE.REFERENCE></PROPERTY.REFERENCE></INSTANCE>""",
        Create(("R", Scalar(CimBaseType.Reference), Text(path))).ToCimXml());

    [Fact]
    public void NoPaths()
    {
        foreach (var path in new[]
        {
            "", @"\\", @"\\srv", @"\\srv\root", "A.", "A.B", "A.B=", "A.B=x", "A.B=\"x", "A.B=\"x\\", "A.B=\"x\"y", "A.B=1,", "A=",
            "A=@x", ":", "a b", "A.B=\"\u00e9", "\u00e9\"", "\\\\\u00e9\"",
        })
        {
            var instance = Create(("R", Scalar(CimBaseType.Reference), Text(path)));
            Assert.True(Record.Exception(() => instance.ToCimXml()) is EncodeException, path);
        }
    }

    [Fact]
    public void WhatXmlCannotHold()
    {
        foreach (var (type, value) in new (CimBaseType, CimValue)[]
        {
            (CimBaseType.String, Text("a\u0001b")),
            (CimBaseType.String, Text("\ud800")),
            (CimBaseType.Char16, new CimValue.Char16(0xD800)),
            (CimBaseType.Char16, new CimValue.Char16(0)),
            (CimBaseType.Real32, new CimValue.Real32(float.PositiveInfinity)),
            (CimBaseType.Real64, new CimValue.Real64(double.NaN)),
        })
        {
            var instance = Create(("V", Scalar(type), value));
            Assert.Throws<EncodeException>(() => instance.ToCimXml());
        }
    }
}
