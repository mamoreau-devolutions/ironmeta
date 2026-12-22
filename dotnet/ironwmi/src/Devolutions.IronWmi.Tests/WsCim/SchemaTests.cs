using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsCim;

public class SchemaTests
{
    private const string Class = """
        <s:Envelope xmlns:s="s"><s:Body><CLASS NAME="Win32_Thing" SUPERCLASS="CIM_Thing">
        <QUALIFIER NAME="dynamic" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PROPERTY NAME="Name" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY NAME="Count" TYPE="uint32"></PROPERTY>
        <PROPERTY NAME="When" TYPE="datetime"></PROPERTY>
        <PROPERTY.ARRAY NAME="Codes" TYPE="uint16"></PROPERTY.ARRAY>
        <PROPERTY.REFERENCE NAME="Owner" REFERENCECLASS="Win32_Account"></PROPERTY.REFERENCE>
        <METHOD NAME="Create" TYPE="uint32"><QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
          <PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
          <PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD></CLASS></s:Body></s:Envelope>
        """;

    [Fact]
    public void ParsesClassAndTypesInstances()
    {
        var schema = Schema.DecodeClass(Class);
        Assert.Equal("Win32_Thing", schema.Name);
        Assert.Equal("CIM_Thing", schema.Superclass);
        Assert.Equal(["Name"], schema.Keys());
        Assert.Equal(CimType.ArrayOf(CimBaseType.Uint16), schema.Property("codes")!.Type);
        Assert.Equal("Win32_Account", schema.Property("Owner")!.Class);
        var create = schema.Method("Create")!;
        Assert.True(create.IsStatic);
        Assert.True(create.Parameters[0].Input && !create.Parameters[0].Output);
        Assert.Equal(CimType.Scalar(CimBaseType.Uint32), create.ReturnType);

        var element = Xml.Parse(
            "<p:Win32_Thing><p:Name>a</p:Name><p:Count>7</p:Count><p:Codes>3</p:Codes>"
            + "<p:When><cim:Datetime>2026-12-20T08:45:29Z</cim:Datetime></p:When></p:Win32_Thing>");
        var typed = schema.TypeInstance(Instance.FromElement(element));
        Assert.Equal(
            [
                ("Name", new CimValue.String("a")),
                ("Count", new CimValue.Uint32(7)),
                ("When", new CimValue.DateTime("20261220084529.000000+000")),
                ("Codes", new CimValue.Array([new CimValue.Uint16(3)])),
            ],
            typed);

        var output = Xml.Parse("<p:Create_OUTPUT><p:ProcessId>42</p:ProcessId><p:ReturnValue>0</p:ReturnValue></p:Create_OUTPUT>");
        Assert.Equal(
            [("ReturnValue", new CimValue.Uint32(0)), ("ProcessId", new CimValue.Uint32(42))],
            create.TypeOutput(Instance.FromElement(output)));

        var instance = TypedInstance.New(schema, Instance.FromElement(element));
        Assert.Equal("Win32_Thing", instance.ClassName);
        Assert.Equal(new CimValue.Uint32(7), instance.Get("count"));
        Assert.Null(instance.Get("Owner"));
    }

    [Fact]
    public void QualifiersAndEmbeddedObjects()
    {
        var schema = ClassSchema.FromElement(Xml.Parse(
            """
            <CLASS NAME="C">
            <PROPERTY NAME="E" TYPE="string"><QUALIFIER NAME="EmbeddedInstance"><VALUE> Win32_X </VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="O" TYPE="string"><QUALIFIER NAME="EmbeddedObject"/></PROPERTY>
            <PROPERTY NAME="K" TYPE="string"><QUALIFIER NAME="KEY"><VALUE>FALSE</VALUE></QUALIFIER></PROPERTY>
            <PROPERTY NAME="D"/>
            <METHOD NAME="M"><PARAMETER.REFARRAY NAME="R"/><PARAMETER NAME="P" PARAMTYPE="sint8"/><X/></METHOD>
            <OTHER/>
            </CLASS>
            """));
        Assert.Equal("Win32_X", schema.Property("E")!.Class);
        Assert.True(schema.Property("E")!.Embedded);
        Assert.True(schema.Property("O")!.Embedded);
        Assert.False(schema.Property("K")!.Key);
        Assert.Equal(CimType.Scalar(CimBaseType.String), schema.Property("D")!.Type);
        Assert.Null(schema.Superclass);
        var method = schema.Method("m")!;
        Assert.Null(method.ReturnType);
        Assert.Equal(CimType.ArrayOf(CimBaseType.Reference), method.Parameters[0].Type);
        Assert.Equal(CimType.Scalar(CimBaseType.Sint8), method.Parameters[1].Type);
        Assert.Equal(2, method.Parameters.Count);

        // An embedded value is not typed.
        var typed = schema.TypeInstance(Instance.FromElement(Xml.Parse("<C><E><V>1</V></E><O>x</O><K>k</K></C>")));
        Assert.Equal([("E", (CimValue?)null), ("O", null), ("K", new CimValue.String("k"))], typed);
    }

    [Theory]
    [InlineData("<s:Envelope><s:Body/></s:Envelope>")]
    [InlineData("<s:Envelope><s:Body><CLASS/></s:Body></s:Envelope>")]
    [InlineData("<s:Envelope><s:Body><CLASS NAME=\"C\"><PROPERTY TYPE=\"string\"/></CLASS></s:Body></s:Envelope>")]
    [InlineData("<s:Envelope><s:Body><CLASS NAME=\"C\"><PROPERTY NAME=\"P\" TYPE=\"wide\"/></CLASS></s:Body></s:Envelope>")]
    [InlineData("<s:Envelope><s:Body><CLASS NAME=\"C\"><METHOD><PARAMETER/></METHOD></CLASS></s:Body></s:Envelope>")]
    public void MalformedClassesAreRefused(string document)
    {
        var e = Assert.ThrowsAny<WireFormatException>(() => Schema.DecodeClass(document));
        Assert.IsType<WsManException>(e);
    }

    [Fact]
    public void TypeNamesAndWqlClasses()
    {
        Assert.Equal("uint32", Schema.CimTypeName(CimBaseType.Uint32));
        Assert.Equal("datetime[]", Schema.CimTypeName(CimType.ArrayOf(CimBaseType.DateTime)));
        Assert.Equal("Win32_Process", Schema.WqlClass("SELECT Name FROM  Win32_Process WHERE Handle = 4"));
        Assert.Equal("A", Schema.WqlClass("select * from\tA"));
        Assert.Null(Schema.WqlClass("SELECT * FROM"));
        Assert.Null(Schema.WqlClass("ASSOCIATORS OF {x}"));
    }

    [Fact]
    public void FromAClassObject()
    {
        static Property Prop(string name, CimType type, ushort order, params Qualifier[] qualifiers) =>
            new(name, type, order, 0) { Qualifiers = [.. qualifiers] };

        static ObjectBlock Signature(params Property[] properties) =>
            ObjectBlock.Class(new ClassType
            {
                Current = new ClassAndMethods { Class = new ClassPart { Name = "__PARAMETERS", Properties = [.. properties] } },
            });

        var input = Signature(
            Prop("Startup", CimBaseType.Object, 1, Qualifier.CimTypeQualifier("object:Win32_ProcessStartup")),
            Prop("CommandLine", CimBaseType.String, 0),
            Prop("Both", CimBaseType.Uint32, 2));
        var output = Signature(
            Prop("ReturnValue", CimBaseType.Uint32, 0),
            Prop("ProcessId", CimBaseType.Uint32, 1),
            Prop("both", CimBaseType.Uint32, 2));
        var classType = new ClassType
        {
            Current = new ClassAndMethods
            {
                Class = new ClassPart
                {
                    Name = "Win32_Process",
                    Derivation = ["CIM_Process", "CIM_LogicalElement"],
                    Properties =
                    [
                        Prop("handle", CimBaseType.String, 0, Qualifier.Flag("key", QualifierFlavor.PropagateToInstance)),
                        Prop("Caption", CimBaseType.String, 1),
                        Prop("Owner", CimBaseType.Reference, 2, Qualifier.CimTypeQualifier("ref:Win32_Account")),
                        Prop(
                            "Disabled",
                            CimBaseType.String,
                            3,
                            new Qualifier("key", 0, CimBaseType.Boolean, new CimValue.Boolean(false))),
                    ],
                },
                Methods =
                [
                    new Method("Create")
                    {
                        Input = input,
                        Output = output,
                        Qualifiers = [Qualifier.Flag("Static", QualifierFlavor.PropagateToInstance)],
                    },
                ],
            },
        };
        var schema = ClassSchema.FromClass(classType);
        Assert.Equal("Win32_Process", schema.Name);
        Assert.Equal("CIM_Process", schema.Superclass);
        Assert.Equal(["Caption", "Disabled", "handle", "Owner"], schema.Properties.Select(p => p.Name));
        Assert.Equal(["handle"], schema.Keys());
        Assert.Equal("Win32_Account", schema.Property("Owner")!.Class);
        Assert.False(schema.Property("Owner")!.Embedded);
        var create = schema.Method("create")!;
        Assert.True(create.IsStatic);
        Assert.Equal(CimType.Scalar(CimBaseType.Uint32), create.ReturnType);
        Assert.Equal(["CommandLine", "Startup", "Both", "ProcessId"], create.Parameters.Select(p => p.Name));
        var startup = create.Parameters[1];
        Assert.True(startup.Embedded && startup.Input && !startup.Output);
        Assert.Equal(CimType.Scalar(CimBaseType.String), startup.Type);
        Assert.Equal("Win32_ProcessStartup", startup.Class);
        Assert.True(create.Parameters[2].Input && create.Parameters[2].Output);
        Assert.True(!create.Parameters[3].Input && create.Parameters[3].Output);
    }
}
