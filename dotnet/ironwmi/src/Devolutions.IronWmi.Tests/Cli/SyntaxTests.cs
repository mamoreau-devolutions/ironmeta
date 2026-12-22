using Devolutions.IronWmi.Cli;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Cli;

public class SyntaxTests
{
    [Theory]
    [InlineData("""Win32_Service.Name="Win\"RM",Other=5""", "Win32_Service", "Name", "Win\"RM", "Other", "5")]
    [InlineData("Win32_OperatingSystem=@", "Win32_OperatingSystem")]
    [InlineData("Win32_OperatingSystem", "Win32_OperatingSystem")]
    [InlineData(@"\\.\root\cimv2:Win32_Process.Handle=""4""", "Win32_Process", "Handle", "4")]
    [InlineData(@"Win32_LogicalDisk.DeviceID=""C:""", "Win32_LogicalDisk", "DeviceID", "C:")]
    [InlineData(@"\\.\root\cimv2:Win32_Directory.Name=""C:\\Windows""", "Win32_Directory", "Name", @"C:\Windows")]
    [InlineData("X.A=,B=\"\"", "X", "A", "", "B", "")]
    public void Paths(string path, string className, params string[] keys)
    {
        var parsed = Syntax.ParsePath(path);
        Assert.Equal(className, parsed.Class);
        Assert.Equal(keys.Chunk(2).Select(k => (k[0], k[1])), parsed.Keys);
    }

    [Theory]
    [InlineData("X.Name=\"open")]
    [InlineData("X.Name=\"open\\")]
    [InlineData("X.Name")]
    [InlineData("X.A=1,B")]
    public void MalformedPaths(string path) => Assert.Throws<FormatException>(() => Syntax.ParsePath(path));

    [Fact]
    public void Values()
    {
        (string Argument, CimValue Value)[] cases =
        [
            ("n=32", new CimValue.Sint64(32)),
            ("n=-5", new CimValue.Sint64(-5)),
            ("n=+5", new CimValue.Sint64(5)),
            ("n=18446744073709551615", new CimValue.Uint64(ulong.MaxValue)),
            ("n=18446744073709551616", new CimValue.String("18446744073709551616")),
            ("n= 5", new CimValue.String(" 5")),
            ("n=1.5", new CimValue.String("1.5")),
            ("n='32'", new CimValue.String("32")),
            ("n=\"32\"", new CimValue.String("32")),
            ("n='", new CimValue.String("'")),
            ("n='a\"", new CimValue.String("'a\"")),
            ("n=TRUE", new CimValue.Boolean(true)),
            ("n=False", new CimValue.Boolean(false)),
            ("n=", new CimValue.String("")),
            ("n=cmd.exe /c x=1", new CimValue.String("cmd.exe /c x=1")),
        ];
        foreach (var (argument, value) in cases)
        {
            Assert.Equal(("n", value), Syntax.ParseValue(argument));
        }

        Assert.Throws<FormatException>(() => Syntax.ParseValue("nothing"));
    }

    [Fact]
    public void ShownValues()
    {
        (CimValue? Value, string Text)[] cases =
        [
            (null, "NULL"),
            (new CimValue.Boolean(true), "true"),
            (new CimValue.Sint8(-3), "-3"),
            (new CimValue.Uint64(ulong.MaxValue), "18446744073709551615"),
            (new CimValue.Real32(0.1f), "0.1"),
            (new CimValue.Real64(1e21), "1000000000000000000000"),
            (new CimValue.Real64(double.PositiveInfinity), "inf"),
            (new CimValue.Char16('A'), "A"),
            (new CimValue.Char16(0xD800), "55296"),
            (new CimValue.DateTime("20261220084529.557429-300"), "20261220084529.557429-300"),
            (new CimValue.Array([new CimValue.String("a"), new CimValue.String("b")]), "{a, b}"),
            (new CimValue.Array([]), "{}"),
        ];
        foreach (var (value, text) in cases)
        {
            Assert.Equal(text, Syntax.Show(value));
        }

        Assert.Equal("NULL", Syntax.Show(Value.Null));
        Assert.Equal("P1DT2H", Syntax.Show(new Value.IntervalValue("P1DT2H")));
        Assert.Equal(
            "{<instance of Win32_Process>, <instance of ?>}",
            Syntax.Show(new Value.ArrayValue(
            [
                new Value.InstanceValue(Instance.New("Win32_Process", "")), new Value.InstanceValue(new Instance()),
            ])));
    }

    [Theory]
    [InlineData(CimBaseType.Uint32, true, null, false, "uint32[]")]
    [InlineData(CimBaseType.Reference, false, "Win32_Process", false, "Win32_Process ref")]
    [InlineData(CimBaseType.Reference, false, null, false, "reference")]
    [InlineData(CimBaseType.Object, true, "Win32_Trustee", false, "Win32_Trustee[]")]
    [InlineData(CimBaseType.String, false, "Win32_Trustee", true, "Win32_Trustee")]
    [InlineData(CimBaseType.String, false, "Win32_Trustee", false, "string")]
    public void ShownTypes(CimBaseType type, bool isArray, string? className, bool isEmbedded, string text) =>
        Assert.Equal(
            text,
            Syntax.Show(new PropertySchema { Type = new CimType(type, isArray), Class = className, Embedded = isEmbedded }));

    [Fact]
    public void Associations()
    {
        var filter = new AssociationFilter();
        Assert.Equal(
            """ASSOCIATORS OF {Win32_Service.Name="WinRM"}""",
            Syntax.AssociationQuery(AssociationKind.Associators, """Win32_Service.Name="WinRM" """.Trim(), filter));
        filter = new AssociationFilter
        {
            AssociationClass = "Win32_DependentService",
            Role = "Dependent",
            ResultRole = "Antecedent",
        };
        Assert.Equal(
            "ASSOCIATORS OF {X=@} WHERE AssocClass=Win32_DependentService Role=Dependent ResultRole=Antecedent",
            Syntax.AssociationQuery(AssociationKind.Associators, "X=@", filter));
        Assert.Equal(
            "REFERENCES OF {X=@} WHERE Role=Dependent",
            Syntax.AssociationQuery(AssociationKind.References, "X=@", filter));
    }

    [Fact]
    public void InstancePaths()
    {
        var service = Instance.New("Win32_Service", "").With("Name", Value.Text("""a"b\c"""));
        Assert.Equal(
            """Win32_Service.Name="a\"b\\c" """.Trim(), Syntax.InstancePath("Win32_Service", ["Name"], service));
        Assert.Equal("Win32_OperatingSystem=@", Syntax.InstancePath("Win32_OperatingSystem", [], service));
        Assert.Null(Syntax.InstancePath("Win32_Service", ["Missing"], service));
        var dependency = Instance.New("Win32_DependentService", "").With(
            "Antecedent",
            new Value.ReferenceValue(Reference.New("root\\cimv2", "Win32_Service", [("Name", "RpcSs")])));
        Assert.Equal(
            """Win32_DependentService.Antecedent="Win32_Service.Name=\"RpcSs\"" """.Trim(),
            Syntax.InstancePath("Win32_DependentService", ["Antecedent"], dependency));
    }
}
