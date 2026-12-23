using Devolutions.IronWmi.Wmio;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>The unit tests of path.rs.</summary>
public class PathTests
{
    [Fact]
    public void Parts()
    {
        static void Check(string path, string? ns, string className, params (string, string)[] keys)
        {
            var parts = PathParts.Parse(path);
            Assert.NotNull(parts);
            Assert.Equal((ns, className), (parts.Namespace, parts.Class));
            Assert.Equal(keys, parts.Keys);
        }

        Check("A", null, "A");
        Check("A=@", null, "A");
        Check("A=\"C:\"", null, "A", ("", "C:"));
        Check(@"\\.\root\cimv2:A.K='C:\\',L=2", @"root\cimv2", "A", ("K", @"C:\"), ("L", "2"));
        Check("root/other:A.K=1", @"root\other", "A", ("K", "1"));
        Assert.All(new[] { "", @"\\server\root", "A.K", "A.K=\"open" }, path => Assert.Null(PathParts.Parse(path)));
        Assert.Equal("A.K=\"C:\"", PathParts.Relative("//HOST/root/cimv2:A.K=\"C:\""));
        Assert.Equal("A.K=\"C:\"", PathParts.Relative("A.K=\"C:\""));
    }

    // Tokenized otherwise than WMI reads them, these hid a class from a filter.
    [Fact]
    public void ClassesBehindTokenizerTricks()
    {
        Assert.Equal(["Win32_Process"], ObjectPath.QueryClasses("ASSOCIATORS OF{Win32_Process.Handle=\"4\"}"));
        Assert.Equal(
            ["Win32_Process", "Win32_Service"],
            ObjectPath.QueryClasses("ASSOCIATORS OF {Win32_Process.Name=\"a}b\"}WHERE ResultClass=Win32_Service"));
        Assert.Equal(
            ["__InstanceCreationEvent", "Win32_Process"],
            ObjectPath.QueryClasses(
                "SELECT * FROM __InstanceCreationEvent WHERE TargetInstance.Name=\"a\\\"\" OR TargetInstance ISA \"Win32_Process\""));
    }

    [Fact]
    public void ClassesOfPathsAndQueries()
    {
        Assert.Equal("Win32_Process", ObjectPath.PathClass("Win32_Process.Handle=\"4\""));
        Assert.Equal("Win32_OperatingSystem", ObjectPath.PathClass("Win32_OperatingSystem=@"));
        Assert.Equal("Win32_Service", ObjectPath.PathClass("\\\\.\\root\\cimv2:Win32_Service.Name=\"a.b\""));
        Assert.Equal("Win32_Share", ObjectPath.PathClass("Win32_Share"));
        Assert.Null(ObjectPath.PathClass("  "));

        Assert.Equal(["Win32_Process"], ObjectPath.QueryClasses("SELECT Name FROM Win32_Process WHERE Name = 'x'"));
        Assert.Equal(
            ["__InstanceCreationEvent", "Win32_Process"],
            ObjectPath.QueryClasses(
                "select * from __InstanceCreationEvent within 5 where TargetInstance isa 'Win32_Process'"));
        Assert.Equal(
            ["Win32_Service", "Win32_DependentService"],
            ObjectPath.QueryClasses(
                "ASSOCIATORS OF {Win32_Service.Name=\"WinRM\"} WHERE AssocClass = Win32_DependentService ResultClass=Win32_Service"));
        Assert.Equal(["Win32_Process"], ObjectPath.QueryClasses("REFERENCES OF {Win32_Process.Handle='4 OF x'}"));
        // Keywords against operators and strings, as WMI reads them: these named no class.
        Assert.Equal(["Win32_Process"], ObjectPath.QueryClasses("SELECT*FROM Win32_Process"));
        Assert.Equal(["Win32_Process"], ObjectPath.QueryClasses("SELECT Name,Handle)FROM Win32_Process"));
        Assert.Equal(
            ["__InstanceCreationEvent", "Win32_Process"],
            ObjectPath.QueryClasses("SELECT * FROM __InstanceCreationEvent WHERE TargetInstance ISA'Win32_Process'"));
        Assert.Equal(
            ["Win32_Service", "Win32_DependentService"],
            ObjectPath.QueryClasses(
                "ASSOCIATORS OF {Win32_Service.Name='x'} WHERE AssocClass=Win32_DependentService"));
    }

    [Fact]
    public void Paths()
    {
        Assert.Equal("Win32_Process", new ObjectPath("Win32_Process").ToPath());
        Assert.Equal(
            "Win32_Process.Handle=\"4\"",
            new ObjectPath("Win32_Process").Key("Handle", new CimValue.String("4")).ToString());
        Assert.Equal(
            "C.A=\"x\\\"y\\\\z\",B=7,D=TRUE,E=-1",
            new ObjectPath("C")
                .Key("A", new CimValue.String("x\"y\\z"))
                .Key("B", new CimValue.Uint32(7))
                .Key("D", new CimValue.Boolean(true))
                .Key("E", new CimValue.Sint8(-1))
                .ToPath());
        Assert.Equal("Win32_WMISetting=@", ObjectPath.Singleton("Win32_WMISetting").ToString());
        Assert.Null(new ObjectPath("C").Key("A", new CimValue.Array([])).ToPath());
    }

    [Fact]
    public void RealKeysAreWrittenWithoutExponent()
    {
        Assert.Equal("C.A=1.5,B=100000000000000000000,D=0.00000015,E=-2",
            new ObjectPath("C")
                .Key("A", new CimValue.Real32(1.5f))
                .Key("B", new CimValue.Real64(1e20))
                .Key("D", new CimValue.Real64(1.5e-7))
                .Key("E", new CimValue.Real64(-2))
                .ToPath());
    }

    [Fact]
    public void RelativePathOfInstance()
    {
        var name = new Property("Name", CimBaseType.String, 0, 0);
        name.Qualifiers.Add(Qualifier.Flag("key", QualifierFlavor.None));
        var user = new Property("UserName", CimBaseType.String, 1, 0);
        user.Qualifiers.Add(Qualifier.Flag("key", QualifierFlavor.None));
        var value = new Property("VariableValue", CimBaseType.String, 2, 0);
        var classPart = new ClassPart { Name = "Win32_Environment", Properties = [name, user, value] };
        var instance = InstanceType.OfClass(classPart);
        Assert.Null(instance.RelativePath());
        instance.Set("Name", new CimValue.String("PATH"));
        instance.Set("UserName", new CimValue.String("<SYSTEM>"));
        Assert.Equal("Win32_Environment.Name=\"PATH\",UserName=\"<SYSTEM>\"", instance.RelativePath());

        var singleton = new InstanceType
        {
            Class = new ClassPart { Name = "S", Qualifiers = [Qualifier.Flag("singleton", QualifierFlavor.None)] },
            Instance = new InstancePart { ClassName = "S" },
        };
        Assert.Equal("S=@", singleton.RelativePath());
    }
}
