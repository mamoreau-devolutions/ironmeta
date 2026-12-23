using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests.Server;

using AssociationQuery = Devolutions.IronWmi.Server.AssociationQuery;

public class WqlTests
{
    private static Instance Process(string name, string handle, string priority) => Instance.New("Win32_Process", "")
        .With("Name", Value.Text(name))
        .With("Handle", Value.Text(handle))
        .With("Priority", Value.Text(priority))
        .With("ExecutablePath", Value.Null);

    private static bool Selects(string query, Instance instance) => Wql.Parse(query)!.Selects(instance);

    [Theory]
    [InlineData("svchost.exe", "svc%", true)]
    [InlineData("svchost.exe", "%.EXE", true)]
    [InlineData("svchost.exe", "%host%", true)]
    [InlineData("svchost.exe", "s_chost.exe", true)]
    [InlineData("svchost.exe", "s_host.exe", false)]
    [InlineData("Notepad.exe", "note%.EXE", true)]
    [InlineData("abc", "a_c", true)]
    [InlineData("ac", "a_c", false)]
    [InlineData("b1", "[a-c][0-9]", true)]
    [InlineData("cmd", "[abc]md", true)]
    [InlineData("dmd", "[a-c]md", false)]
    [InlineData("dmd", "[^a-c]md", true)]
    [InlineData("cmd", "[^c]md", false)]
    [InlineData("-", "[a-]", true)]
    [InlineData("", "%", true)]
    [InlineData("", "", true)]
    [InlineData("a", "", false)]
    [InlineData("a", "[]", false)]
    [InlineData("[x", "[x", true)]
    public void LikePatterns(string text, string pattern, bool expected) =>
        Assert.Equal(expected, new LikePattern(pattern).Matches(text));

    [Fact]
    public void LikeDoesNotBacktrack()
    {
        var name = new string('a', 200);
        var pattern = string.Concat(Enumerable.Repeat("%_", 100));
        Assert.False(new LikePattern(pattern + "b").Matches(name));
        Assert.True(new LikePattern(pattern + "a").Matches(name));
        Assert.True(new LikePattern(new string('%', 1_000_000)).Matches(""));
    }

    [Fact]
    public void DeepNestingIsRefused()
    {
        Assert.Null(Wql.Parse($"SELECT * FROM X WHERE {string.Concat(Enumerable.Repeat("NOT ", 100_000))}a=1"));
        Assert.Null(Wql.Parse($"SELECT * FROM X WHERE {new string('(', 100_000)}a=1{new string(')', 100_000)}"));
        Assert.NotNull(Wql.Parse($"SELECT * FROM X WHERE {new string('(', 10)}a=1{new string(')', 10)}"));
    }

    [Fact]
    public void Queries()
    {
        var query = Wql.Parse("SELECT Name, ProcessId FROM Win32_Process WHERE Name = 'cmd.exe' AND Handle=\"4\"")!;
        Assert.Equal("Win32_Process", query.Class);
        Assert.Equal(["Name", "ProcessId"], query.Properties);
        Assert.True(query.Selects(Process("CMD.EXE", "4", "8")));
        Assert.False(query.Selects(Process("cmd.exe", "5", "8")));

        query = Wql.Parse(
            "SELECT * FROM __InstanceCreationEvent WITHIN 1 WHERE TargetInstance ISA 'Win32_Process' AND TargetInstance.Name = 'cmd.exe'")!;
        Assert.Null(query.Properties);
        Instance Event(Instance target) =>
            Instance.New("__InstanceCreationEvent", "").With("TargetInstance", new Value.InstanceValue(target));
        Assert.True(query.Selects(Event(Process("CMD.EXE", "4", "8"))));
        Assert.False(query.Selects(Event(Instance.New("Win32_Service", "").With("Name", Value.Text("cmd.exe")))));
    }

    [Theory]
    [InlineData("SELECT * FROM X WHERE")]
    [InlineData("SELECT * FROM X WHERE A >")]
    [InlineData("SELECT * FROM X WHERE (A = 1")]
    [InlineData("SELECT * FROM X WHERE A = 'open")]
    [InlineData("SELECT * FROM X WHERE A = 'open\\")]
    [InlineData("SELECT * FROM X WHERE 1 = 1")]
    [InlineData("SELECT FROM X")]
    [InlineData("SELECT *")]
    [InlineData("SELECT * FROM X WHERE A LIKE 3")]
    [InlineData("SELECT * FROM X WITHIN WHERE A = 1")]
    [InlineData("SELECT * FROM X WHERE A = 1 WHERE B = 1")]
    [InlineData("SELECT * FROM X WHERE A ! 1")]
    [InlineData("ASSOCIATORS OF {X=@}")]
    [InlineData("")]
    public void InvalidQueries(string query) => Assert.Null(Wql.Parse(query));

    [Theory]
    [InlineData("Handle > 99", true)]
    [InlineData("Handle >= '100'", true)]
    [InlineData("Handle < 100", false)]
    [InlineData("50 < Handle", true)]
    [InlineData("Handle <> 4 AND Priority != 9", true)]
    [InlineData("Handle = 0x64", true)]
    [InlineData("Name = 'x' OR Handle = 100", true)]
    [InlineData("Name = 'x' OR Handle = 4", false)]
    [InlineData("NOT Name = 'x'", true)]
    [InlineData("(Name = 'x' OR Name = 'svchost.exe') AND Priority = 8", true)]
    [InlineData("Name = 'x' OR Name = 'svchost.exe' AND Priority = 9", false)]
    [InlineData("Name > 'abc'", true)]
    [InlineData("ExecutablePath IS NULL", true)]
    [InlineData("Missing IS NULL", true)]
    [InlineData("Name IS NOT NULL", true)]
    [InlineData("ExecutablePath = NULL", true)]
    [InlineData("ExecutablePath <> 'a'", false)]
    [InlineData("Name = 'it\\'s' OR Name LIKE 'SVC%'", true)]
    [InlineData("Name NOT LIKE 'cmd%'", true)]
    [InlineData("NOT Name LIKE '%HOST%'", false)]
    [InlineData("Name.Length = 1", false)]
    [InlineData("Started = TRUE", true)]
    [InlineData("Started = FALSE", false)]
    public void Conditions(string condition, bool expected) => Assert.Equal(
        expected,
        Selects(
            $"SELECT * FROM Win32_Process WHERE {condition}",
            Process("svchost.exe", "100", "8").With("Started", Value.Text("true"))));

    [Fact]
    public void AssociationQueries()
    {
        var query = AssociationQuery.Parse(
            "ASSOCIATORS OF {Win32_Service.Name=\"a } b\"} WHERE AssocClass = Win32_DependentService Role=Dependent")!;
        Assert.True(query.IsAssociators);
        Assert.Equal("Win32_Service", query.Class);
        Assert.Equal([("Name", "a } b")], query.Selectors);
        Assert.Equal("Win32_DependentService", query.AssociationClass);
        Assert.Equal("Dependent", query.Role);

        query = AssociationQuery.Parse("references of {\\\\\\\\.\\\\root\\\\cimv2:Disk.Id=\"C:\\\\\",N=2}")!;
        Assert.False(query.IsAssociators);
        Assert.Equal("Disk", query.Class);
        Assert.Equal([("Id", "C:\\"), ("N", "2")], query.Selectors);

        query = AssociationQuery.Parse("REFERENCES OF {Disk.Id='a } \\' \"',N='2'} WHERE Role = A")!;
        Assert.Equal([("Id", "a } ' \""), ("N", "2")], query.Selectors);
        Assert.Equal("A", query.Role);

        Assert.Empty(AssociationQuery.Parse("ASSOCIATORS OF {Os=@}")!.Selectors);
        foreach (var invalid in new[]
        {
            "REFERENCES OF {X=@} WHERE ResultRole = A",
            "REFERENCES OF {X=@} WHERE Role",
            "REFERENCES OF {X=@",
            "REFERENCES OF {X.Name=\"a}",
            "REFERENCES OF {}",
            "REFERENCES OF {\\\\.\\root}",
            "REFERENCES O",
            "REFERENCES",
            "SELECT * FROM X",
        })
        {
            Assert.Null(AssociationQuery.Parse(invalid));
        }

        var path = AssociationQuery.ParseObjectPath("Win32_Process=\"4\"")!.Value;
        Assert.Equal("Win32_Process", path.Class);
        Assert.Equal([("", "4")], path.Selectors);
    }
}
