using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.Wmio;

/// <summary>The classes that a policy of the caller sees, in queries written to hide them.</summary>
public class QueryClassesTests
{
    [Theory]
    [InlineData("SELECT Name,'x'FROM Win32_Process WHERE NOT x ISA 'Other'", "Win32_Process", "Other")]
    [InlineData("SELECT * FROM E WHERE T ISA 'Win32_Process'AND T.Name = 'a'", "E", "Win32_Process")]
    [InlineData("SELECT * FROM A WHERE B ISA 'Win32\\_Process'", "A", "Win32_Process")]
    [InlineData("ASSOCIATORS OF {A.Name=\"a\"} WHERE ResultClass = 'Win32_Process'Role = R", "A", "Win32_Process")]
    [InlineData("SELECT * FROM meta_class WHERE __Class = \"Win32_Process\"", "meta_class", "Win32_Process")]
    [InlineData("SELECT * FROM E WHERE 'Win32_Process' <> T.__CLASS AND Name = 'x'", "E", "Win32_Process")]
    [InlineData("SELECT * FROM Win32_Process\0", "Win32_Process")]
    [InlineData("ASSOCIATORS OF {Win32_Process.Handle=\"4} WHERE ResultClass = B", "Win32_Process")]
    public void ClassesBehindStrings(string query, params string[] classes) =>
        Assert.Equal(classes, ObjectPath.QueryClasses(query));

    [Theory]
    [InlineData("")]
    [InlineData("SELECT * FROM")]
    [InlineData("SELECT 'a\\")]
    [InlineData("ASSOCIATORS OF {")]
    [InlineData("ASSOCIATORS OF {A.B='\\", "A")]
    [InlineData("ASSOCIATORS OF {A.B=1} WHERE ResultClass =", "A")]
    [InlineData("SELECT * FROM A WHERE __CLASS =", "A")]
    public void UnfinishedQueries(string query, params string[] classes) =>
        Assert.Equal(classes, ObjectPath.QueryClasses(query));

    /// <summary>The server takes the last segment of the resource URI, or all of it.</summary>
    [Fact]
    public void AnAssociationObjectWithABareClass()
    {
        var target = new Reference { ResourceUri = "Win32_Process", Selectors = [("Handle", "4")] };
        var envelope = WmiRequest.EnumerateAssociated(
            "root/cimv2", target, AssociationKind.Associators, new AssociationFilter(), 10)
            .Envelope(new Settings("http://server:5985/wsman"), "uuid:1");
        Assert.Equal(["Win32_Process"], RequestInfo.Parse(envelope).Classes());
    }
}
