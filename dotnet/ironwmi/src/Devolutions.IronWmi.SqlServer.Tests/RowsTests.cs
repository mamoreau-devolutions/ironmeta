using Xunit;

namespace Devolutions.IronWmi.SqlServer.Tests;

public class RowsTests
{
    [Fact]
    public void QueriesEscapeTheirValues()
    {
        Assert.Equal("SELECT * FROM SqlService", Rows.Select("SqlService"));
        Assert.Equal(@"SELECT * FROM X WHERE A = 'it\'s a\\b' AND B = ''", Rows.Select("X", ("A", @"it's a\b"), ("B", "")));
    }

    [Fact]
    public void VersionsAreNumbers()
    {
        string[] names =
        [
            "ServerEvents",
            "ComputerManagement9x",
            "ComputerManagement",
            "ComputerManagement10",
            "computermanagement16",
            "ComputerManagement8",
        ];
        Assert.Equal([16, 10, 9, 8], Rows.Versions(names).Select(v => v.Version));
    }

    [Fact]
    public void CallsNameTheirInstance()
    {
        var call = new MethodCall(
            "HADRServiceSettings", "Set", ("InstanceName", "a\"b\\c"), ("CanSet", true), ("Number", 7u))
            .With("Password", "hunter2");
        Assert.Equal("""HADRServiceSettings.InstanceName="a\"b\\c",CanSet=TRUE,Number=7""", call.Path);
        Assert.Equal([("InstanceName", "a\"b\\c"), ("CanSet", "true"), ("Number", "7")], call.Selectors);
        Assert.Equal("HADRServiceSettings.Set", $"{call}");
    }
}
