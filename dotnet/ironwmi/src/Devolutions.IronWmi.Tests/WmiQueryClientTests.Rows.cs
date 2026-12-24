using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.WsCim;
using Xunit;

namespace Devolutions.IronWmi.Tests;

/// <summary>Objects that are not as their classes would have them.</summary>
public partial class WmiQueryClientTests
{
    /// <summary>The definition of the class of an embedded object is not always there for the client.</summary>
    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task AnEmbeddedObjectOfAnUnknownClassLosesNoRow(WmiTransport transport)
    {
        var repository = CreateRepository();
        repository.Add(Namespace, Instance.New("Test_Link", "")
            .With("Id", Value.Text("other"))
            .With("Snapshot", new Value.InstanceValue(Instance.New("Test_Elsewhere", "").With("Name", Value.Text("x")))));
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var options = transport == WmiTransport.WinRm ? winRm.Client() : winRm.Client() with { Connector = Unreachable };
        await using var client = await WmiQueryClient.ConnectAsync(options, dcom.Client);
        var rows = await client.QueryAsync("SELECT * FROM Test_Link").ToListAsync();
        Assert.Equal(["full", "empty", "holes", "other"], rows.Select(r => r["Id"]));
        var embedded = rows[^1].GetObject("Snapshot")!;
        Assert.Equal(("Test_Elsewhere", "x"), (embedded.ClassName, embedded["Name"]));
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task AnArrayWithoutAnyTextIsOfStrings(WmiTransport transport)
    {
        var repository = CreateRepository();
        repository.Add(Namespace, Instance.New("Test_Link", "")
            .With("Id", Value.Text("nothing"))
            .With("Tags", new Value.ArrayValue([Value.Null, Value.Null])));
        await using var winRm = new TestServer(new WmiService(repository));
        await using var dcom = new DcomHost(repository);
        var options = transport == WmiTransport.WinRm ? winRm.Client() : winRm.Client() with { Connector = Unreachable };
        await using var client = await WmiQueryClient.ConnectAsync(options, dcom.Client);
        var row = await client.QueryAsync("SELECT * FROM Test_Link WHERE Id = 'nothing'").SingleAsync();
        Assert.Equal([null, null], row.GetArray<string?>("Tags"));
    }
}
