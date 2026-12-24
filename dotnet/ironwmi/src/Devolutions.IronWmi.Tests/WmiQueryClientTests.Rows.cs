using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Devolutions.IronWmi.Wmio;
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

    /// <summary>Against Windows: an object in another, of a class that its throwaway namespace does not have.</summary>
    [SkippableFact]
    public async Task WindowsKeepsAnObjectOfAnUnknownClass()
    {
        var (first, second) = await ConnectToWindowsAsync();
        await using (first)
        await using (second)
        {
            var name = $"IronWmiTestObjects{Environment.ProcessId}";
            var ns = await second.CreateAsync("root:__NAMESPACE", [("Name", name)]);
            try
            {
                await using (var client = await WmiClient.ConnectAsync(LabOptions() with { Namespace = $"root\\{name}" }))
                {
                    var elsewhere = Define(
                        "IronWmi_Elsewhere",
                        [
                            Declare("Name", CimBaseType.String, "string", 0, true),
                            Declare("Count", CimBaseType.Uint32, "uint32", 1, false),
                            Declare("Since", CimBaseType.DateTime, "datetime", 2, false),
                        ]).SpawnInstance();
                    elsewhere.Set("Name", new CimValue.String("x"));
                    elsewhere.Set("Count", new CimValue.Uint32(3));
                    elsewhere.Set("Since", new CimValue.DateTime("20261220084529.500000-300"));
                    await client.PutClassAsync(Define(
                        "IronWmi_Holder",
                        [Declare("Name", CimBaseType.String, "string", 0, true), Declare("Held", CimBaseType.Object, "object", 1, false)]));
                    var holder = (await client.GetClassAsync("IronWmi_Holder")).SpawnInstance();
                    foreach (var key in new[] { "empty", "full" })
                    {
                        holder.Set("Name", new CimValue.String(key));
                        await client.PutAsync(holder);
                        holder.Set("Held", new CimValue.Object(ObjectBlock.Instance(elsewhere)));
                    }
                }

                foreach (var client in new[] { first, second })
                {
                    var rows = await client.QueryAsync("SELECT * FROM IronWmi_Holder", $"root\\{name}").ToListAsync();
                    Assert.Equal(["empty", "full"], rows.Select(r => r.GetString("Name")).Order(StringComparer.Ordinal));
                    Assert.Null(rows.Single(r => r.GetString("Name") == "empty")["Held"]);
                    var held = rows.Single(r => r.GetString("Name") == "full").GetObject("Held")!;
                    Assert.Equal(("IronWmi_Elsewhere", "x", "3"), (held.ClassName, held["Name"], held.GetString("Count")));
                    Assert.Equal(new DateTimeOffset(2026, 12, 20, 8, 45, 29, 500, TimeSpan.FromHours(-5)), held["Since"]);
                }
            }
            finally
            {
                await second.DeleteAsync(ns);
            }
        }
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
