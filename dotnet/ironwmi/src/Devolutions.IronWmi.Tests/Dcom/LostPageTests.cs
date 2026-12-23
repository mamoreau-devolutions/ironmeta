using Devolutions.IronMeta.Core;
using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.Tests.Server;
using Xunit;

namespace Devolutions.IronWmi.Tests.Dcom;

public class LostPageTests
{
    /// <summary>The server is past a page that the client could not read: to go on would leave out its results.</summary>
    [Fact]
    public async Task APageThatCannotBeReadIsNotPassedOver()
    {
        // Copies of a large class, for the instances sent without it, are limited.
        var repository = new Repository();
        var properties = string.Concat(Enumerable.Range(0, 3000).Select(i =>
            $"<PROPERTY NAME=\"P{i}{new string('x', 250)}\" TYPE=\"string\"/>"));
        repository.AddClass(DcomHost.Namespace, $"""
            <CLASS NAME="A">{properties}
            <PROPERTY NAME="K" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>TRUE</VALUE></QUALIFIER></PROPERTY></CLASS>
            """);
        for (var i = 0; i < 210; i++)
        {
            repository.Add(DcomHost.Namespace, IronWmi.WsCim.Instance.New("A", "").With("K", IronWmi.WsCim.Value.Text($"{i}")));
        }

        await using var host = new DcomHost(repository);
        await using var client = await WmiClient.ConnectAsync(
            host.Client with { BatchSize = 200, RequestTimeout = TimeSpan.FromMinutes(5) });
        await using var results = await client.OpenQueryAsync("SELECT * FROM A");
        Assert.True(results.IsSmart);
        await Assert.ThrowsAnyAsync<WireFormatException>(() => results.NextPageAsync());
        await Assert.ThrowsAsync<InvalidOperationException>(() => results.NextPageAsync());
    }
}
