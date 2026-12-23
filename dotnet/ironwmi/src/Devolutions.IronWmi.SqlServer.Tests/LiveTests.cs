using System.Net;
using System.Text.Json;
using Devolutions.IronWmi.WinRm;
using Xunit;

namespace Devolutions.IronWmi.SqlServer.Tests;

/// <summary>
/// Against a real server: see the README. They write only values that the server has, and never stop a service.
/// </summary>
public class LiveTests
{
    private static string Variable(string name)
    {
        var value = Environment.GetEnvironmentVariable(name);
        Skip.If(string.IsNullOrEmpty(value), $"{name} is not set");
        return value!;
    }

    [SkippableTheory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task ReadsAndWritesWhatIsThere(WmiTransport transport)
    {
        var server = Variable("IRONWMI_SQLSERVER_TEST_HOST");
        var user = Variable("IRONWMI_TEST_USER").Split('\\');
        var credential = new NetworkCredential(user[^1], Variable("IRONWMI_TEST_PASSWORD"), user.Length > 1 ? user[0] : "");
        if (transport == WmiTransport.Dcom)
        {
            Variable("IRONWMI_SQLSERVER_TEST_DCOM");
        }

        await using var computer = await (transport == WmiTransport.Dcom
            ? ManagedComputer.ConnectAsync(new WmiClientOptions { ServerName = server, Credential = credential })
            : ManagedComputer.ConnectAsync(new WinRmOptions { ServerName = server, Credential = credential }));
        Assert.Equal(transport, computer.Transport);
        var before = await ReadAsync(computer);
        Assert.Contains("STARTUPPARAMETERS", before, StringComparison.Ordinal);
        if (Environment.GetEnvironmentVariable("IRONWMI_SQLSERVER_TEST_WRITE") == "1")
        {
            await WriteAsync(computer);
            Assert.True(before == await ReadAsync(computer), "a write changed something");
        }
    }

    /// <summary>Everything that the server has, as text.</summary>
    private static async Task<string> ReadAsync(ManagedComputer computer)
    {
        var all = new List<object?>();
        foreach (var service in await computer.GetServicesAsync())
        {
            var properties = await computer.GetAdvancedPropertiesAsync(service);
            Assert.NotNull(properties.GetFlag("CLUSTERED"));
            all.AddRange(service, properties);
        }

        foreach (var instance in await computer.GetInstancesAsync())
        {
            all.AddRange(
                instance,
                await computer.GetCertificateAsync(instance.Name),
                await computer.GetHadrAsync(instance.Name),
                await computer.GetFilestreamAsync(instance.Name));
        }

        all.AddRange(await computer.GetClientProtocolsAsync(), await computer.GetAliasesAsync());
        return JsonSerializer.Serialize(all);
    }

    private static async Task WriteAsync(ManagedComputer computer)
    {
        foreach (var service in await computer.GetServicesAsync())
        {
            await computer.SetStartModeAsync(service, service.StartMode);
            var properties = await computer.GetAdvancedPropertiesAsync(service);
            foreach (var name in new[] { "STARTUPPARAMETERS", "SQMREPORTING", "DUMPDIR" })
            {
                if (properties[name] is { Value: { } value } property)
                {
                    await computer.SetAdvancedPropertyAsync(property, value);
                }
            }
        }

        foreach (var instance in await computer.GetInstancesAsync())
        {
            foreach (var protocol in instance.Protocols)
            {
                await computer.SetProtocolEnabledAsync(instance.Name, protocol.Name, protocol.IsEnabled);

                // `Active` says whether the computer has the address: it is the computer's.
                foreach (var property in protocol.Properties
                    .Concat(protocol.IPAddresses.SelectMany(a => a.Properties))
                    .Where(p => p is { Value: not null, Name: not "Active" }))
                {
                    await computer.SetProtocolPropertyAsync(property, property.Value!);
                }

                foreach (var address in protocol.IPAddresses.Where(a => a.IsEnabled is not null))
                {
                    await computer.SetIPAddressEnabledAsync(instance.Name, address.Name, address.IsEnabled!.Value);
                }
            }

            var filestream = await computer.GetFilestreamAsync(instance.Name);
            await computer.SetFilestreamAsync(instance.Name, filestream.Level, filestream.ShareName);
        }
    }
}
