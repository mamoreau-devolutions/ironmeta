using System.Diagnostics;
using Devolutions.IronMeta.Security;
using Devolutions.IronSql.Connector;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Session;

/// <summary>
/// Against a real SQL Server of a domain: <c>IRONSQL_LAB_SERVER</c> (its full name), <c>RDP_USERNAME</c>
/// (<c>DOMAIN\user</c>) and <c>RDP_PASSWORD</c>. Only temporary tables are made.
/// </summary>
public sealed class LiveTests
{
    private static readonly CancellationToken NoToken = CancellationToken.None;

    internal static SqlConfig Lab(string settings = "Encrypt=True", SspiPackage package = SspiPackage.Negotiate)
    {
        var server = Environment.GetEnvironmentVariable("IRONSQL_LAB_SERVER");
        var user = Environment.GetEnvironmentVariable("RDP_USERNAME");
        var password = Environment.GetEnvironmentVariable("RDP_PASSWORD");
        Skip.If(
            string.IsNullOrEmpty(server) || string.IsNullOrEmpty(user) || string.IsNullOrEmpty(password),
            "IRONSQL_LAB_SERVER, RDP_USERNAME or RDP_PASSWORD is not set");
        var parts = user!.Split('\\', 2);

        // Kerberos finds the KDC by the DNS name of the realm.
        var name = package == SspiPackage.Ntlm ? parts[^1] : $"{parts[^1]}@{server!.Split(',')[0].Split('.', 2)[1]}";
        return SqlConfig.FromConnectionString($"Server={server};TrustServerCertificate=True;{settings}") with
        {
            Credentials = new SqlCredentials.Integrated(new SspiCredentials
            {
                Package = package,
                Backend = SecurityBackend.Portable,
                UserName = name,
                Domain = parts.Length == 2 && package == SspiPackage.Ntlm ? parts[0] : null,
                Password = password!,
            }),
        };
    }

    private static async Task<List<SqlRow>> Rows(bool async, Client client)
    {
        var rows = new List<SqlRow>();
        while (true)
        {
            var next = client.Next(async, NoToken);
            Assert.True(async || next.IsCompleted, "a synchronous call went on elsewhere");
            switch (await next)
            {
                case null:
                    return rows;
                case QueryItem.Row row:
                    rows.Add(row.Value);
                    break;
            }
        }
    }

    private static async Task Do(bool async, ValueTask task)
    {
        Assert.True(async || task.IsCompleted, "a synchronous call went on elsewhere");
        await task;
    }

    [SkippableTheory]
    [InlineData(true, "Encrypt=True")]
    [InlineData(true, "Encrypt=False")]
    [InlineData(true, "Encrypt=True;Packet Size=32767")]
    [InlineData(true, "Encrypt=True;MultipleActiveResultSets=True")]
    [InlineData(true, "Encrypt=True;MultipleActiveResultSets=True;Packet Size=32767")]
    [InlineData(true, "Encrypt=False;MultipleActiveResultSets=True;Packet Size=32767")]
    [InlineData(false, "Encrypt=True")]
    [InlineData(false, "Encrypt=False")]
    [InlineData(false, "Encrypt=True;MultipleActiveResultSets=True;Packet Size=32767")]
    public async Task Sends_and_receives_large_messages(bool async, string settings)
    {
        await using var client = await Client.Connect(async, Lab(settings), new(), NoToken);
        var text = string.Concat(Enumerable.Range(0, 60_000).Select(i => (char)('a' + (i % 26))));
        for (var size = 1; size <= text.Length; size *= 7)
        {
            var value = text[..size];
            await Do(async, client.SendCall(async, RpcCall.ExecuteSql("SELECT @P1, LEN(@P1)", value), "", NoToken));
            var row = Assert.Single(await Rows(async, client));
            Assert.Equal(value, row.Get<string>(0));
        }

        await Do(async, client.SendBatch(async, $"SELECT '{text}'", NoToken));
        Assert.Equal(text, Assert.Single(await Rows(async, client)).Get<string>(0));

        await Do(async, client.SendBatch(async, "SELECT TOP 20000 a.object_id, a.name FROM sys.all_objects a, sys.all_objects b", NoToken));
        Assert.Equal(20_000, (await Rows(async, client)).Count);
    }

    [SkippableTheory]
    [InlineData(SspiPackage.Ntlm, SecurityBackend.Portable)]
    [InlineData(SspiPackage.Kerberos, SecurityBackend.Portable)]
    [InlineData(SspiPackage.Negotiate, SecurityBackend.Portable)]
    [InlineData(SspiPackage.Ntlm, SecurityBackend.System)]
    [InlineData(SspiPackage.Kerberos, SecurityBackend.System)]
    [InlineData(SspiPackage.Negotiate, SecurityBackend.System)]
    public async Task Logs_in_with_every_package(SspiPackage package, SecurityBackend backend)
    {
        var config = Lab(package: package);
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "Windows only");
        var login = ((SqlCredentials.Integrated)config.Credentials).Options;
        config = config with { Credentials = new SqlCredentials.Integrated(login with { Backend = backend }) };

        // Several at once, as a pool does.
        await Task.WhenAll(Enumerable.Range(0, 4).Select(async _ =>
        {
            await using var client = await Client.ConnectAsync(config);
            var response = await client.QueryAsync(
                "SELECT auth_scheme, SUSER_SNAME() FROM sys.dm_exec_connections WHERE session_id = @@SPID");
            var row = (await response.ToListAsync())[0][0];
            Assert.Equal(package == SspiPackage.Ntlm ? "NTLM" : "KERBEROS", row.Get<string>(0));
            Assert.True(
                row.Get<string>(1).EndsWith($@"\{login.UserName.Split('@')[0]}", StringComparison.OrdinalIgnoreCase),
                "another account logged in");
        }));
    }

    /// <summary>Kerberos through an HTTPS KDC proxy, whose certificate the system trusts: <c>IRONSQL_LAB_KDC_PROXY</c>.</summary>
    [SkippableTheory]
    [InlineData(SspiPackage.Kerberos)]
    [InlineData(SspiPackage.Negotiate)]
    public async Task Logs_in_through_a_kdc_proxy(SspiPackage package)
    {
        var proxy = Environment.GetEnvironmentVariable("IRONSQL_LAB_KDC_PROXY");
        Skip.If(string.IsNullOrEmpty(proxy), "IRONSQL_LAB_KDC_PROXY is not set");
        var config = Lab(package: package);
        var login = ((SqlCredentials.Integrated)config.Credentials).Options;
        config = config with { Credentials = new SqlCredentials.Integrated(login with { KdcUrl = proxy }) };
        await using (var client = await Client.ConnectAsync(config))
        {
            var response = await client.QueryAsync("SELECT auth_scheme FROM sys.dm_exec_connections WHERE session_id = @@SPID");
            Assert.Equal("KERBEROS", (await response.ToListAsync())[0][0].Get<string>(0));
        }

        // With another authority, .NET talks to the proxy instead of the native library.
        var authority = Path.GetTempFileName();
        try
        {
            await File.WriteAllBytesAsync(authority, TestTdsClient.Certificate.RawData);
            var other = new SqlCredentials.Integrated(login with { KdcUrl = proxy, KdcProxyCertificate = authority });
            await using var client = await Client.ConnectAsync(config with { Credentials = other });
        }
        finally
        {
            File.Delete(authority);
        }

        // It goes through the proxy: without one there, Kerberos has no ticket.
        if (package == SspiPackage.Kerberos)
        {
            config = config with
            {
                Credentials = new SqlCredentials.Integrated(login with { KdcUrl = "https://127.0.0.1:1/KdcProxy" }),
            };
            await Assert.ThrowsAnyAsync<Exception>(() => Client.ConnectAsync(config));
        }
    }

    /// <summary>
    /// A server that requires Extended Protection takes logins over TDS 8.0, bound to its certificate or not. Older
    /// connections bind to the TLS session, which .NET does not tell.
    /// </summary>
    [SkippableTheory]
    [InlineData(SspiPackage.Ntlm, SecurityBackend.Portable)]
    [InlineData(SspiPackage.Kerberos, SecurityBackend.Portable)]
    [InlineData(SspiPackage.Ntlm, SecurityBackend.System)]
    [InlineData(SspiPackage.Negotiate, SecurityBackend.System)]
    public async Task Binds_the_login_to_the_certificate(SspiPackage package, SecurityBackend backend)
    {
        Skip.If(
            Environment.GetEnvironmentVariable("IRONSQL_LAB_EXTENDED_PROTECTION") != "required",
            "IRONSQL_LAB_EXTENDED_PROTECTION is not \"required\"");
        Skip.If(backend == SecurityBackend.System && !OperatingSystem.IsWindows(), "Windows only");
        foreach (var (strict, binds) in new[] { (true, true), (true, false), (false, true), (false, false) })
        {
            var config = Lab(strict ? "Encrypt=Strict" : "Encrypt=Mandatory", package);
            var login = ((SqlCredentials.Integrated)config.Credentials).Options;
            config = config with
            {
                Credentials = new SqlCredentials.Integrated(login with { Backend = backend, ChannelBinding = binds }),
            };
            var connecting = Client.ConnectAsync(config, new() { CertificateValidation = (_, _, _, _) => true });
            if (strict)
            {
                await (await connecting).CloseAsync();
            }
            else
            {
                Assert.Equal(18452, (await Assert.ThrowsAsync<SqlException>(() => connecting)).Number);
            }
        }
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Interrupts_a_statement(bool async)
    {
        await using var client = await Client.Connect(async, Lab(), new(), NoToken);
        client.CommandTimeout = TimeSpan.FromSeconds(1);
        var elapsed = Stopwatch.StartNew();
        await Do(async, client.SendBatch(async, "WAITFOR DELAY '00:00:20'", NoToken));
        var timeout = await Assert.ThrowsAsync<SqlException>(() => Rows(async, client));
        Assert.Equal(-2, timeout.Number);
        Assert.InRange(elapsed.Elapsed.TotalSeconds, 0.9, 15);
        Assert.False(client.IsBroken);

        // From another thread, before and while the response is read.
        client.CommandTimeout = TimeSpan.Zero;
        await Do(async, client.SendBatch(async, "WAITFOR DELAY '00:00:20'", NoToken));
        using (new Timer(_ => client.Cancel(), null, 300, Timeout.Infinite))
        {
            var cancelled = await Assert.ThrowsAsync<SqlException>(() => Rows(async, client));
            Assert.Contains("cancelled by user", cancelled.Message, StringComparison.Ordinal);
        }

        await Do(async, client.SendBatch(async, "SELECT 1", NoToken));
        Assert.Equal(1, Assert.Single(await Rows(async, client)).Get<int>(0));
    }

    [SkippableFact]
    public async Task Runs_transactions_prepared_statements_and_bulk_inserts()
    {
        await using var client = await Client.ConnectAsync(Lab());
        await client.ExecuteAsync("CREATE TABLE #t (id int IDENTITY PRIMARY KEY, name nvarchar(50) NOT NULL, amount decimal(18,4))");

        var insert = new PreparedStatement("INSERT #t (name, amount) VALUES (@P1, @P2)");
        await client.BeginTransactionAsync(TdsIsolationLevel.Serializable);
        Assert.True(client.InTransaction);
        for (var i = 0; i < 3; i++)
        {
            Assert.Equal(1UL, await (await client.QueryAsync(insert, ["row", 1.5m])).CompleteAsync());
        }

        await client.SaveAsync("here");
        await client.ExecuteAsync("DELETE #t");
        await client.RollbackAsync("here");
        await client.CommitAsync();
        Assert.False(client.InTransaction);

        var bulk = await BulkInsert.StartAsync(client, "#t");
        for (var i = 0; i < 10_000; i++)
        {
            await bulk.WriteRowAsync(new SqlValue[] { $"bulk {i}", SqlValue.Null });
        }

        Assert.Equal(10_000UL, await bulk.CompleteAsync());

        // One that is given up leaves nothing.
        bulk = await BulkInsert.StartAsync(client, "#t");
        for (var i = 0; i < 1_000; i++)
        {
            await bulk.WriteRowAsync(new SqlValue[] { $"lost {i}", SqlValue.Null });
        }

        var count = await (await client.QueryAsync("SELECT COUNT(*) FROM #t")).ToListAsync();
        Assert.Equal(10_003, count[0][0].Get<int>(0));

        var error = await Assert.ThrowsAsync<SqlException>(() => client.ExecuteAsync("INSERT #t (name) VALUES (NULL)"));
        Assert.Equal(515, error.Number);
        Assert.False(client.IsBroken);
    }

    [SkippableTheory]
    [InlineData(true)]
    [InlineData(false)]
    public async Task Runs_sessions_side_by_side(bool async)
    {
        await using var first = await Client.Connect(async, Lab("MultipleActiveResultSets=True"), new(), NoToken);
        const string Query = "SELECT TOP 20000 a.name FROM sys.all_objects a, sys.all_objects b";
        await Do(async, first.SendBatch(async, Query, NoToken));
        Assert.IsType<QueryItem.ResultSet>(await first.Next(async, NoToken));

        var others = Enumerable.Range(0, 4).Select(_ => Task.Run(async () =>
        {
            await using var other = await first.OpenSession(async);
            await other.SendBatch(async, Query, NoToken);
            Assert.Equal(20_000, (await Rows(async, other)).Count);
        }));
        await Task.WhenAll(others);
        Assert.Equal(20_000, (await Rows(async, first)).Count);
    }
}
