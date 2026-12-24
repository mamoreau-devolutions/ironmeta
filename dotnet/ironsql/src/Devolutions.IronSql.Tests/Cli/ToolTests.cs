using Devolutions.IronSql.Cli;
using Devolutions.IronSql.Pdu;
using Devolutions.IronSql.Server;
using Devolutions.IronSql.Tests.Proxy;
using Devolutions.IronSql.Tests.Server;
using Xunit;

namespace Devolutions.IronSql.Tests.Cli;

/// <summary>The command-line tool against the test server.</summary>
public class ToolTests
{
    [Fact]
    public void Reads_the_command_line()
    {
        Assert.Equal(new Arguments("Server=db", "SELECT 1", false), Arguments.Parse(["Server=db", "-q", "SELECT 1"]));

        // A statement may start with a dash (a comment).
        Assert.Equal("-- nothing", Arguments.Parse(["--query", "-- nothing"]).Query);
        Assert.True(Arguments.Parse(["--help"]).Help);

        // Not shown: it holds a password.
        Assert.DoesNotContain("secret", Arguments.Parse(["Server=db;Password=secret"]).ToString());
    }

    [Theory]
    [InlineData("--querry", "SELECT 1")]
    [InlineData("--trust")]
    [InlineData("-Q", "SELECT 1", "Server=db")]
    [InlineData("Server=db", "Password=hunter2")]
    [InlineData("-q")]
    [InlineData]
    public async Task Refuses_a_wrong_command_line(params string[] args)
    {
        var (code, output, error) = await RunAsync(args);
        Assert.Equal((2, ""), (code, output));
        Assert.Contains("usage:", error);
        Assert.DoesNotContain("hunter2", error);
    }

    [Fact]
    public async Task Prints_the_help()
    {
        var (code, output, error) = await RunAsync(["-h"]);
        Assert.Equal((0, ""), (code, error));
        Assert.StartsWith("usage:", output);
    }

    [Fact]
    public async Task Prints_the_results_of_a_query()
    {
        await using var server = Start();
        var (code, output, error) = await RunAsync([Connection(server), "-q", "ROWS"]);
        Assert.Equal(0, code);
        Assert.Equal("id\tfull name\n----\t---------\n1\tAda\n2\tNULL\n(2 row(s) affected)\n\n", output);
        Assert.StartsWith("connected to ", error);
        Assert.Contains("encryption: Full", error);
    }

    /// <summary>An error is told and the script goes on, except after the last batch.</summary>
    [Fact]
    public async Task Runs_the_batches_of_a_script()
    {
        await using var server = Start();
        var (code, output, error) = await RunAsync([], "ERROR\nGO\nPRINT\n go \n\nCOUNT", Connection(server));
        Assert.Equal(0, code);
        Assert.Equal("(3 row(s) affected)\n\n", output);
        Assert.Contains("error: refused\nprinted\n", error);

        (code, output, error) = await RunAsync([Connection(server)], "COUNT\nGO\nERROR\n");
        Assert.Equal(1, code);
        Assert.Equal("(3 row(s) affected)\n\n", output);
        Assert.EndsWith("error: refused\n", error);
    }

    [Fact]
    public async Task A_lost_connection_ends_the_script_with_an_error()
    {
        await using var server = Start();
        var (code, output, error) = await RunAsync([Connection(server)], "CLOSE\nGO\nCOUNT\nGO\n");
        Assert.Equal((1, ""), (code, output));
        Assert.Contains("error: A transport-level error", error);
    }

    private static TestServer Start() => TestServer.Start(
        new DelegateHandler((_, query) => query.Sql.Trim() switch
        {
            "ROWS" =>
            [
                new Reply.Rows(
                    [
                        new ColumnMetadata("id", TypeInfo.FromSqlType("int")!),
                        new ColumnMetadata("full name", TypeInfo.FromSqlType("nvarchar(50)")!),
                    ],
                    [[1, "Ada"], [2, SqlValue.Null]]),
            ],
            "COUNT" => [new Reply.Count(3)],
            "PRINT" => [new Reply.Info(0, "printed"), new Reply.Done()],
            "CLOSE" => [new Reply.Close()],
            _ => [new Reply.Error(50000, "refused")],
        }),
        new SqlServerOptions { Certificate = TestTdsClient.Certificate });

    private static string Connection(TestServer server) =>
        $"Server={server.DataSource};User Id=sa;Password=secret;TrustServerCertificate=True";

    private static async Task<(int Code, string Output, string Error)> RunAsync(
        string[] args,
        string input = "",
        string? variable = null)
    {
        using var output = new StringWriter { NewLine = "\n" };
        using var error = new StringWriter { NewLine = "\n" };
        var tool = new Tool
        {
            Input = new StringReader(input),
            Output = output,
            Error = error,
            Options = new() { StreamConnector = MemoryNetwork.Instance },
            Variable = name => name == "IRONSQL_CONNECTION" ? variable : null,
        };
        var code = await tool.RunAsync(args).WaitAsync(TimeSpan.FromSeconds(30));
        return (code, output.ToString(), error.ToString().ReplaceLineEndings("\n"));
    }
}
