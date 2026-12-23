using System.Diagnostics;
using System.Globalization;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Devolutions.IronLdap.Tests.Client;
using Xunit;
using static Devolutions.IronLdap.Tests.Cli.Commands;

namespace Devolutions.IronLdap.Tests.Cli;

/// <summary>A program that serves on ports it prints, and ends with its standard input or when killed.</summary>
internal sealed class ServerProgram : IAsyncDisposable
{
    private readonly Process _process;
    private readonly StringBuilder _log = new();

    private ServerProgram(Process process)
    {
        _process = process;
        _process.ErrorDataReceived += (_, line) =>
        {
            lock (_log)
            {
                _log.Append(CultureInfo.InvariantCulture, $"{DateTime.UtcNow:mm:ss.fff} {line.Data}\n");
            }
        };
        _process.BeginErrorReadLine();
    }

    public int Port { get; private set; }

    /// <summary>The port for LDAPS, if any.</summary>
    public int TlsPort { get; private set; }

    /// <summary>What it wrote to its standard error, and when.</summary>
    public string Log
    {
        get
        {
            lock (_log)
            {
                return _log.ToString();
            }
        }
    }

    public static async Task<ServerProgram> StartAsync(string program, bool hasTlsPort, params string[] args)
    {
        var server = new ServerProgram(Process.Start(new ProcessStartInfo(program, args)
        {
            Environment = { ["IRONLDAP_PASSWORD"] = Password, ["IRONLDAP_PROXY_TOKEN"] = "token" },
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
        })!);
        try
        {
            server.Port = await server.ReadPortAsync("listening on ");
            server.TlsPort = hasTlsPort ? await server.ReadPortAsync("listening for TLS on ") : 0;
            return server;
        }
        catch
        {
            await server.DisposeAsync();
            throw;
        }
    }

    public async ValueTask DisposeAsync()
    {
        _process.Kill();
        await _process.WaitForExitAsync();
        _process.Dispose();
    }

    private async Task<int> ReadPortAsync(string prefix)
    {
        var line = await _process.StandardOutput.ReadLineAsync().WaitAsync(ScriptedServer.Patience) ?? "";
        Assert.StartsWith(prefix, line, StringComparison.Ordinal);
        return IPEndPoint.Parse(line[prefix.Length..]).Port;
    }
}

/// <summary>What commands printed, and what the failed ones said, which is not the same for all programs.</summary>
internal sealed record Recording(string Text, string Errors)
{
    public void AssertSame(Recording other) => Assert.True(
        Text == other.Text,
        $"the output differs.\n{Difference(other)}\nErrors of the first:\n{Errors}\nErrors of the second:\n{other.Errors}");

    private string Difference(Recording other)
    {
        var (first, second) = (Text.Split('\n'), other.Text.Split('\n'));
        var line = first.Zip(second).TakeWhile(lines => lines.First == lines.Second).Count();
        return string.Join('\n', first.Skip(line - 2).Take(4).Append("instead of:").Concat(second.Skip(line - 2).Take(4)));
    }
}

/// <summary>What a sequence of commands prints, whoever runs them.</summary>
/// <param name="program">The command-line tool to run; null for the C# one, in this process.</param>
/// <param name="url">The scheme and address of the server.</param>
/// <param name="options">The options of every command: how to connect and bind.</param>
/// <param name="password">The password to bind with.</param>
/// <param name="directory">Where to write files.</param>
internal sealed partial class Transcript(
    string? program,
    string url,
    string[] options,
    string password,
    string directory)
{
    private readonly StringBuilder _text = new();
    private readonly StringBuilder _errors = new();

    /// <summary>Reads and changes the directory in every way there is.</summary>
    public async Task<Recording> RecordAsync()
    {
        const string Unit = $"OU=Unit,{Base}";
        var cookie = Path.Combine(directory, Path.GetRandomFileName());
        await RunAsync("", "whoami", "");
        await RunAsync("", "search", "?defaultNamingContext,supportedLDAPVersion?base");
        var users = string.Concat(Enumerable.Range(0, 5).Select(i =>
            $"dn: CN=User{i},{Unit}\nobjectClass: user\n"
            + $"description:: w4l0w6{(char)('A' + i)}=\nemployeeID: {i % 3}\n\n"));
        var members = string.Concat(Enumerable.Range(0, 5).Select(i => $"member: CN=User{i},{Unit}\n"));
        await ModifyAsync(
            $"dn: {Unit}\nobjectClass: organizationalUnit\n\n{users}"
            + $"dn: CN=Group,{Unit}\nobjectClass: group\n{members}\n"
            + $"dn: CN=Dynamic,{Unit}\nobjectClass: contact\nobjectClass: dynamicObject\nentryTTL: 1000\n");
        const string Found = $"{Unit}?cn,description,employeeID?sub?(&(objectClass=user)(!(cn=User3))(employeeID>=1))";
        await RunAsync("", "search", Found);
        await RunAsync("", "search", $"{Unit}?employeeID?one?(cn=*)", "--sort", "-employeeID,cn", "--page", "2");
        await RunAsync("", "search", $"{Unit}?1.1?one?(cn=*)", "--sort", "cn", "--vlv", "1,1,3");
        await RunAsync("", "search", $"{Unit}?1.1?one?(cn=*)", "--sort", "cn", "--vlv", "0,1,=User2");
        await RunAsync("", "search", $"CN=Group,{Unit}?cn?base", "--asq", "member", "--extended-dn");
        await RunAsync("", "search", $"CN=Group,{Unit}", "--decode");
        await RunAsync("", "values", $"CN=Group,{Unit}", "member");
        await RunAsync("", "search", $"{Unit}?1.1?one?(cn=User1)", "--stats");
        await RunAsync("", "search", $"{Base}?1.1?sub?(cn=Group)", "--phantom-root", "--domain-scope");
        await RunAsync("", "search", $"{Base}?nTSecurityDescriptor?base", "--sd-flags", "owner,dacl");
        await RunAsync("", "refresh", $"CN=Dynamic,{Unit}", "5000");
        await RunAsync("", "refresh", $"CN=Group,{Unit}", "5000");

        await RunAsync("", "search", $"{Base}?description?sub?(objectClass=user)", "--dirsync", cookie);
        await ModifyAsync(
            $"dn: CN=User1,{Unit}\nchangetype: modify\nreplace: description\ndescription: changed\n-\n"
            + "add: mail\nmail: a@example.com\nmail: b@example.com\n-\ndelete: employeeID\n-\n\n"
            + $"dn: CN=User2,{Unit}\nchangetype: modrdn\nnewrdn: CN=Moved\ndeleteoldrdn: 1\nnewsuperior: {Base}\n");
        await RunAsync("", "search", $"{Base}?description,mail?sub?(objectClass=user)", "--dirsync", cookie);

        const string Again = $"dn: CN=User1,{Unit}\nchangetype: modify\nadd: mail\nmail: a@example.com\n";
        await ModifyAsync(Again);
        await ModifyAsync(Again, "--permissive");
        await ModifyAsync(
            $"dn: CN=First,{Unit}\nobjectClass: contact\n\ndn: CN=User0,{Unit}\nchangetype: delete\n",
            "--atomic");
        await ModifyAsync(
            $"dn: CN=Second,{Unit}\nobjectClass: contact\n\ndn: CN=First,{Unit}\nobjectClass: contact\n",
            "--atomic");
        await RunAsync("", "search", $"{Unit}?cn?one");

        await RunAsync("", "passwd", Admin);
        await RunAsync("", "whoami", "");
        await RunAsync("", "passwd", Admin, "--reset", "--policy-hints", "-p", "N3w-pass!");
        await RunAsync("", "whoami", "", "-p", "wrong");
        await ModifyAsync($"dn: {Unit}\nchangetype: delete\n");
        await ModifyAsync($"dn: {Unit}\nchangetype: delete\n", "--tree-delete");
        await RunAsync("", "search", $"{Base}?cn?sub?(cn=First)");
        await RunAsync("", "search", $"{Base}?isDeleted?sub?(cn=First)", "--show-deleted");
        return new Recording(_text.ToString(), _errors.ToString());
    }

    /// <summary>Only reads, from Active Directory.</summary>
    public async Task<string> ReadAsync(string dn)
    {
        await RunAsync("", "whoami", "");
        await RunAsync("", "search", "?namingContexts,supportedControl,supportedSASLMechanisms,dnsHostName?base");
        await RunAsync("", "search", $"CN=Users,{dn}??base", "--decode", "--sd-flags", "owner,group,dacl");
        await RunAsync("", "search", $"{dn}?1.1?sub?(objectClass=group)", "--page", "10", "--sort", "cn");
        await RunAsync("", "search", $"CN=Users,{dn}?1.1?one?(cn=D*)", "--sort", "cn", "--vlv", "0,3,2");
        await RunAsync("", "search", $"CN=Administrators,CN=Builtin,{dn}?cn,objectSid?base", "--asq", "member");
        await RunAsync("", "search", $"CN=Administrators,CN=Builtin,{dn}?objectSid?base", "--extended-dn", "--decode");
        await RunAsync("", "values", $"CN=Administrators,CN=Builtin,{dn}", "member");
        await RunAsync("", "search", $"{dn}?1.1?one", "--follow");
        await RunAsync("", "search", $"{dn}?1.1?sub?(cn=Administrator)", "--domain-scope");
        await RunAsync("", "search", $"CN=ironldap-missing,{dn}?cn?base");
        await RunAsync("", "whoami", "", "-p", "wrong-password");
        return _text.ToString();
    }

    /// <summary>What differs from one run to another: GUIDs, times.</summary>
    [GeneratedRegex(@"(?<=objectGUID:: )\S+|[0-9a-f]{8}(-[0-9a-f]{4}){3}-[0-9a-f]{12}|(?<=Call time.*: )\d+"
        + @"|\d{14}\.0Z")]
    private static partial Regex Varying();

    private Task ModifyAsync(string ldif, params string[] more) => RunAsync(ldif, "modify", "", ["-", .. more]);

    private async Task RunAsync(string input, string command, string path, params string[] more)
    {
        var escaped = Uri.EscapeDataString(path)
            .Replace("%3F", "?", StringComparison.Ordinal)
            .Replace("%2C", ",", StringComparison.Ordinal);
        string[] args = [command, $"{url}/{escaped}", .. options, .. more];
        var started = DateTime.UtcNow;
        Outcome outcome;
        try
        {
            outcome = program is null
                ? await Commands.RunAsync(args, input, password, "N3w-pass!")
                : await RunProgramAsync(args, input);
        }
        catch (TimeoutException e)
        {
            var client = program is null ? "C#" : "Rust";
            throw new TimeoutException(
                $"{command} {path}, by the {client} client, still ran {DateTime.UtcNow - started} after "
                + $"{started:mm:ss.fff}. {e.Message}",
                e);
        }

        // The texts of errors differ, and the names of files.
        var shown = string.Join(' ', more.Select(option => Path.IsPathRooted(option) ? "<file>" : option));
        _text.Append(CultureInfo.InvariantCulture, $"$ {command} {path} {shown}\n");
        _text.Append(Varying().Replace(outcome.Output, "~").ReplaceLineEndings("\n"));
        _text.Append(CultureInfo.InvariantCulture, $"exit code {outcome.Code}\n");
        if (outcome.Code != 0)
        {
            _text.Append(CultureInfo.InvariantCulture, $"{ResultCode().Match(outcome.Error)}\n");
            _errors.Append(
                CultureInfo.InvariantCulture,
                $"{command} {path} {shown}, {started:mm:ss.fff} to {DateTime.UtcNow:mm:ss.fff}: {outcome.Error}\n");
        }
    }

    [GeneratedRegex(@"[a-z]+[A-Z]\w+ \(\d+\)")]
    private static partial Regex ResultCode();

    private async Task<Outcome> RunProgramAsync(string[] args, string input)
    {
        using var process = Process.Start(new ProcessStartInfo(program!, args)
        {
            Environment = { ["IRONLDAP_PASSWORD"] = password, ["IRONLDAP_NEW_PASSWORD"] = "N3w-pass!" },
            RedirectStandardInput = true,
            RedirectStandardOutput = true,
            RedirectStandardError = true,
            StandardOutputEncoding = Encoding.UTF8,
            StandardErrorEncoding = Encoding.UTF8,
        })!;
        var (output, error) = (process.StandardOutput.ReadToEndAsync(), process.StandardError.ReadToEndAsync());
        await process.StandardInput.WriteAsync(input);
        process.StandardInput.Close();
        try
        {
            // Longer than TCP takes to give up a connection: the program then says so.
            var patience = TimeSpan.FromSeconds(60);
            await Task.WhenAll(output, error).WaitAsync(patience);
            await process.WaitForExitAsync().WaitAsync(patience);
        }
        catch (TimeoutException)
        {
            process.Kill();
            await process.WaitForExitAsync();
            throw new TimeoutException($"Its output: {await output}{await error}");
        }

        return new Outcome(process.ExitCode, await output, await error);
    }
}
