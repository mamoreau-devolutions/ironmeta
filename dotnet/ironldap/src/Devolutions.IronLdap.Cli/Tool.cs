using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Cli;

/// <summary>The commands of <c>ironldap</c>.</summary>
internal sealed partial class Tool
{
    public static readonly UTF8Encoding StrictUtf8 = new(false, true);

    private bool _decodes;

    /// <summary>The standard input, for an LDIF file.</summary>
    public required Stream Input { get; init; }

    public required TextWriter Output { get; init; }

    public required TextWriter Error { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>Opens the connections to the server.</summary>
    public IStreamConnector Connector { get; init; } = LdapTcpConnector.Instance;

    /// <summary>Runs a command line; returns the exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        try
        {
            var arguments = Arguments.Parse(args, Variable);
            arguments.Client = arguments.Client with { Connector = Connector };
            if (arguments.Warning is not null)
            {
                await Error.WriteLineAsync($"warning: {arguments.Warning}");
            }

            _decodes = arguments.Decode;
            await RunAsync(arguments, cancellationToken);
            await FlushAsync();
            return 0;
        }
        catch (UsageException e)
        {
            await Error.WriteAsync(
                e.Message.Length == 0 ? Arguments.Usage : $"error: {e.Message}\n\n{Arguments.Usage}");
            return 2;
        }
        catch (OutputException e) when (e.IsClosed)
        {
            // Nothing is left to do when nobody reads the results (`| head`).
            return 0;
        }
        catch (Exception e) when (e is not OperationCanceledException)
        {
            // What was found before the error comes first.
            try
            {
                await FlushAsync();
            }
            catch (OutputException)
            {
            }

            await Error.WriteLineAsync($"error: {Describe(e)}");
            return 1;
        }
    }

    /// <summary>The message of an error, with those of its causes that it does not repeat.</summary>
    private static string Describe(Exception error)
    {
        var text = error.Message;
        for (var cause = error.InnerException; cause is not null; cause = cause.InnerException)
        {
            if (!text.Contains(cause.Message, StringComparison.Ordinal))
            {
                text += $": {cause.Message}";
            }
        }

        return text;
    }

    private async Task RunAsync(Arguments args, CancellationToken cancellationToken)
    {
        if (args.Command == "proxy")
        {
            await ProxyAsync(args, cancellationToken);
            return;
        }

        if (args.Command == "adws-proxy")
        {
            await AdwsProxyAsync(args, cancellationToken);
            return;
        }

        Func<LdapClient, Arguments, CancellationToken, Task> command = args.Command switch
        {
            "rootdse" => RootDseAsync,
            "whoami" => WhoAmIAsync,
            "search" => SearchAsync,
            "values" => ValuesAsync,
            "modify" => ModifyAsync,
            "passwd" => ChangePasswordAsync,
            "refresh" => RefreshAsync,
            "check" => CheckAsync,
            _ => throw new UsageException("unknown command"),
        };
        await using var client = await LdapClient.ConnectAsync(args.Client, cancellationToken);
        await command(client, args, cancellationToken);
    }

    private async Task RootDseAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var found = await client.SearchAsync(SearchRequest.RootDse("*", "+"), null, cancellationToken);
        foreach (var entry in found.Entries)
        {
            Print(entry);
        }
    }

    private async Task WhoAmIAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var identity = await client.WhoAmIAsync(cancellationToken);
        Print(identity.Length == 0 ? "anonymous" : identity);
    }

    private async Task ValuesAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var attribute = args.Operand ?? throw new UsageException("values needs an attribute");
        var values = await client.ReadAllValuesAsync(args.Url.Dn, attribute, null, cancellationToken);
        foreach (var value in values)
        {
            Print(attribute, value);
        }

        await FlushAsync();
        await Error.WriteLineAsync($"{values.Count} values");
    }

    /// <summary>
    /// Whether the user's password is right, through Active Directory's fast concurrent bind, which checks the
    /// credentials without logging the connection in.
    /// </summary>
    private async Task CheckAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var user = args.User ?? throw new UsageException("check needs --user");
        await client.FastBindAsync(cancellationToken);
        try
        {
            await client.BindAsync(LdapAuthentication.Simple(user, args.Password), cancellationToken);
            await ReportAsync("valid");
        }
        catch (LdapResultException e) when (e.ResultCode == ResultCode.InvalidCredentials)
        {
            await ReportAsync("invalid");
            throw new ToolException("invalid credentials");
        }
    }

    private async Task RefreshAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        if (!uint.TryParse(args.Operand, NumberStyles.None, CultureInfo.InvariantCulture, out var ttl))
        {
            throw new UsageException("refresh needs a time to live in seconds");
        }

        var dn = Dn(args, "refresh needs the DN of the dynamic object in the URL");
        var granted = await client.RefreshTtlAsync(dn, ttl, cancellationToken);
        await ReportAsync(granted.ToString(CultureInfo.InvariantCulture));
    }

    private async Task ChangePasswordAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var password = Variable("IRONLDAP_NEW_PASSWORD")
            ?? throw new ToolException("passwd takes the new password from $IRONLDAP_NEW_PASSWORD");
        var dn = Dn(args, "passwd needs the DN of the account in the URL");
        if (!client.IsTls && !client.HasSaslLayer)
        {
            throw new ToolException(
                "passwd would send the new password in clear: use ldaps://, --starttls or a sealed bind");
        }

        if (args.Reset)
        {
            await client.ModifyAsync(
                ModifyRequest.ResetPassword(dn, password),
                args.PolicyHints ? [Control.Create(new PolicyHints(PolicyHints.Enforce), true)] : null,
                cancellationToken);
            await ReportAsync($"reset the password of {dn}");
        }
        else
        {
            await client.ChangePasswordAsync(dn, args.Password, password, cancellationToken);
            await ReportAsync($"changed the password of {dn}");
        }
    }

    private async Task ModifyAsync(LdapClient client, Arguments args, CancellationToken cancellationToken)
    {
        var path = args.Operand ?? throw new UsageException("modify needs an LDIF file");
        IReadOnlyList<ProtocolOp> requests;
        try
        {
            requests = Ldif.Parse(StrictUtf8.GetString(await ReadAsync(path, cancellationToken)));
        }
        catch (Exception e) when (e is FormatException or DecoderFallbackException)
        {
            throw new ToolException(e is FormatException ? e.Message : $"{path}: the file is not UTF-8", e);
        }

        Control[] ControlsOf(ProtocolOp request) => request switch
        {
            DelRequest when args.TreeDelete => [Control.Create(new TreeDelete(), true)],
            ModifyRequest when args.Permissive => [Control.Create(new PermissiveModify())],
            _ => [],
        };

        if (args.Atomic)
        {
            if (requests.OfType<ModifyDnRequest>().FirstOrDefault() is { } rename)
            {
                throw new ToolException($"{rename.Entry}: --atomic cannot rename");
            }

            var batch = requests.Select((request, i) => new LdapMessage(i + 1, request, ControlsOf(request)));
            var response = await client.BatchAsync([.. batch], cancellationToken);
            string DnOf(int id) => id > 0 && id <= requests.Count ? Ldif.Dn(requests[id - 1]) : "?";
            if (response.Failure is var (failed, result))
            {
                var message = result.DiagnosticMessage.Length == 0 ? "" : $" ({result.DiagnosticMessage})";
                throw new ToolException($"{DnOf(failed)}: {result.ResultCode}{message}; nothing was changed");
            }

            foreach (var message in response.Messages)
            {
                if (Done(message.ProtocolOp) is { } done)
                {
                    await ReportAsync($"{done} {DnOf(message.MessageId)}");
                }
            }

            return;
        }

        foreach (var request in requests)
        {
            LdapMessage response;
            try
            {
                response = await client.RequestAsync(request, ControlsOf(request), cancellationToken);
                if (response.ProtocolOp is ResultResponse { Result: { IsSuccess: false } result })
                {
                    throw new LdapResultException(Verb(request), result);
                }
            }
            catch (Exception e) when (e is not OperationCanceledException)
            {
                throw new ToolException($"{Ldif.Dn(request)}: {e.Message}", e);
            }

            await ReportAsync($"{Done(response.ProtocolOp)} {Ldif.Dn(request)}");
        }

        static string? Done(ProtocolOp response) => response switch
        {
            AddResponse => "added",
            DelResponse => "deleted",
            ModifyResponse => "modified",
            ModifyDnResponse => "renamed",
            _ => null,
        };

        static string Verb(ProtocolOp request) => request switch
        {
            AddRequest => "add",
            DelRequest => "delete",
            ModifyRequest => "modify",
            _ => "modify DN",
        };
    }

    private async Task<byte[]> ReadAsync(string path, CancellationToken cancellationToken)
    {
        if (path != "-")
        {
            return await File.ReadAllBytesAsync(path, cancellationToken);
        }

        using var copy = new MemoryStream();
        await Input.CopyToAsync(copy, cancellationToken);
        return copy.ToArray();
    }

    private static string Dn(Arguments args, string missing) =>
        args.Url.Dn.Length > 0 ? args.Url.Dn : throw new UsageException(missing);
}

/// <summary>A command failed, for a reason that the message tells.</summary>
internal sealed class ToolException(string message, Exception? innerException = null)
    : Exception(message, innerException);
