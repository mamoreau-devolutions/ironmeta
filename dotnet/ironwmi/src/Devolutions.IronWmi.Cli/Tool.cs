using System.Net.Sockets;
using System.Security.Authentication;
using Devolutions.IronMeta.Security;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.WinRm;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Cli;

/// <summary>A command failed, for a reason that the message tells.</summary>
internal sealed class ToolException(string message, Exception? innerException = null)
    : Exception(message, innerException);

/// <summary>The commands of <c>ironwmi</c>.</summary>
internal sealed class Tool
{
    private const int Failure = 1;
    private const int WrongUsage = 2;

    /// <summary>What shells give for a program that Ctrl+C ended.</summary>
    private const int Interrupted = 130;

    /// <summary>The time that ending the connections may take.</summary>
    private static readonly TimeSpan ClosingTime = TimeSpan.FromSeconds(10);

    private static readonly HashSet<string> Commands =
    [
        "query", "get", "call", "watch", "associators", "references", "identify", "create", "set", "delete", "classes",
        "class",
    ];

    public required TextWriter Output { get; init; }

    public required TextWriter Error { get; init; }

    /// <summary>Reads an environment variable.</summary>
    public required Func<string, string?> Variable { get; init; }

    /// <summary>Runs a command line; returns the exit code.</summary>
    public async Task<int> RunAsync(IReadOnlyList<string> args, CancellationToken cancellationToken = default)
    {
        Arguments arguments;
        try
        {
            arguments = Arguments.Parse(args, Variable);
        }
        catch (UsageException e)
        {
            await Error.WriteAsync(
                e.Message.Length == 0 ? Arguments.Usage : $"ironwmi: {e.Message}\n\n{Arguments.Usage}");
            return WrongUsage;
        }

        try
        {
            var code = await RunAsync(arguments, cancellationToken);
            await FlushAsync();
            return code;
        }
        catch (OutputException e) when (e.IsClosed)
        {
            // Nothing is left to do when nobody reads the results (`| head`).
            return 0;
        }
        catch (OutputException e)
        {
            await Error.WriteAsync($"ironwmi: {e.Message}\n");
            return Failure;
        }
    }

    /// <summary>
    /// Runs <paramref name="action"/>, then ends <paramref name="resource"/>, without waiting for long: a server that does not
    /// answer any more must not keep the tool.
    /// </summary>
    internal static async Task UseAsync<T>(T resource, Func<T, Task> action)
        where T : IAsyncDisposable
    {
        try
        {
            await action(resource);
        }
        finally
        {
            try
            {
                await resource.DisposeAsync().AsTask().WaitAsync(ClosingTime);
            }
            catch (Exception)
            {
                // What the command did stands; the server cleans up by itself later.
            }
        }
    }

    /// <summary>Writes a line of results.</summary>
    internal void Print(string line)
    {
        try
        {
            Output.Write(line);
            Output.Write('\n');
        }
        catch (IOException e)
        {
            throw new OutputException(e);
        }
    }

    internal async Task FlushAsync()
    {
        try
        {
            await Output.FlushAsync();
        }
        catch (IOException e)
        {
            throw new OutputException(e);
        }
    }

    private async Task<int> RunAsync(Arguments args, CancellationToken cancellationToken)
    {
        try
        {
            if (!Commands.Contains(args.Command) && ServerReport.Namespace(args.Command) is null)
            {
                throw new ToolException("unknown command");
            }

            if (args.Credential is null)
            {
                Print(await WinRmTransport.IdentifyAsync(Connections.WinRm(args, Error), cancellationToken));
            }
            else
            {
                await UseAsync(
                    await Session.ConnectAsync(this, args, cancellationToken),
                    session => RunAsync(session, args, cancellationToken));
            }

            return 0;
        }
        catch (Exception e) when (e is not OutputException)
        {
            // What was found before the error comes first.
            await FlushAsync();
            if (cancellationToken.IsCancellationRequested)
            {
                return Interrupted;
            }

            await Error.WriteAsync($"ironwmi: {Describe(e)}\n");
            return Failure;
        }
    }

    private async Task RunAsync(Session session, Arguments args, CancellationToken cancellationToken)
    {
        switch (args.Command)
        {
            case "query":
                await session.QueryAsync(args.Argument(0, "a WQL query"), cancellationToken);
                break;
            case "get":
                await session.GetAsync(args.Argument(0, "a path"), cancellationToken);
                break;
            case "call":
                var target = args.Argument(0, "a path");
                await session.InvokeAsync(target, args.Argument(1, "a method"), args.Values(2), cancellationToken);
                break;
            case "watch":
                await session.WatchAsync(
                    args.Argument(0, "a WQL event query"), args.Count ?? ulong.MaxValue, cancellationToken);
                break;
            case "associators":
                await session.QueryAssociatedAsync(
                    AssociationKind.Associators, args.Argument(0, "a path"), args.Association, cancellationToken);
                break;
            case "references":
                await session.QueryAssociatedAsync(
                    AssociationKind.References, args.Argument(0, "a path"), args.Association, cancellationToken);
                break;
            case "create":
                var created = await session.CreateAsync(args.Argument(0, "a class"), args.Values(1), cancellationToken);
                Print(created is null ? "created" : $"created {created}");
                break;
            case "set":
                var path = args.Argument(0, "a path");
                await session.UpdateAsync(
                    path,
                    args.Values(1) is { Count: > 0 } values
                        ? values
                        : throw new ToolException("set needs name=value arguments"),
                    cancellationToken);
                Print("updated");
                break;
            case "delete":
                await session.DeleteAsync(args.Argument(0, "a path"), cancellationToken);
                Print("deleted");
                break;
            case "classes":
                var superclass = args.Rest.Count > 0 ? args.Rest[0] : "";
                foreach (var name in (await session.ListClassesAsync(superclass, !args.IsShallow, cancellationToken))
                    .OrderBy(Syntax.ToLower, StringComparer.Ordinal))
                {
                    Print(name);
                }

                break;
            case "class":
                Print(await session.GetClassAsync(args.Argument(0, "a class"), cancellationToken));
                break;
            case "identify":
                Print(await session.IdentifyAsync(cancellationToken));
                break;
            default:
                var sections = await ServerReport.ReadAsync(args.Command, session.Rows, cancellationToken);
                Print((args.IsJson ? ServerReport.Json(sections) : ServerReport.Text(sections)).TrimEnd('\n'));
                break;
        }
    }

    private void Print(Identity identity)
    {
        Print($"ProductVendor = {identity.ProductVendor}");
        Print($"ProductVersion = {identity.ProductVersion}");
        foreach (var version in identity.ProtocolVersions)
        {
            Print($"ProtocolVersion = {version}");
        }

        foreach (var profile in identity.SecurityProfiles)
        {
            Print($"SecurityProfile = {profile}");
        }
    }

    private void Print(ClassSchema schema)
    {
        Print(schema.Superclass is null ? $"class {schema.Name}" : $"class {schema.Name} : {schema.Superclass}");

        // By name, as Windows lists them, whatever order the server gave.
        foreach (var property in schema.Properties.OrderBy(p => Syntax.ToLower(p.Name), StringComparer.Ordinal))
        {
            Print($"  {(property.Key ? "[key] " : "")}{Syntax.Show(property)} {property.Name}");
        }

        foreach (var method in schema.Methods)
        {
            var parameters = method.Parameters.Select(p =>
            {
                var direction = p.Output ? p.Input ? "in, out" : "out" : "in";
                return $"[{direction}] {Syntax.Show(p)} {p.Name}";
            });
            var returns = method.ReturnType is { } type ? Schema.CimTypeName(type) : "void";
            var modifier = method.IsStatic ? "static " : "";
            Print($"  {modifier}{returns} {method.Name}({string.Join(", ", parameters)})");
        }
    }

    /// <summary>
    /// The message of an error, after what failed, with those of its causes that it does not repeat.
    /// </summary>
    private static string Describe(Exception error)
    {
        var text = error switch
        {
            WmiException => "WMI: ",
            RpcException => "DCOM: ",
            WinRmException => "HTTP: ",
            IOException or SocketException or TimeoutException => "I/O: ",
            AuthenticationException or SecurityContextException => "authentication: ",
            _ => "",
        } + MessageOf(error);
        for (var cause = error.InnerException; cause is not null; cause = cause.InnerException)
        {
            if (!text.Contains(MessageOf(cause), StringComparison.Ordinal))
            {
                text += $": {MessageOf(cause)}";
            }
        }

        return text;
    }

    /// <summary>The message, without the name of the parameter that .NET adds to it.</summary>
    private static string MessageOf(Exception error) => error switch
    {
        PropertyTypeException e => $"property {e.Property} is of type {Schema.CimTypeName(e.Expected)}, not that of the value",
        ArgumentException { ParamName: { } name } e =>
            e.Message.Replace($" (Parameter '{name}')", "", StringComparison.Ordinal),
        _ => error.Message,
    };
}
