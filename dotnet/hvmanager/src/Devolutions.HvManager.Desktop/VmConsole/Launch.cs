using System.Globalization;
using Devolutions.HvManager.Desktop.Dialogs;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>What the command line asks for.</summary>
public abstract record Start
{
    private Start()
    {
    }

    public static Start Manager { get; } = new ManagerStart();

    public sealed record ManagerStart : Start;

    public sealed record ConsoleStart(ConsoleTarget Target) : Start;

    /// <summary>Nothing that can be done: the text says why, or how to use it.</summary>
    public sealed record ExplainStart(string Text) : Start;
}

/// <summary>The virtual machine to connect to, as far as it is known.</summary>
public sealed record ConsoleTarget
{
    public string? Server { get; set; }

    public string? Machine { get; set; }

    public string? Id { get; set; }

    public ushort? Number { get; set; }

    public bool EditsOptions { get; set; }

    /// <summary>The name of a saved one.</summary>
    public string? Credential { get; set; }

    public string? User { get; set; }

    public string? Password { get; set; }
}

/// <summary>Opening a console without the main window: the command line. The dialog that asks for the virtual machine is <see cref="DialogLauncher.LaunchConsole"/>.</summary>
public static class Launch
{
    public const string Usage = """
        hvmanager
            Opens the manager.

        hvmanager connect
            Asks for the virtual machine to connect to.

        hvmanager connect <server> <virtual machine> [options]
        hvmanager connect <server> -G <identifier> [options]
            Connects to a virtual machine.

        Options:
        -G <identifier>: the identifier of the virtual machine, which has precedence over its name.
        -C <count>: how many windows were opened before, for the place of this one.
        /edit: asks for the settings of the enhanced session, also when some are saved.
        /credential <name>: uses the user name and the password of a saved credential.
        /user <name>: connects as another user, with /password or a question for it.
        /password <password>: the password of that user.
        """;

    /// <summary>Understand the command line, without the name of the program.</summary>
    public static Start Parse(IEnumerable<string> arguments)
    {
        ArgumentNullException.ThrowIfNull(arguments);
        using var enumerator = arguments.GetEnumerator();
        if (!enumerator.MoveNext())
        {
            return Start.Manager;
        }

        if (!enumerator.Current.Equals("connect", StringComparison.OrdinalIgnoreCase))
        {
            return new Start.ExplainStart(Usage);
        }

        var error = ParseTarget(enumerator, out var target);
        return error is null ? new Start.ConsoleStart(target) : new Start.ExplainStart(error);
    }

    /// <summary>Returns what to tell the user when the arguments are wrong.</summary>
    private static string? ParseTarget(IEnumerator<string> arguments, out ConsoleTarget target)
    {
        target = new ConsoleTarget();
        while (arguments.MoveNext())
        {
            var argument = arguments.Current;
            if (argument.Length == 0 || (argument[0] != '/' && argument[0] != '-'))
            {
                if (target.Server is null)
                {
                    target.Server = argument;
                }
                else if (target.Machine is null)
                {
                    target.Machine = argument;
                }
                else
                {
                    return $"\u201c{argument}\u201d is one argument too many.\n\n{Usage}";
                }

                continue;
            }

            var option = argument[1..].TrimStart('-').ToLowerInvariant();
            string? Value() => arguments.MoveNext() ? arguments.Current : null;
            var missing = $"The option {argument} needs a value.";
            switch (option)
            {
                case "edit":
                    target.EditsOptions = true;
                    break;
                case "g":
                    {
                        if (Value() is not { } text)
                        {
                            return missing;
                        }

                        target.Id = Identifier(text);
                        if (target.Id is null)
                        {
                            return $"\u201c{text}\u201d is not the identifier of a virtual machine.";
                        }

                        break;
                    }

                case "c":
                    {
                        if (Value() is not { } text)
                        {
                            return missing;
                        }

                        if (!ushort.TryParse(text, NumberStyles.None, CultureInfo.InvariantCulture, out var number))
                        {
                            return $"\u201c{text}\u201d is not a number.";
                        }

                        target.Number = number;
                        break;
                    }

                case "credential":
                    target.Credential = Value();
                    if (target.Credential is null)
                    {
                        return missing;
                    }

                    break;
                case "user":
                    target.User = Value();
                    if (target.User is null)
                    {
                        return missing;
                    }

                    break;
                case "password":
                    target.Password = Value();
                    if (target.Password is null)
                    {
                        return missing;
                    }

                    break;
                case "?" or "h" or "help":
                    return Usage;
                default:
                    return $"There is no option {argument}.\n\n{Usage}";
            }
        }

        if (target.Credential is not null && (target.User is not null || target.Password is not null))
        {
            return "A saved credential has a user and a password: it cannot be used together with others.";
        }

        if (target.Password is not null && target.User is null)
        {
            return "A password needs a user.";
        }

        if (target.Server is null && target != new ConsoleTarget())
        {
            return $"The name of the server is missing.\n\n{Usage}";
        }

        return null;
    }

    /// <summary>A GUID, without its braces.</summary>
    internal static string? Identifier(string text)
    {
        text = text.Trim().TrimStart('{').TrimEnd('}');
        var lengths = text.Split('-').Select(part => part.Length);
        var isHex = text.All(c => c == '-' || char.IsAsciiHexDigit(c));
        return isHex && lengths.SequenceEqual([8, 4, 4, 4, 12]) ? text.ToUpperInvariant() : null;
    }

    public static void Explain(AppState state, string text) => Questions.OpenQuestion(state, "Hyper-V Manager", text, null, []);
}
