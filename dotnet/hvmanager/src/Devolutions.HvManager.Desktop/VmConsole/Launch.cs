using System.Globalization;
using Avalonia.Threading;
using Devolutions.HvManager.Core;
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

    private const string ServerPage = "Server";
    private const string MachinePage = "Virtual Machine";

    /// <summary>Open the console that the command line asks for, or say why not.</summary>
    public static void Open(AppState state, ConsoleTarget target)
    {
        ArgumentNullException.ThrowIfNull(state);
        ArgumentNullException.ThrowIfNull(target);
        (string User, string Password)? login = null;
        if (target.Credential is { } name)
        {
            login = Credentials.Find(name);
            if (login is null)
            {
                Explain(state, $"There is no saved credential \u201c{name}\u201d.");
                return;
            }
        }
        else if (target.User is { } user)
        {
            login = (user, target.Password ?? "");
        }

        var starts = target.Server is not null;
        var draft = new Draft(state, target, login);
        var dialog = new Dialog<Draft>
        {
            Title = "Virtual Machine Connection",
            Size = (700, 440),
            Accept = "Connect",
            Pages =
            [
                new Page<Draft>(ServerPage, RenderServer).Checked(draft => draft.Problem()).Then(Connect),
                new Page<Draft>(MachinePage, RenderMachine).Checked(draft => draft.Machine is null ? "Select a virtual machine." : null),
            ],
            Submit = Submit,
        };
        var form = Forms.OpenDialog(state, "", dialog, draft);
        form.WhenClosed(_ => { });
        if (starts)
        {
            if (form.Draft.Problem() is { } problem)
            {
                form.ShowError(problem);
            }
            else
            {
                Connect(form);
            }
        }
    }

    private sealed class Draft
    {
        public Draft(AppState state, ConsoleTarget target, (string User, string Password)? login)
        {
            Target = target;
            var preferences = state.Preferences;
            Servers = KnownServers(preferences.Servers, preferences.RecentServers);
            if (target.Server is { } name)
            {
                Server = FindServer(Servers, name);
                Host = Server is null ? name : "";
            }
            else
            {
                Server = Servers.Count > 0 ? 0 : null;
            }

            ReadLogin();
            if (login is var (user, password))
            {
                UsesCurrentUser = false;
                (User, Password) = (user, password);
            }
        }

        public ConsoleTarget Target { get; }

        /// <summary>This computer, those of the manager, and those that were used last.</summary>
        public IReadOnlyList<ServerConnectionConfig> Servers { get; }

        /// <summary>The place in the list, none for another computer.</summary>
        public int? Server { get; set; }

        public string Host { get; set; } = "";

        public bool UsesCurrentUser { get; set; } = OperatingSystem.IsWindows();

        public string User { get; set; } = "";

        public string Password { get; set; } = "";

        public bool SavesPassword { get; set; }

        /// <summary>Of the connected server.</summary>
        public string Key { get; set; } = "";

        public IReadOnlyList<VmSummary> Machines { get; set; } = [];

        public int? Machine { get; set; }

        /// <summary>The settings of the picked server, without the user.</summary>
        private ServerConnectionConfig Base() =>
            Server is { } index && index < Servers.Count ? Servers[index] : NewServer(Host.Trim());

        /// <summary>Take the user that is known for the picked server.</summary>
        public void ReadLogin()
        {
            var config = Base();
            if (config.Username.Length == 0)
            {
                // For a recent server, the user may be in the saved password only.
                var other = Credentials.Complete(config with { UseCurrentUser = false });
                if (other.Password.Length > 0 && !config.IsLocal)
                {
                    config = other;
                }
            }
            else
            {
                config = Credentials.Complete(config);
            }

            UsesCurrentUser = config.UseCurrentUser;
            SavesPassword = false;
            (User, Password) = (config.Username, config.Password);
        }

        public string? Problem()
        {
            if (Server is null && Host.Trim().Length == 0)
            {
                return "Enter the name or the address of the computer.";
            }

            if (UsesCurrentUser)
            {
                return null;
            }

            if (User.Trim().Length == 0)
            {
                return "Enter the name of the user.";
            }

            return Password.Length == 0 ? "Enter the password of the user." : null;
        }

        public ServerConnectionConfig Config() =>
            UsesCurrentUser
                ? Base() with { UseCurrentUser = true, Username = "", Password = "" }
                : Base() with { UseCurrentUser = false, Username = User.Trim(), Password = Password };
    }

    internal static ServerConnectionConfig NewServer(string host)
    {
        var config = ServerConnectionConfig.Local();
        var isThisComputer = config.Label.Equals(host, StringComparison.OrdinalIgnoreCase);
        var other = config with { Host = host, DisplayName = host };
        return isThisComputer || other.IsLocal ? config : other;
    }

    internal static List<ServerConnectionConfig> KnownServers(IReadOnlyList<ServerConnectionConfig> saved, IReadOnlyList<string> recent)
    {
        ArgumentNullException.ThrowIfNull(saved);
        ArgumentNullException.ThrowIfNull(recent);
        List<ServerConnectionConfig> servers = [];
        if (OperatingSystem.IsWindows())
        {
            servers.Add(saved.FirstOrDefault(server => server.IsLocal) ?? ServerConnectionConfig.Local());
        }

        foreach (var server in saved.Concat(recent.Select(NewServer)))
        {
            if (FindServer(servers, server.Host) is null)
            {
                servers.Add(server);
            }
        }

        return servers;
    }

    internal static int? FindServer(IReadOnlyList<ServerConnectionConfig> servers, string name)
    {
        ArgumentNullException.ThrowIfNull(servers);
        ArgumentNullException.ThrowIfNull(name);
        var host = NewServer(name.Trim()).Host;
        for (var index = 0; index < servers.Count; index++)
        {
            if (servers[index].Host.Equals(host, StringComparison.OrdinalIgnoreCase)
                || servers[index].Label.Equals(host, StringComparison.OrdinalIgnoreCase))
            {
                return index;
            }
        }

        return null;
    }

    private static void RenderServer(Form<Draft> form)
    {
        var draft = form.Draft;
        var count = draft.Servers.Count;
        List<string> labels = [.. draft.Servers.Select(server => server.IsLocal ? $"This computer ({server.Label})" : server.Label)];
        labels.Add("Another computer\u2026");
        form.Select("Server:", labels, draft.Server ?? count, (form, index) =>
        {
            int? picked = index < count ? index : null;
            if (form.Draft.Server != picked)
            {
                form.Change(draft =>
                {
                    draft.Server = picked;
                    draft.ReadLogin();
                });
            }
        });
        if (draft.Server is null)
        {
            form.Text("Name or address:", draft.Host, (draft, value) => draft.Host = value).Watermark = "host.example.com";
        }

        if (OperatingSystem.IsWindows())
        {
            form.Toggle("Connect as another user", !draft.UsesCurrentUser, (draft, value) => draft.UsesCurrentUser = !value);
        }

        if (!draft.UsesCurrentUser)
        {
            form.Text("User name:", draft.User, (draft, value) => draft.User = value).Watermark = "DOMAIN\\user or user@domain";
            form.Text("Password:", draft.Password, (draft, value) => draft.Password = value).PasswordChar = '\u25cf';
            if (Credentials.CanSave)
            {
                form.Check("Remember the password", draft.SavesPassword, (draft, value) => draft.SavesPassword = value);
            }
        }
    }

    /// <summary>Connect to the server, then open the console when the virtual machine is known, or ask for it.</summary>
    private static void Connect(Form<Draft> form)
    {
        var config = form.Draft.Config();
        var host = config.Host;
        form.Begin($"Connecting to {config.Label}\u2026");
        form.Draft.Key = form.State.ConnectForConsole(config, (state, error) =>
            // The key is known once this returns.
            Dispatcher.UIThread.Post(() => Connected(form, state, host, error)));
    }

    private static void Connected(Form<Draft> form, AppState state, string host, string? error)
    {
        form.End();
        if (form.IsClosed)
        {
            return;
        }

        if (error is not null)
        {
            form.ShowError(error);
            return;
        }

        Remember(form, host);
        var draft = form.Draft;
        List<VmSummary> machines = [.. (state.Server(draft.Key)?.Vms ?? []).OrderBy(vm => vm.Name.ToLowerInvariant(), StringComparer.Ordinal)];
        var found = FindMachine(draft.Target, machines, out var problem);
        draft.Machines = machines;
        draft.Machine = found;

        // The user can pick another one.
        draft.Target.Machine = null;
        draft.Target.Id = null;
        if (found is not null)
        {
            Submit(form);
            return;
        }

        form.GoTo(MachinePage);
        if (problem is not null)
        {
            form.ShowError(problem);
        }
    }

    private static void Remember(Form<Draft> form, string host)
    {
        var draft = form.Draft;
        var saves = draft.SavesPassword && !draft.UsesCurrentUser;
        var (user, password) = (draft.User.Trim(), draft.Password);
        form.State.ChangePreferences(preferences => preferences.RememberServer(host));
        if (saves && Credentials.Save(Credentials.NameOf(host), user, password) is { } error)
        {
            form.State.ReportError($"Cannot remember the password: {error}");
        }
    }

    /// <summary>The place of the virtual machine that the target names, if it does. The problem says why it is not there.</summary>
    internal static int? FindMachine(ConsoleTarget target, IReadOnlyList<VmSummary> machines, out string? problem)
    {
        ArgumentNullException.ThrowIfNull(target);
        ArgumentNullException.ThrowIfNull(machines);
        problem = null;
        if (target.Id is { } id)
        {
            for (var index = 0; index < machines.Count; index++)
            {
                if (machines[index].Id.Equals(id, StringComparison.OrdinalIgnoreCase))
                {
                    return index;
                }
            }
        }

        if (target.Machine is not { } name)
        {
            if (target.Id is not null)
            {
                problem = $"There is no virtual machine {target.Id} on the server.";
            }

            return null;
        }

        var found = Enumerable.Range(0, machines.Count)
            .Where(index => machines[index].Name.Equals(name, StringComparison.OrdinalIgnoreCase))
            .Take(2)
            .ToList();
        switch (found.Count)
        {
            case 1:
                return found[0];
            case 0:
                problem = $"There is no virtual machine \u201c{name}\u201d on the server.";
                return null;
            default:
                problem = $"Several virtual machines have the name \u201c{name}\u201d.";
                return null;
        }
    }

    private static void RenderMachine(Form<Draft> form)
    {
        var draft = form.Draft;
        if (draft.Machines.Count == 0)
        {
            form.Note("The server has no virtual machines, or the user may not see them.");
            return;
        }

        var labels = draft.Machines.Select(vm => $"{vm.Name} ({vm.StateLabel()})").ToList();
        form.Select("Virtual machine:", labels, draft.Machine, (form, index) => form.Draft.Machine = index);
    }

    private static void Submit(Form<Draft> form)
    {
        var draft = form.Draft;
        if (draft.Machine is not { } index || index >= draft.Machines.Count)
        {
            return;
        }

        var opening = new ConsoleOpening { EditsOptions = draft.Target.EditsOptions, Number = draft.Target.Number };
        try
        {
            ConsoleWindow.Open(form.State, draft.Key, draft.Machines[index].Id, opening);

            // The application ends with its last window, so the console comes first.
            form.Close();
        }
        catch (Exception error) when (error is InvalidOperationException or HvException or IOException)
        {
            form.ShowError($"Cannot open the console: {AppState.ErrorText(error)}");
        }
    }
}
