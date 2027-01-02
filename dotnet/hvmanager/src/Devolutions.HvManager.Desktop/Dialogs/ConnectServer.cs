using System.Globalization;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Desktop.State;

namespace Devolutions.HvManager.Desktop.Dialogs;

internal sealed class ConnectDraft
{
    public ConnectDraft(ServerConnectionConfig? config)
    {
        Config = config ?? ServerConnectionConfig.Local() with { Host = "", DisplayName = null };
        IsLocal = Config.IsLocal || (OperatingSystem.IsWindows() && Config.Host.Length == 0);
        Port = Config.Port?.ToString(CultureInfo.InvariantCulture) ?? "";
    }

    public bool IsLocal { get; set; }

    /// <summary>Empty for the usual one.</summary>
    public string Port { get; set; }

    public ServerConnectionConfig Config { get; set; }

    public bool SavesPassword { get; set; }

    public string? Problem()
    {
        if (!IsLocal && Config.Host.Trim().Length == 0)
        {
            return "Enter the name or the address of the computer.";
        }

        if (!Config.UseCurrentUser && Config.Username.Trim().Length == 0)
        {
            return "Enter the name of the user.";
        }

        var port = Port.Trim();
        var isPort = port.Length == 0 || (ushort.TryParse(port, NumberStyles.None, CultureInfo.InvariantCulture, out var number) && number != 0);
        return isPort ? null : "The port is a number from 1 to 65535.";
    }

    public ServerConnectionConfig ToConfig()
    {
        var config = Config;
        if (IsLocal)
        {
            var local = ServerConnectionConfig.Local();
            config = config with { Host = local.Host, DisplayName = local.DisplayName };
        }
        else
        {
            var host = config.Host.Trim();

            // A name that the user gave to another host is not one of this host.
            config = config with { Host = host, DisplayName = host };
        }

        ushort? port = ushort.TryParse(Port.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number) ? number : null;
        config = config with { Port = port, Username = config.Username.Trim() };
        if (config.UseCurrentUser)
        {
            config = config with { Username = "", Password = "" };
        }

        var kdc = config.KdcUrl?.Trim();
        return config with { KdcUrl = string.IsNullOrEmpty(kdc) ? null : kdc };
    }
}

/// <summary>The dialog to connect to a Hyper-V host.</summary>
public static class ConnectServerDialog
{
    /// <summary>Ask how to connect to a host, starting from the settings of one that is in the list already.</summary>
    public static void Open(AppState state, ServerConnectionConfig? config)
    {
        var dialog = new Dialog<ConnectDraft>
        {
            Title = "Connect to Server",
            Size = (540, 640),
            Accept = "Connect",
            Pages = [new Page<ConnectDraft>("Server", Render).Checked(draft => draft.Problem())],
            Submit = form =>
            {
                var config = form.Draft.ToConfig();
                var saves = form.Draft.SavesPassword;
                form.Close();
                if (saves && !config.UseCurrentUser)
                {
                    var name = Credentials.NameOf(config.Host);
                    if (Credentials.Save(name, config.Username, config.Password) is { } error)
                    {
                        form.State.ReportError($"Cannot remember the password: {error}");
                    }
                }

                form.State.AddAndConnectServer(config);
            },
        };
        Forms.OpenDialog(state, "", dialog, new ConnectDraft(config));
    }

    private static void Render(Form<ConnectDraft> form)
    {
        var draft = form.Draft;
        var (isLocal, port, config, savesPassword) = (draft.IsLocal, draft.Port, draft.Config, draft.SavesPassword);
        form.Heading("Computer");
        form.Choices([(true, "This computer"), (false, "Another computer")], isLocal, (draft, value) => draft.IsLocal = value);
        if (!isLocal)
        {
            var host = form.Text("Name or address:", config.Host, (draft, value) => draft.Config = draft.Config with { Host = value });
            host.Watermark = "host.example.com";
        }

        form.Heading("User");
        if (OperatingSystem.IsWindows())
        {
            form.Toggle(
                "Connect as the current user",
                config.UseCurrentUser,
                (draft, value) => draft.Config = draft.Config with { UseCurrentUser = value });
        }

        if (!config.UseCurrentUser)
        {
            var user = form.Text("User name:", config.Username, (draft, value) => draft.Config = draft.Config with { Username = value });
            user.Watermark = "DOMAIN\\user or user@domain";
            var password = form.Text("Password:", config.Password, (draft, value) => draft.Config = draft.Config with { Password = value });
            password.PasswordChar = '\u25cf';
            if (Credentials.CanSave)
            {
                form.Check("Remember the password", savesPassword, (draft, value) => draft.SavesPassword = value);
            }
            else
            {
                form.Note("The password is not saved.");
            }
        }

        form.Heading("Connection");
        var transports = TransportKinds.All;
        form.Select(
            "Protocol:",
            [.. transports.Select(kind => kind.Label())],
            IndexOf(transports, config.Transport),
            (form, index) =>
            {
                var kind = transports[index];
                if (form.Draft.Config.Transport != kind)
                {
                    form.Change(draft => draft.Config = draft.Config with { Transport = kind });
                }
            });
        if (config.Transport == TransportKind.WinRmHttps)
        {
            form.Check(
                "Accept any certificate, without proof of the identity of the server",
                config.AcceptInvalidCerts,
                (draft, value) => draft.Config = draft.Config with { AcceptInvalidCerts = value });
        }

        if (config.Transport == TransportKind.WinRmCredSsp)
        {
            form.Check(
                "Send the password also when only NTLM proves the identity of the server",
                config.AllowNtlmDelegation,
                (draft, value) => draft.Config = draft.Config with { AllowNtlmDelegation = value });
        }

        var methods = AuthMethods.All;
        form.Select(
            "Authentication:",
            [.. methods.Select(method => method.Label())],
            IndexOf(methods, config.AuthMethod),
            (form, index) => form.Draft.Config = form.Draft.Config with { AuthMethod = methods[index] });
        var portBox = form.Text("Port:", port, (draft, value) => draft.Port = value);
        portBox.Watermark = "The usual one of the protocol";
        var kdc = form.Text("Kerberos server or proxy:", config.KdcUrl ?? "", (draft, value) => draft.Config = draft.Config with { KdcUrl = value });
        kdc.Watermark = "tcp://dc.example.com:88 or https://gateway.example.com/KdcProxy";
    }

    private static int? IndexOf<T>(IReadOnlyList<T> items, T item)
    {
        for (var index = 0; index < items.Count; index++)
        {
            if (EqualityComparer<T>.Default.Equals(items[index], item))
            {
                return index;
            }
        }

        return null;
    }
}
