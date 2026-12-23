using System.Globalization;
using System.Text;
using Devolutions.IronPosh.Psrp;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronPosh.WinRm;

/// <summary>The names and messages of WinRM shells ([MS-WSMV] 3.1.4), as PowerShell uses them ([MS-PSRP] 3.1.5.3).</summary>
internal static class Shell
{
    public const string Namespace = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell";

    public const string PowerShellNamespace = "http://schemas.microsoft.com/powershell";

    public const string Command = Namespace + "/Command";

    public const string Send = Namespace + "/Send";

    public const string Receive = Namespace + "/Receive";

    public const string Signal = Namespace + "/Signal";

    /// <summary>The state of a command that is over.</summary>
    public const string Done = Namespace + "/CommandState/Done";

    /// <summary>Stops a pipeline; the typing error is PowerShell's.</summary>
    public const string StopCode = "powershell/signal/crtl_c";

    /// <summary>Ends a command, and releases it.</summary>
    public const string TerminateCode = Namespace + "/signal/terminate";

    /// <summary>ERROR_WSMAN_OPERATION_TIMEDOUT: there was nothing to receive in the time of the request.</summary>
    public const uint TimedOut = 0x80338029;

    /// <summary>ERROR_WSMAN_UNEXPECTED_SELECTORS: the server has no such shell.</summary>
    public const uint ShellNotFound = 0x8033805B;

    private static readonly WsOption s_keepAlive = new("WSMAN_CMDSHELL_OPTION_KEEPALIVE", "TRUE");

    public static bool IsTimeout(Fault fault) =>
        fault.WsManCode == TimedOut || fault.Subcode?.EndsWith("TimedOut", StringComparison.Ordinal) == true;

    public static bool IsQuota(Fault fault) => fault.Subcode?.EndsWith("QuotaLimit", StringComparison.Ordinal) == true;

    public static Request CreateRequest(WinRmShellOptions options, Guid shellId, ReadOnlySpan<byte> creation)
    {
        var body = new StringBuilder();
        body.Append(CultureInfo.InvariantCulture, $"<rsp:Shell xmlns:rsp=\"{Namespace}\" Name=\"{Xml.Escape(options.Name)}\" ShellId=\"{Format(shellId)}\">");
        if (options.IdleTimeout is { } idle)
        {
            body.Append(CultureInfo.InvariantCulture, $"<rsp:IdleTimeOut>{Request.Duration((uint)idle.TotalMilliseconds)}</rsp:IdleTimeOut>");
        }

        body.Append("<rsp:InputStreams>stdin pr</rsp:InputStreams><rsp:OutputStreams>stdout</rsp:OutputStreams>")
            .Append(CultureInfo.InvariantCulture, $"<creationXml xmlns=\"{PowerShellNamespace}\">{Convert.ToBase64String(creation)}</creationXml></rsp:Shell>");
        var request = new Request(options.ResourceUri, Actions.Create) { Body = body.ToString() };
        request.Options.Add(new("protocolversion", SessionCapability.Default.ProtocolVersion.ToString()));
        if (options.NoProfile)
        {
            request.Options.Add(new("WINRS_NOPROFILE", "TRUE"));
        }

        return request;
    }

    public static Request CommandRequest(Guid commandId, ReadOnlySpan<byte> creation) => new("", Command)
    {
        Body = $"<rsp:CommandLine xmlns:rsp=\"{Namespace}\" CommandId=\"{Format(commandId)}\"><rsp:Command/>" +
            $"<rsp:Arguments>{Convert.ToBase64String(creation)}</rsp:Arguments></rsp:CommandLine>",
        Options = [new("WINRS_SKIP_CMD_SHELL", "FALSE")],
    };

    public static Request SendRequest(string? commandId, PsrpStream stream, ReadOnlySpan<byte> data) => new("", Send)
    {
        Body = $"<rsp:Send xmlns:rsp=\"{Namespace}\"><rsp:Stream Name=\"{(stream == PsrpStream.PromptResponse ? "pr" : "stdin")}\"" +
            $"{CommandAttribute(commandId)}>{Convert.ToBase64String(data)}</rsp:Stream></rsp:Send>",
        Options = [s_keepAlive],
    };

    public static Request ReceiveRequest(string? commandId) => new("", Receive)
    {
        Body = $"<rsp:Receive xmlns:rsp=\"{Namespace}\"><rsp:DesiredStream{CommandAttribute(commandId)}>stdout</rsp:DesiredStream></rsp:Receive>",
        Options = [s_keepAlive],
    };

    public static Request SignalRequest(string commandId, string code) => new("", Signal)
    {
        Body = $"<rsp:Signal xmlns:rsp=\"{Namespace}\"{CommandAttribute(commandId)}><rsp:Code>{code}</rsp:Code></rsp:Signal>",
        Options = [s_keepAlive],
    };

    private static string CommandAttribute(string? commandId) =>
        commandId is null ? "" : $" CommandId=\"{Xml.Escape(commandId)}\"";

    /// <summary>As Windows writes the numbers of shells and commands.</summary>
    public static string Format(Guid id) => id.ToString("D").ToUpperInvariant();
}
