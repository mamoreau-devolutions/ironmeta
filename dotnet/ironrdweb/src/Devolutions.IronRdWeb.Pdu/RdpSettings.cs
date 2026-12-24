using System.Globalization;

namespace Devolutions.IronRdWeb.Pdu;

/// <summary>
/// What is known of a <c>.rdp</c> file. Null is for what the file does not say: the client has its own default.
/// </summary>
public sealed record RdpSettings
{
    /// <summary>
    /// The host to connect to, without its port (<c>full address</c>). Behind a connection broker, it is the broker.
    /// </summary>
    public string? Host { get; init; }

    /// <summary>From the address or <c>server port</c>.</summary>
    public int? Port { get; init; }

    /// <summary>
    /// The host to connect to instead of <see cref="Host"/>, which stays the name to show and to check.
    /// </summary>
    public string? AlternateHost { get; init; }

    public string? UserName { get; init; }

    public string? Domain { get; init; }

    public RdpRemoteApp? RemoteApp { get; init; }

    public required RdpGateway Gateway { get; init; }

    public required RdpDisplay Display { get; init; }

    public required RdpRedirection Redirection { get; init; }

    /// <summary>What the connection broker finds the collection by (<c>loadbalanceinfo</c>).</summary>
    public string? LoadBalanceInfo { get; init; }

    public string? WorkspaceId { get; init; }

    /// <summary>
    /// 0: connect though the server is not who it should be, 1: do not, 2: ask, 3: no check was asked for.
    /// </summary>
    public long? AuthenticationLevel { get; init; }

    /// <summary>CredSSP, which is Network Level Authentication.</summary>
    public bool? CredSsp { get; init; }

    /// <summary>Microsoft Entra ID instead of a Windows login.</summary>
    public bool? EntraId { get; init; }

    public string? KdcProxy { get; init; }

    public bool? PromptForCredentials { get; init; }

    internal static RdpSettings Read(RdpFile file)
    {
        var (host, port) = SplitAddress(file.Text("full address"));
        return new RdpSettings
        {
            Host = host,
            Port = port ?? (file.Integer("server port") is >= 0 and <= ushort.MaxValue and var number ? (int)number : null),
            AlternateHost = SplitAddress(file.Text("alternate full address")).Host,
            UserName = file.Text("username"),
            Domain = file.Text("domain"),
            RemoteApp = file.Flag("remoteapplicationmode") == true
                ? new RdpRemoteApp(
                    file.Text("remoteapplicationprogram") ?? string.Empty,
                    file.Text("remoteapplicationname"),
                    file.Text("remoteapplicationcmdline"),
                    file.Text("remoteapplicationfile"))
                : null,
            Gateway = new RdpGateway(
                file.Text("gatewayhostname"),
                file.Integer("gatewayusagemethod"),
                file.Integer("gatewaycredentialssource"),
                file.Flag("promptcredentialonce")),
            Display = new RdpDisplay
            {
                IsFullScreen = file.Integer("screen mode id") is { } mode ? mode == 2 : null,
                Width = file.Integer("desktopwidth"),
                Height = file.Integer("desktopheight"),
                ColorDepth = file.Integer("session bpp"),
                MultiMonitor = file.Flag("use multimon"),
                DynamicResolution = file.Flag("dynamic resolution"),
            },
            Redirection = new RdpRedirection
            {
                Clipboard = file.Flag("redirectclipboard"),
                Printers = file.Flag("redirectprinters"),
                SmartCards = file.Flag("redirectsmartcards"),
                ComPorts = file.Flag("redirectcomports"),
                WebAuthn = file.Flag("redirectwebauthn"),
                Drives = file.Text("drivestoredirect"),
                Cameras = file.Text("camerastoredirect"),
                UsbDevices = file.Text("usbdevicestoredirect"),
                AudioMode = file.Integer("audiomode"),
                AudioCapture = file.Flag("audiocapturemode"),
            },
            LoadBalanceInfo = file.Text("loadbalanceinfo"),
            WorkspaceId = file.Text("workspace id"),
            AuthenticationLevel = file.Integer("authentication level"),
            CredSsp = file.Flag("enablecredsspsupport"),
            EntraId = file.Flag("enablerdsaadauth"),
            KdcProxy = file.Text("kdcproxyname"),
            PromptForCredentials = file.Flag("prompt for credentials"),
        };
    }

    /// <summary><c>host</c>, <c>host:3389</c>, <c>[::1]:3389</c> or <c>::1</c>.</summary>
    private static (string? Host, int? Port) SplitAddress(string? address)
    {
        address = address?.Trim() ?? string.Empty;
        var host = address;
        var port = string.Empty;
        var bracket = address.IndexOf(']', StringComparison.Ordinal);
        if (address.StartsWith('[') && bracket > 0)
        {
            host = address[1..bracket];
            port = address[(bracket + 1)..];
            port = port.StartsWith(':') ? port[1..] : string.Empty;
        }
        else if (address.Split(':') is [var name, var number])
        {
            (host, port) = (name, number);
        }

        return (
            host.Length > 0 ? host : null,
            ushort.TryParse(port.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var value) ? value : null);
    }
}

/// <summary>The program that a RemoteApp starts.</summary>
/// <param name="Program">Its alias, as in <c>||wordpad</c>, or its path.</param>
/// <param name="Name">For the user.</param>
/// <param name="CommandLine">The arguments of the program.</param>
/// <param name="File">A file that the program opens.</param>
public sealed record RdpRemoteApp(string Program, string? Name, string? CommandLine, string? File);

/// <summary>The RD gateway.</summary>
/// <param name="Host">With a port, or without.</param>
/// <param name="Usage">A number of <see cref="RdpGatewayUsage"/>, or another.</param>
/// <param name="CredentialsSource">A number of <see cref="RdpGatewayCredentials"/>, or another.</param>
/// <param name="SharesCredentials">The same credentials for the gateway and the server.</param>
public sealed record RdpGateway(string? Host, long? Usage, long? CredentialsSource, bool? SharesCredentials);

/// <summary>The size and the colors.</summary>
public sealed record RdpDisplay
{
    public bool? IsFullScreen { get; init; }

    public long? Width { get; init; }

    public long? Height { get; init; }

    /// <summary>Bits of a pixel.</summary>
    public long? ColorDepth { get; init; }

    /// <summary>All monitors.</summary>
    public bool? MultiMonitor { get; init; }

    /// <summary>The size follows that of the window.</summary>
    public bool? DynamicResolution { get; init; }
}

/// <summary>What of the client's computer the server gets to use.</summary>
public sealed record RdpRedirection
{
    public bool? Clipboard { get; init; }

    public bool? Printers { get; init; }

    public bool? SmartCards { get; init; }

    public bool? ComPorts { get; init; }

    public bool? WebAuthn { get; init; }

    /// <summary><c>*</c> for all, or <c>C:\;D:\;DynamicDrives</c>.</summary>
    public string? Drives { get; init; }

    public string? Cameras { get; init; }

    public string? UsbDevices { get; init; }

    /// <summary>The sound is played here (0), there (1), or not at all (2).</summary>
    public long? AudioMode { get; init; }

    public bool? AudioCapture { get; init; }
}
