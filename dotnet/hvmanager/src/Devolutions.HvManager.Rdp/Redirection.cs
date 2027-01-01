using Devolutions.HvManager.Core;
using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>A USB device of this computer.</summary>
/// <param name="IsAvailable">The system lets the session have it: on Windows, only devices with the <c>WinUSB</c> driver.</param>
public sealed record UsbDevice(string Id, string Name, bool IsAvailable);

/// <summary>What of this computer an enhanced session can use.</summary>
public static class Redirection
{
    /// <summary>The USB devices of this computer. It can take a while.</summary>
    /// <exception cref="IOException">The system could not list them.</exception>
    public static IReadOnlyList<UsbDevice> UsbDevices()
    {
        try
        {
            return [.. LocalDeviceList.ListUsbDevices().Select(device => new UsbDevice(device.InstanceId, device.Name, device.IsAvailable))];
        }
        catch (IronRdpException error)
        {
            throw new IOException(error.Message, error);
        }
    }

    /// <summary>As <see cref="UsbDevices"/>, on a thread of the pool.</summary>
    public static Task<IReadOnlyList<UsbDevice>> UsbDevicesAsync(CancellationToken cancellationToken = default) =>
        Task.Run(UsbDevices, cancellationToken);

    /// <summary>Ask for what the options allow. <c>null</c> is a basic session, which has nothing of this.</summary>
    internal static RedirectionSettings Configure(SessionOptions? options)
    {
        if (options is null)
        {
            return RedirectionSettings.None;
        }

        var hasDrives = options.Drives.Count > 0 || options.LaterDrives;
        return new RedirectionSettings
        {
            Audio = options.Sound switch
            {
                SoundPlace.ThisComputer => ClientAudioMode.RedirectToClient,
                SoundPlace.Guest => ClientAudioMode.PlayOnServer,
                _ => ClientAudioMode.Disabled,
            },
            Microphone = options.Microphone,
            Clipboard = options.Clipboard,
            Rdpdr = hasDrives || options.Printers || options.SmartCards,
            Printers = options.Printers,
            EasyPrint = options.Printers,
            SmartCards = options.SmartCards,
            WebAuthn = options.WebAuthn,
            DriveLetters = OperatingSystem.IsWindows() ? [.. options.Drives.Where(drive => drive.Length > 0).Select(drive => drive[..1])] : [],
            LaterDrives = options.LaterDrives,
            SharedFolder = OperatingSystem.IsWindows() || options.Drives.Count == 0 ? null : (options.Drives[0], FolderName(options.Drives[0])),
            UsbDevices = [.. options.UsbDevices],
            LaterUsbDevices = options.LaterUsbDevices,
            PnpDevices = [.. options.PnpDevices],
        };
    }

    /// <summary>The name of the drive of a shared folder: that of the folder.</summary>
    internal static string FolderName(string folder)
    {
        var name = Path.GetFileName(Path.TrimEndingDirectorySeparator(folder));
        return string.IsNullOrEmpty(name) ? "Files" : name;
    }
}

/// <summary>The redirections of a session, as the engine is told.</summary>
internal sealed record RedirectionSettings
{
    /// <summary>Of a basic session: everything off.</summary>
    public static RedirectionSettings None { get; } = new();

    public ClientAudioMode Audio { get; init; } = ClientAudioMode.Disabled;
    public bool Microphone { get; init; }
    public bool Clipboard { get; init; }
    public bool Rdpdr { get; init; }
    public bool Printers { get; init; }
    public bool EasyPrint { get; init; }
    public bool SmartCards { get; init; }
    public bool WebAuthn { get; init; }

    /// <summary>Windows: the drives by letter.</summary>
    public IReadOnlyList<string> DriveLetters { get; init; } = [];

    public bool LaterDrives { get; init; }

    /// <summary>Linux and macOS: a folder, as a drive with a name.</summary>
    public (string Path, string Name)? SharedFolder { get; init; }

    public IReadOnlyList<string> UsbDevices { get; init; } = [];
    public bool LaterUsbDevices { get; init; }
    public IReadOnlyList<string> PnpDevices { get; init; } = [];

    public void Apply(ClientConfig config)
    {
        config.SetAudioMode(Audio);
        config.SetAudioCapture(Microphone);
        config.SetClipboard(Clipboard);
        config.SetRdpdr(Rdpdr);
        config.SetPrinters(Printers);
        config.SetEasyPrint(EasyPrint);
        config.SetSmartcard(SmartCards);
        config.SetWebauthn(WebAuthn);
        foreach (var letter in DriveLetters)
        {
            config.AddDriveLetter(letter);
        }

        config.SetLaterDrives(LaterDrives);
        if (SharedFolder is var (path, name))
        {
            config.SetSharedFolder(path, name);
        }

        foreach (var device in UsbDevices)
        {
            config.AddUsbDevice(device);
        }

        config.SetLaterUsbDevices(LaterUsbDevices);
        foreach (var device in PnpDevices)
        {
            config.AddPnpDevice(device);
        }
    }
}
