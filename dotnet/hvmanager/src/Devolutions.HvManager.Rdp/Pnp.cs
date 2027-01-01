using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>A Plug and Play device of this computer.</summary>
/// <param name="Id">The instance ID of the device.</param>
public sealed record PnpDevice(string Id, string Name);

/// <summary>
/// Plug and Play devices of this computer that an enhanced session can use ([MS-RDPEPNP]): media players and phones (MTP),
/// and cameras (PTP). IronRDP has their backend; only Windows has such devices.
/// </summary>
public static class Pnp
{
    /// <summary>The devices that a session can have. It can take a while.</summary>
    /// <exception cref="IOException">The system could not list them.</exception>
    public static IReadOnlyList<PnpDevice> PnpDevices()
    {
        try
        {
            return [.. LocalDeviceList.ListPnpDevices().Select(device => new PnpDevice(device.InstanceId, device.Name))];
        }
        catch (IronRdpException error)
        {
            throw new IOException(error.Message, error);
        }
    }

    /// <summary>As <see cref="PnpDevices"/>, on a thread of the pool.</summary>
    public static Task<IReadOnlyList<PnpDevice>> PnpDevicesAsync(CancellationToken cancellationToken = default) =>
        Task.Run(PnpDevices, cancellationToken);
}
