namespace Devolutions.IronWmi;

/// <summary>What <see cref="WmiClient.ShutDownAsync"/> does.</summary>
public enum WmiShutdown
{
    /// <summary>Ends the session of the user at the console.</summary>
    LogOff = 0,

    /// <summary>Shuts down, without cutting the power.</summary>
    ShutDown = 1,
    Restart = 2,

    /// <summary>Shuts down, and cuts the power if the computer can.</summary>
    PowerOff = 8,
}
