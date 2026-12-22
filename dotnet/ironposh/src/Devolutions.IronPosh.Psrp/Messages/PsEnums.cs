namespace Devolutions.IronPosh.Psrp;

/// <summary>The enumerations that are written as objects, with their .NET names.</summary>
internal static class PsEnums
{
    public static PsObject ThreadOptions(PsThreadOptions value) =>
        PsObject.Enum("System.Management.Automation.Runspaces.PSThreadOptions", (int)value, value.ToString());

    public static PsObject ApartmentState(PsApartmentState value) => PsObject.Enum(
        "System.Threading.ApartmentState",
        (int)value,
        value switch
        {
            PsApartmentState.Sta => "STA",
            PsApartmentState.Mta => "MTA",
            _ => "Unknown",
        });

    public static PsObject ResultTypes(PsResultStreams value) => PsObject.Enum(
        "System.Management.Automation.Runspaces.PipelineResultTypes", (int)value, value.ToString());

    public static PsObject StreamOptions(PsStreamOptions value) =>
        PsObject.Enum("System.Management.Automation.RemoteStreamOptions", (int)value, value switch
        {
            0 => "0",
            _ => value.ToString(),
        });

    public static PsObject HostMethod(PsHostMethod value) =>
        PsObject.Enum("System.Management.Automation.Remoting.RemoteHostMethodId", (int)value, value.ToString());

    public static PsObject ProgressType(bool isCompleted) => PsObject.Enum(
        "System.Management.Automation.ProgressRecordType", isCompleted ? 1 : 0, isCompleted ? "Completed" : "Processing");

    public static PsObject CommandTypes(PsCommandTypes value) =>
        PsObject.Enum("System.Management.Automation.CommandTypes", (int)value, value.ToString());
}
