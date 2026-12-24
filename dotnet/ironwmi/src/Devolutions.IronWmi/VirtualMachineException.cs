using System.Globalization;

namespace Devolutions.IronWmi;

/// <summary>Why the system of a virtual machine cannot be shut down or restarted. The values are Hyper-V's codes.</summary>
public enum VirtualMachineProblem
{
    /// <summary>The machine is off, saved, paused or changing.</summary>
    NotRunning = 32775,

    /// <summary>
    /// The answer with the picture is larger than an envelope of WinRM: see
    /// <see cref="VirtualMachineThumbnail.SizeForEnvelope"/>.
    /// </summary>
    PictureTooLarge = 122,

    /// <summary>
    /// Its system has no integration services, has not started them yet, or the shutdown is not among those allowed.
    /// </summary>
    NoIntegrationServices = 32770,

    /// <summary>Its system is not ready, such as while it starts.</summary>
    NotReady = 32780,

    /// <summary>Somebody has locked it: only a forced shutdown works.</summary>
    Locked = 32781,

    /// <summary>It shuts down already.</summary>
    ShuttingDown = 32782,

    /// <summary>The Hyper-V of the server cannot ask for a restart.</summary>
    NoRestart = 1,
}

/// <summary>Something cannot be done with a virtual machine.</summary>
public sealed class VirtualMachineException : Exception
{
    public VirtualMachineException(VirtualMachineProblem problem, int state = VirtualMachine.Running)
        : base(Describe(problem, state))
    {
        Problem = problem;
        State = state;
        var code = problem == VirtualMachineProblem.NoRestart ? VirtualMachineProblem.NoIntegrationServices : problem;
        HResult = unchecked((int)0x8007_0000 | (int)code);
    }

    public VirtualMachineProblem Problem { get; }

    /// <summary>The <see cref="VirtualMachine.State"/> of the machine.</summary>
    public int State { get; }

    private static string Describe(VirtualMachineProblem problem, int state) => problem switch
    {
        VirtualMachineProblem.NotRunning =>
            string.Create(CultureInfo.InvariantCulture, $"the virtual machine does not run (state {state})"),
        VirtualMachineProblem.NoIntegrationServices =>
            "the system of the virtual machine has no integration service for the shutdown, or it does not answer",
        VirtualMachineProblem.NotReady => "the system of the virtual machine is not ready",
        VirtualMachineProblem.Locked => "the virtual machine is locked: only a forced shutdown works",
        VirtualMachineProblem.ShuttingDown => "the system of the virtual machine shuts down already",
        VirtualMachineProblem.PictureTooLarge => "the picture is too large for an answer of WinRM: ask for a smaller one",
        _ => "the Hyper-V of the server cannot ask a system to restart",
    };
}
