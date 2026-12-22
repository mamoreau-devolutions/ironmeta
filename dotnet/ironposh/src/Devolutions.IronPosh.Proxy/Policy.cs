using Devolutions.IronPosh.Psrp;

namespace Devolutions.IronPosh.Proxy;

/// <summary>What to do with a pipeline.</summary>
public readonly record struct PolicyDecision
{
    private PolicyDecision(string? refusal) => Refusal = refusal;

    /// <summary>Why the client is refused; null when it is not.</summary>
    public string? Refusal { get; }

    /// <summary>The server gets it.</summary>
    public static PolicyDecision Allow => default;

    /// <summary>The server never sees it. The client gets the reason as the error of the pipeline.</summary>
    public static PolicyDecision Deny(string reason)
    {
        ArgumentException.ThrowIfNullOrEmpty(reason);
        return new PolicyDecision(reason);
    }
}

/// <summary>The rules of a proxy. Called concurrently for different pipelines.</summary>
/// <remarks>
/// The secure strings among the arguments are encrypted with a key that only the client and the server have
/// (<see cref="PsSecureString.IsEncrypted"/>). An exception refuses the pipeline.
/// </remarks>
public interface IPipelinePolicy
{
    /// <summary>Decides on commands and scripts, before they are forwarded.</summary>
    PolicyDecision Decide(CreatePipeline pipeline);

    /// <summary>Decides on a request to describe the commands of the server, as <c>Import-PSSession</c> sends.</summary>
    PolicyDecision Decide(GetCommandMetadata request) => PolicyDecision.Allow;
}

/// <summary>
/// Lets only commands of a list through, by name and without case. Scripts are refused, whatever is in them: there is no
/// telling what a script does by reading it.
/// </summary>
/// <remarks>
/// The list is only as good as its commands. One that runs what it is given, such as <c>Invoke-Expression</c>,
/// <c>Invoke-Command</c>, <c>ForEach-Object</c> or <c>Where-Object</c>, allows everything. So does an alias or a function
/// of the server with an allowed name.
/// </remarks>
public sealed class AllowedCommandsPolicy(params string[] commands) : IPipelinePolicy
{
    private readonly HashSet<string> _commands = new(commands, StringComparer.OrdinalIgnoreCase);

    public PolicyDecision Decide(CreatePipeline pipeline)
    {
        ArgumentNullException.ThrowIfNull(pipeline);
        foreach (var command in pipeline.Statements.SelectMany(s => s))
        {
            if (command.IsScript)
            {
                return PolicyDecision.Deny("scripts are not allowed");
            }

            if (!_commands.Contains(command.Text))
            {
                return PolicyDecision.Deny($"the command {command.Text} is not allowed");
            }
        }

        return PolicyDecision.Allow;
    }
}

/// <summary>Several policies: the first refusal counts.</summary>
public sealed class PolicyChain(params IPipelinePolicy[] policies) : IPipelinePolicy
{
    private readonly IPipelinePolicy[] _policies = [.. policies];

    public PolicyDecision Decide(CreatePipeline pipeline) => First(p => p.Decide(pipeline));

    public PolicyDecision Decide(GetCommandMetadata request) => First(p => p.Decide(request));

    private PolicyDecision First(Func<IPipelinePolicy, PolicyDecision> decide) =>
        _policies.Select(decide).FirstOrDefault(d => d.Refusal is not null);
}
