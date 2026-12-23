using System.Collections.ObjectModel;
using System.Globalization;
using System.Management.Automation;
using System.Management.Automation.Host;
using System.Net;
using System.Security;

namespace Devolutions.IronPosh.Automation.Tests;

/// <summary>A host that answers what it is asked.</summary>
internal sealed class TestHost : PSHost
{
    public TestInterface Interface { get; } = new();

    public override CultureInfo CurrentCulture => CultureInfo.InvariantCulture;

    public override CultureInfo CurrentUICulture => CultureInfo.InvariantCulture;

    public override Guid InstanceId { get; } = Guid.NewGuid();

    public override string Name => "Test";

    public override PSHostUserInterface UI => Interface;

    public override Version Version => new(1, 0);

    public override void EnterNestedPrompt() => throw new NotSupportedException();

    public override void ExitNestedPrompt() => throw new NotSupportedException();

    public override void NotifyBeginApplication()
    {
    }

    public override void NotifyEndApplication()
    {
    }

    public override void SetShouldExit(int exitCode)
    {
    }
}

internal sealed class TestInterface : PSHostUserInterface
{
    public List<string> Written { get; } = [];

    /// <summary>Raised when something is asked or written, on that thread.</summary>
    public event EventHandler? Asked;

    private void Add(string text)
    {
        Asked?.Invoke(this, EventArgs.Empty);
        Written.Add(text);
    }

    public override PSHostRawUserInterface? RawUI => null;

    public override string ReadLine()
    {
        Asked?.Invoke(this, EventArgs.Empty);
        return "an answer";
    }

    public override SecureString ReadLineAsSecureString() => new NetworkCredential("", "a secret").SecurePassword;

    public override Dictionary<string, PSObject> Prompt(string caption, string message, Collection<FieldDescription> descriptions) =>
        descriptions.ToDictionary(d => d.Name, d => new PSObject($"the {d.Name}"));

    public override int PromptForChoice(string caption, string message, Collection<ChoiceDescription> choices, int defaultChoice) => 1;

    public override PSCredential PromptForCredential(string caption, string message, string userName, string targetName) =>
        new("user", ReadLineAsSecureString());

    public override PSCredential PromptForCredential(
        string caption, string message, string userName, string targetName, PSCredentialTypes allowedCredentialTypes, PSCredentialUIOptions options) =>
        PromptForCredential(caption, message, userName, targetName);

    public override void Write(string value) => Add(value);

    public override void Write(ConsoleColor foregroundColor, ConsoleColor backgroundColor, string value) => Written.Add(value);

    public override void WriteLine(string value) => Add(value);

    public override void WriteErrorLine(string value) => Written.Add(value);

    public override void WriteDebugLine(string message) => Written.Add(message);

    public override void WriteProgress(long sourceId, System.Management.Automation.ProgressRecord record)
    {
    }

    public override void WriteVerboseLine(string message) => Written.Add(message);

    public override void WriteWarningLine(string message) => Written.Add(message);
}
