using System.Xml.Linq;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>
/// An action of a task (MS-TSCH 2.5.7): an <see cref="ExecAction"/>, a <see cref="ComHandlerAction"/>, or this class
/// for those that current servers do not support any more (<c>SendEmail</c> and <c>ShowMessage</c>), and unknown ones.
/// </summary>
public class TaskAction : TaskElement
{
    private protected TaskAction(XElement element)
        : base(element)
    {
    }

    /// <summary>The name of its element, such as <c>Exec</c>.</summary>
    public string Type => Xml!.Name.LocalName;

    public string? Id
    {
        get => GetAttribute("id");
        set => SetAttribute("id", value);
    }

    private protected override IReadOnlyList<string> ChildOrder => [];

    internal static TaskAction View(XElement element) =>
        element.Name.Namespace != Namespace ? new TaskAction(element) : element.Name.LocalName switch
        {
            ExecAction.ElementName => new ExecAction(element),
            ComHandlerAction.ElementName => new ComHandlerAction(element),
            _ => new TaskAction(element),
        };
}

/// <summary>Runs a command.</summary>
public sealed class ExecAction : TaskAction
{
    internal const string ElementName = "Exec";

    public ExecAction()
        : this(NewElement(ElementName))
    {
    }

    internal ExecAction(XElement element)
        : base(element)
    {
    }

    /// <summary>The path of a program or of a document, without arguments. It is required.</summary>
    public string? Command
    {
        get => GetText("Command");
        set => SetText("Command", value);
    }

    public string? Arguments
    {
        get => GetText("Arguments");
        set => SetText("Arguments", value);
    }

    public string? WorkingDirectory
    {
        get => GetText("WorkingDirectory");
        set => SetText("WorkingDirectory", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["Command", "Arguments", "WorkingDirectory"];
}

/// <summary>Calls a COM object, out of process.</summary>
public sealed class ComHandlerAction : TaskAction
{
    internal const string ElementName = "ComHandler";

    public ComHandlerAction()
        : this(NewElement(ElementName))
    {
    }

    internal ComHandlerAction(XElement element)
        : base(element)
    {
    }

    /// <summary>The class of the object. It is required.</summary>
    public Guid? ClassId
    {
        get => GetGuid("ClassId");
        set => SetGuid("ClassId", value);
    }

    /// <summary>
    /// The text that the object gets. It may be XML, of which this is only the text: use <see cref="TaskElement.Xml"/>
    /// then.
    /// </summary>
    public string? Data
    {
        get => GetText("Data");
        set => SetText("Data", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } = ["ClassId", "Data"];
}
