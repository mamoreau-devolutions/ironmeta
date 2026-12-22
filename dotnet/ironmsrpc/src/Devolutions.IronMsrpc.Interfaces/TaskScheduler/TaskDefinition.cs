using System.Globalization;
using System.Xml;
using System.Xml.Linq;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronMsrpc.Interfaces.TaskScheduler;

/// <summary>
/// The definition of a task (MS-TSCH 2.5). It is a view of the XML, of which it keeps what it does not know:
/// <code>
/// var task = new TaskDefinition();
/// task.Principals.Add(new TaskPrincipal { UserId = "S-1-5-18" });
/// task.Triggers.Add(new TimeTrigger { StartBoundary = DateTime.UtcNow.AddHours(1) });
/// task.Actions.Add(new ExecAction { Command = "cmd.exe", Arguments = "/c exit 0" });
/// </code>
/// </summary>
/// <remarks>The server checks the definition, which must have an action, and says what is wrong in it.</remarks>
public sealed class TaskDefinition : TaskElement
{
    /// <summary>The levels of elements that a definition may have. Some of LINQ to XML is recursive.</summary>
    private const int MaxDepth = 128;

    private readonly XDocument _document;

    /// <summary>A task of version 1.2, without triggers, principals or actions yet.</summary>
    public TaskDefinition()
        : this(new XDocument(new XElement(Namespace + "Task", new XAttribute("version", "1.2"))))
    {
    }

    private TaskDefinition(XDocument document)
        : base(document.Root!)
    {
        _document = document;
        RegistrationInfo = new TaskRegistrationInfo(this);
        Settings = new TaskSettings(this);
        Triggers = Collection("Triggers", TaskTrigger.View);
        Principals = Collection("Principals", e => new TaskPrincipal(e));
        Actions = Collection("Actions", TaskAction.View);
    }

    /// <summary>
    /// The lowest version of the schema that the task needs, from 1.1 to 1.4 in the specification and 1.6 in Windows.
    /// Some settings need a later version than 1.2.
    /// </summary>
    public string? Version
    {
        get => GetAttribute("version");
        set => SetAttribute("version", value);
    }

    public TaskRegistrationInfo RegistrationInfo { get; }

    /// <summary>What starts the task.</summary>
    public TaskElementCollection<TaskTrigger> Triggers { get; }

    /// <summary>The account of the task: one principal at most.</summary>
    public TaskElementCollection<TaskPrincipal> Principals { get; }

    public TaskSettings Settings { get; }

    /// <summary>What the task does, from 1 to 32 actions.</summary>
    public TaskElementCollection<TaskAction> Actions { get; }

    /// <summary>The <see cref="TaskPrincipal.Id"/> of the principal of the actions.</summary>
    public string? ActionsContext
    {
        get => Child("Actions")?.Attribute("Context")?.Value;
        set
        {
            if (value is not null)
            {
                value = VerifyText(value);
                GetOrAddChild("Actions").SetAttributeValue("Context", value);
            }
            else
            {
                Child("Actions")?.SetAttributeValue("Context", null);
            }
        }
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
        ["RegistrationInfo", "Triggers", "Principals", "Settings", "Data", "Actions"];

    /// <summary>Reads a definition.</summary>
    /// <exception cref="WireFormatException">It is not well-formed, has a DTD, or is no task.</exception>
    public static TaskDefinition Parse(string xml)
    {
        ArgumentNullException.ThrowIfNull(xml);
        xml = xml.TrimStart('\uFEFF');
        try
        {
            using (var reader = CreateReader(xml))
            {
                while (reader.Read())
                {
                    if (reader.Depth > MaxDepth)
                    {
                        throw new WireFormatException("the elements of the task are too deep");
                    }
                }
            }

            using (var reader = CreateReader(xml))
            {
                var document = XDocument.Load(reader, LoadOptions.PreserveWhitespace);
                return document.Root?.Name == Namespace + "Task"
                    ? new TaskDefinition(document)
                    : throw new WireFormatException("the XML is not the definition of a task");
            }
        }
        catch (XmlException e)
        {
            // Its message may quote the text.
            throw new WireFormatException(
                $"the definition of the task is not valid XML: line {e.LineNumber}, column {e.LinePosition}");
        }
    }

    /// <summary>
    /// The XML. It declares UTF-16, the encoding of the strings of the protocol: write it to a file in that encoding.
    /// </summary>
    public string ToXml()
    {
        using var text = new StringWriter(CultureInfo.InvariantCulture);
        var settings = new XmlWriterSettings { NewLineHandling = NewLineHandling.Entitize };
        using (var writer = XmlWriter.Create(text, settings))
        {
            _document.Save(writer);
        }

        return text.ToString();
    }

    private static XmlReader CreateReader(string xml) => XmlReader.Create(
        new StringReader(xml),
        new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit, XmlResolver = null, CloseInput = true });

    private TaskElementCollection<T> Collection<T>(string name, Func<XElement, T> view)
        where T : TaskElement => new(() => Child(name), () => GetOrAddChild(name), view);
}

/// <summary>What describes the task (MS-TSCH 2.5.2).</summary>
public sealed class TaskRegistrationInfo : TaskSection
{
    internal TaskRegistrationInfo(TaskElement parent)
        : base(parent, "RegistrationInfo")
    {
    }

    /// <summary>The path of the task.</summary>
    public string? Uri
    {
        get => GetText("URI");
        set => SetText("URI", value);
    }

    /// <summary>In SDDL.</summary>
    public string? SecurityDescriptor
    {
        get => GetText("SecurityDescriptor");
        set => SetText("SecurityDescriptor", value);
    }

    /// <summary>A category that the author chooses.</summary>
    public string? Source
    {
        get => GetText("Source");
        set => SetText("Source", value);
    }

    /// <summary>
    /// When the task was created or changed. A date of the kind <see cref="DateTimeKind.Unspecified"/> is in the local
    /// time of the server.
    /// </summary>
    public DateTime? Date
    {
        get => GetDateTime("Date");
        set => SetDateTime("Date", value);
    }

    public string? Author
    {
        get => GetText("Author");
        set => SetText("Author", value);
    }

    /// <summary>The version of the task, which its author chooses.</summary>
    public string? Version
    {
        get => GetText("Version");
        set => SetText("Version", value);
    }

    public string? Description
    {
        get => GetText("Description");
        set => SetText("Description", value);
    }

    public string? Documentation
    {
        get => GetText("Documentation");
        set => SetText("Documentation", value);
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
        ["URI", "SecurityDescriptor", "Source", "Date", "Author", "Version", "Description", "Documentation"];
}

/// <summary>The <c>LogonType</c> of a principal. <see cref="TaskLogonType"/> is that of a registration.</summary>
public enum TaskPrincipalLogonType
{
    /// <summary>Without a stored password, and without access to the network.</summary>
    S4U,

    /// <summary>With a stored password.</summary>
    Password,

    /// <summary>In the session of the user, when logged on.</summary>
    InteractiveToken,
    InteractiveTokenOrPassword,
}

/// <summary><c>RunLevel</c>.</summary>
public enum TaskRunLevel
{
    LeastPrivilege,
    HighestAvailable,
}

/// <summary><c>ProcessTokenSidType</c>.</summary>
public enum TaskProcessTokenSidType
{
    None,
    Unrestricted,
}

/// <summary>The account of a task (MS-TSCH 2.5.6): either a user or a group.</summary>
public sealed class TaskPrincipal : TaskElement
{
    public TaskPrincipal()
        : this(NewElement("Principal"))
    {
    }

    internal TaskPrincipal(XElement element)
        : base(element)
    {
    }

    /// <summary>What <see cref="TaskDefinition.ActionsContext"/> refers to.</summary>
    public string? Id
    {
        get => GetAttribute("id");
        set => SetAttribute("id", value);
    }

    /// <summary>
    /// <c>DOMAIN\user</c>, <c>user@domain</c>, <c>.\user</c>, <c>LOCAL SYSTEM</c>, <c>NETWORK SERVICE</c>,
    /// <c>LOCAL SERVICE</c>, or a SID.
    /// </summary>
    public string? UserId
    {
        get => GetText("UserId");
        set => SetText("UserId", value);
    }

    public TaskPrincipalLogonType? LogonType
    {
        get => GetEnum<TaskPrincipalLogonType>("LogonType");
        set => SetEnum("LogonType", value);
    }

    /// <summary>The group whose users the task runs for.</summary>
    public string? GroupId
    {
        get => GetText("GroupId");
        set => SetText("GroupId", value);
    }

    public string? DisplayName
    {
        get => GetText("DisplayName");
        set => SetText("DisplayName", value);
    }

    public TaskRunLevel? RunLevel
    {
        get => GetEnum<TaskRunLevel>("RunLevel");
        set => SetEnum("RunLevel", value);
    }

    /// <summary>From version 1.3, for Network Service and Local Service.</summary>
    public TaskProcessTokenSidType? ProcessTokenSidType
    {
        get => GetEnum<TaskProcessTokenSidType>("ProcessTokenSidType");
        set => SetEnum("ProcessTokenSidType", value);
    }

    /// <summary>From version 1.3: the privileges the task needs, such as <c>SeBackupPrivilege</c>.</summary>
    public IReadOnlyList<string>? RequiredPrivileges
    {
        get => Child("RequiredPrivileges")?.Elements(Namespace + "Privilege").Select(e => e.Value).ToList();
        set
        {
            if (value is null)
            {
                SetText("RequiredPrivileges", null);
                return;
            }

            var privileges = value.Select(p => new XElement(Namespace + "Privilege", VerifyText(p))).ToList();
            var container = GetOrAddChild("RequiredPrivileges");
            container.Elements(Namespace + "Privilege").Remove();
            container.Add(privileges);
        }
    }

    private protected override IReadOnlyList<string> ChildOrder { get; } =
    [
        "UserId", "LogonType", "GroupId", "DisplayName", "RunLevel", "ProcessTokenSidType", "RequiredPrivileges",
    ];
}
