using Devolutions.IronWmi.Server;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi.Tests.Server;

/// <summary>The data that the tests ask for: the same as the Rust test server's.</summary>
internal static class TestRepository
{
    public const string Namespace = "root\\cimv2";

    private const string OperatingSystemClass = """
        <CLASS NAME="Win32_OperatingSystem" SUPERCLASS="CIM_OperatingSystem">
        <PROPERTY NAME="Caption" TYPE="string"></PROPERTY>
        <PROPERTY NAME="LastBootUpTime" TYPE="datetime"></PROPERTY>
        <PROPERTY NAME="NumberOfUsers" TYPE="uint32"></PROPERTY>
        <PROPERTY.ARRAY NAME="MUILanguages" TYPE="string"></PROPERTY.ARRAY>
        </CLASS>
        """;

    private const string ProcessClass = """
        <CLASS NAME="Win32_Process" SUPERCLASS="CIM_Process">
        <PROPERTY NAME="Handle" TYPE="string"><QUALIFIER NAME="key" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PROPERTY>
        <PROPERTY NAME="Name" TYPE="string"></PROPERTY>
        <PROPERTY NAME="ProcessId" TYPE="uint32"></PROPERTY>
        <METHOD NAME="GetOwner" TYPE="uint32">
        <PARAMETER NAME="User" TYPE="string"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD>
        <METHOD NAME="Create" TYPE="uint32">
        <QUALIFIER NAME="Static" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER>
        <PARAMETER NAME="CommandLine" TYPE="string"><QUALIFIER NAME="In" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        <PARAMETER NAME="ProcessId" TYPE="uint32"><QUALIFIER NAME="Out" TYPE="boolean"><VALUE>true</VALUE></QUALIFIER></PARAMETER>
        </METHOD>
        </CLASS>
        """;

    public static Instance Process(string name, string handle) => Instance.New("Win32_Process", "")
        .With("Name", Value.Text(name))
        .With("Handle", Value.Text(handle))
        .With("ProcessId", Value.Text(handle));

    public static Repository Create()
    {
        var repository = new Repository();
        repository.Add(Namespace, Instance.New("Win32_OperatingSystem", "")
            .With("Caption", Value.Text("ironwmi test OS"))
            .With("NumberOfUsers", Value.Text("3"))
            .With("MUILanguages", new Value.ArrayValue([Value.Text("en-US")]))
            .With("LastBootUpTime", new Value.DateTimeValue("2026-12-20T08:45:29.557429-05:00")));
        for (var i = 0; i < 250; i++)
        {
            repository.Add(Namespace, Process($"p{i}.exe", $"{1000 + i}"));
        }

        repository.SetKeys(Namespace, "Win32_Environment", "Name", "UserName");
        repository.AddClass(Namespace, OperatingSystemClass);
        repository.AddClass(Namespace, ProcessClass);
        repository.OnMethod(Namespace, "Win32_Process", "GetOwner", call =>
            [("ReturnValue", Value.Text("0")), ("User", Value.Text($"owner-of-{call.Target?.Text("Name")}"))]);
        repository.OnMethod(Namespace, "Win32_Process", "Create", call =>
            [
                ("ReturnValue", Value.Text(call.Target is null ? "0" : "21")),
                ("ProcessId", Value.Text(call.Input.Get("ProcessStartupInformation") is Value.InstanceValue startup
                    ? startup.Instance.Text("PriorityClass")!
                    : "4242")),
            ]);
        return repository;
    }

    /// <summary>A repository with two processes, and a method that ends them.</summary>
    public static Repository CreateSmall()
    {
        var repository = new Repository();
        repository.Add(Namespace, Process("System", "4"));
        repository.Add(Namespace, Process("cmd.exe", "100"));
        repository.OnMethod(Namespace, "Win32_Process", "Terminate", _ => [("ReturnValue", Value.Text("0"))]);
        return repository;
    }
}
