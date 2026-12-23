using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Xunit;

namespace Devolutions.IronWmi.Tests.WsMan;

public class RobustTests
{
    private const string Id = "387071C4-6B88-4CAD-A225-1171CE7820FD";
    private const string Control = "http://schemas.microsoft.com/wbem/wsman/1/wsman/";
    private const string Wmi = "http://schemas.microsoft.com/wbem/wsman/1/wmi/root/cimv2/Win32_Share";

    internal static string Envelope(string resource = Wmi, string action = Actions.Get) =>
        $"<s:Envelope xmlns:s=\"{Ns.Soap}\" xmlns:a=\"{Ns.Addressing}\" xmlns:w=\"{Ns.WsMan}\"><s:Header>"
        + $"<a:To>http://s/</a:To><w:ResourceURI>{resource}</w:ResourceURI><a:Action>{action}</a:Action>"
        + "<a:MessageID>uuid:1</a:MessageID></s:Header><s:Body/></s:Envelope>";

    [Fact]
    public void AnOperationGoesInAHeaderAndOutOfIt()
    {
        var original = Envelope();
        foreach (var isRepeated in new[] { false, true })
        {
            var operation = new RobustOperation(Id, isRepeated);
            var named = Robust.PutOperation(original, operation)!;
            Assert.Equal(
                $"uuid:{Id}", Xml.Parse(named).Path("Header", "OperationID")!.Text);
            Assert.Null(Robust.PutOperation(named, operation));
            Assert.Equal(operation, Robust.TakeOperation(named, out var rest));
            Assert.Equal(original, rest);
        }

        Assert.Null(Robust.TakeOperation(original, out var same));
        Assert.Equal(original, same);
        Assert.Null(Robust.PutOperation(Request.IdentifyEnvelope(), new(Id, false)));
    }

    /// <summary>As Windows writes them, and others may.</summary>
    [Theory]
    [InlineData($"<p:OperationID s:mustUnderstand=\"false\">uuid:{Id}</p:OperationID><p:SequenceId>1</p:SequenceId>", false)]
    [InlineData($"<p:OperationID>uuid:uuid:{Id}</p:OperationID>", false)]
    [InlineData("<p:SequenceID> 1 </p:SequenceID><p:OperationID s:mustUnderstand='1'> 387071c4-6b88-4cad-a225-1171ce7820fd </p:OperationID>", true)]
    [InlineData($"<p:OperationID s:mustUnderstand=\"true \">uuid:{Id}</p:OperationID><p:SequenceId s:mustUnderstand=\"false \">1</p:SequenceId>", true)]
    public void TheFormsOfAnOperation(string fields, bool isRepeated) =>
        Assert.Equal(new RobustOperation(Id, isRepeated), Robust.TakeOperation(With(fields), out _));

    [Theory]
    [InlineData("<p:OperationID/>")]
    [InlineData("<p:OperationID>uuid:</p:OperationID>")]
    [InlineData("<p:OperationID>a b</p:OperationID>")]
    [InlineData("<p:OperationID>a</p:OperationID><p:OperationID>b</p:OperationID>")]
    [InlineData("<p:SequenceId>1</p:SequenceId>")]
    [InlineData("<p:OperationID>a</p:OperationID><p:SequenceId>2</p:SequenceId>")]
    [InlineData("<p:OperationID>a</p:OperationID><p:SequenceId>1</p:SequenceId><p:SequenceId>1</p:SequenceId>")]
    [InlineData("<p:OperationID>aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa</p:OperationID>")]
    public void WhatIsNoOperationIsRefused(string fields) =>
        Assert.Throws<WsManException>(() => Robust.TakeOperation(With(fields), out _));

    private static string With(string fields) =>
        $"<s:E><s:Header><a:To>x</a:To>{fields}</s:Header><s:Body><p:OperationID>2</p:OperationID></s:Body></s:E>";

    [Fact]
    public void TheAnswerIsTheMessageThatIsNotAboutTheConnection()
    {
        var acknowledge = Robust.Acknowledge(new(Id, true), "uuid:2");
        Assert.Equal(Control + "Acknowledge", Xml.Parse(acknowledge).Path("Header", "Action")!.Text);
        var keepAlive = acknowledge.Replace("wsman/Acknowledge<", "wsman/KeepAlive<", StringComparison.Ordinal);
        var original = Envelope();
        foreach (var messages in new[]
        {
            original, acknowledge + original, $"\uFEFF{acknowledge}\r\n{keepAlive}{original}{keepAlive}",
        })
        {
            Assert.Equal(original, Robust.Answer(messages));
        }

        // One that only speaks of it.
        var about = original.Replace("Win32_Share", Control + "Acknowledge", StringComparison.Ordinal);
        Assert.Equal(about, Robust.Answer(about));
        foreach (var messages in new[]
        {
            acknowledge, acknowledge + original + original,
            acknowledge + original.Replace("</s:Envelope>", "", StringComparison.Ordinal),
        })
        {
            Assert.Throws<WsManException>(() => Robust.Answer(messages));
        }
    }

    /// <summary>What a server of Windows did in a lab.</summary>
    [Fact]
    public void WhatMayBeAskedForAgain()
    {
        const string shell = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/cmd";
        const string powerShell = "http://schemas.microsoft.com/powershell/Microsoft.PowerShell";
        const string actions = "http://schemas.microsoft.com/wbem/wsman/1/windows/shell/";
        foreach (var (resource, action, kind, isSaved) in new[]
        {
            (Wmi, Actions.Get, ResourceKind.Management, true),
            (Wmi, Actions.Delete, ResourceKind.Management, true),
            (Wmi, Wmi + "/Create", ResourceKind.Management, true),
            (Wmi, Actions.Release, ResourceKind.Management, false),
            (Wmi, Actions.Subscribe, ResourceKind.Management, false),
            (shell, actions + "Command", ResourceKind.Shell, true),
            (powerShell, actions + "Command", ResourceKind.Shell, true),
            (powerShell, actions + "Receive", ResourceKind.Shell, true),
            (shell, actions + "Signal", ResourceKind.Shell, false),
            (shell, Actions.Create, ResourceKind.Shell, false),
            (powerShell, Actions.Delete, ResourceKind.Shell, false),
        })
        {
            Assert.Equal(new Repeatable(kind, isSaved), Robust.RepeatableOf(Envelope(resource, action)));
        }

        Assert.Null(Robust.RepeatableOf(Request.IdentifyEnvelope()));
        Assert.Null(Robust.RepeatableOf("<a"));
    }
}
