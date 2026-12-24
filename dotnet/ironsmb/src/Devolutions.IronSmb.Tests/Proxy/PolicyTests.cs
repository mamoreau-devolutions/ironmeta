using Devolutions.IronSmb.Pdu;
using Devolutions.IronSmb.Proxy;

namespace Devolutions.IronSmb.Tests.Proxy;

public class PolicyTests
{
    private static readonly SmbPolicy s_docs = new() { Shares = ["data"], PathPrefixes = ["docs"] };

    [Theory]
    [InlineData(@"\\server\Share", "Share")]
    [InlineData(@"\\192.0.2.1\IPC$", "IPC$")]
    [InlineData("plain", "plain")]
    public void ShareNames(string path, string expected) =>
        Assert.Equal(expected, RequestInfo.ShareNameOf(path));

    /// <summary>Servers like Samba resolve <c>..</c>.</summary>
    [Theory]
    [InlineData(@"docs\real.txt", true)]
    [InlineData(@"DOCS/real.txt", true)]
    [InlineData("", true)]
    [InlineData(@"docs2\a.txt", false)]
    [InlineData(@"docs\..\secret.txt", false)]
    [InlineData(@"docs\...\secret.txt", false)]
    [InlineData(@"docs\.. \secret.txt", false)]
    [InlineData(@"docs\..a\b.txt", true)]
    public void PathPrefixes(string name, bool allowed) =>
        Assert.Equal(allowed, IsAllowed(s_docs, OnShare(Open(name))));

    /// <summary>
    /// In a DFS operation, a DFS share takes <c>server\share</c> off the name: the prefixes apply to what is left.
    /// </summary>
    [Theory]
    [InlineData(@"files\data\docs\real.txt", true)]
    [InlineData(@"docs\data\secret.txt", false)]
    [InlineData(@"files\data\secret.txt", false)]
    [InlineData(@"elsewhere\folder\docs\real.txt", false)]
    public void PathPrefixesOfDfsNames(string name, bool allowed) =>
        Assert.Equal(allowed, IsAllowed(s_docs, OnShare(Open(name)) with { IsDfs = true, IsDfsShare = true }));

    /// <summary>A server may open a DFS name as it is, on a share it did not call a DFS one.</summary>
    [Fact]
    public void PathPrefixesOfDfsNamesOnOtherShares() => Assert.False(
        IsAllowed(s_docs, OnShare(Open(@"archive\data\docs\real.txt")) with { IsDfs = true }));

    /// <summary>
    /// Servers may not agree on the share of a path with more than two parts: some take the second one, others the
    /// last.
    /// </summary>
    [Theory]
    [InlineData(@"\\files\data", true)]
    [InlineData(@"\\files\data\secret", false)]
    [InlineData(@"\\files\data\", false)]
    [InlineData(@"\\files\data/secret", false)]
    [InlineData(@"\\files", false)]
    [InlineData("data", false)]
    public void OddSharePaths(string path, bool allowed)
    {
        var connect = OnShare(new TreeConnectRequest { Path = path }) with { Share = path };
        Assert.Equal(allowed, IsAllowed(new SmbPolicy { Shares = ["data"] }, connect));
        Assert.Equal(allowed, IsAllowed(new SmbPolicy { AllowAnyShare = true }, connect));
    }

    /// <summary>A junction made under a prefix would lead out of it.</summary>
    [Fact]
    public void PathPrefixesRefuseReparsePoints()
    {
        var request = OnShare(new IoctlRequest { ControlCode = ControlCode.SetReparsePoint });
        Assert.True(IsAllowed(new SmbPolicy { Shares = ["data"] }, request));
        Assert.False(IsAllowed(s_docs, request));
        var asked = new SmbPolicy
        {
            Shares = ["data"],
            PathPrefixes = ["docs"],
            ControlCodes = [ControlCode.SetReparsePoint],
        };
        Assert.True(IsAllowed(asked, request));
        Assert.True(IsAllowed(asked, OnShare(new IoctlRequest { ControlCode = ControlCode.DfsGetReferrals })));
        Assert.False(IsAllowed(asked, OnShare(new IoctlRequest { ControlCode = ControlCode.SrvCopyChunk })));
    }

    /// <summary>The root stays reachable, but a recursive watch on it tells of every path.</summary>
    [Theory]
    [InlineData("", true, false)]
    [InlineData(@"files\data", true, false)]
    [InlineData(null, true, false)]
    [InlineData("docs", true, true)]
    [InlineData("", false, true)]
    public void PathPrefixesRefuseRecursiveWatchesOfTheRoot(string? path, bool recursive, bool allowed)
    {
        var body = new ChangeNotifyRequest
        {
            Flags = recursive ? ChangeNotifyFlags.WatchTree : 0,
            OutputBufferLength = 4096,
            FileId = FileId.Related,
            CompletionFilter = CompletionFilter.FileName,
        };
        Assert.Equal(allowed, IsAllowed(s_docs, OnShare(body) with { Path = path }));
    }

    /// <summary>
    /// A CANCEL carries the message id of the request it cancels: an error in answer to it would be taken for the
    /// response to that request.
    /// </summary>
    [Fact]
    public void NeverDeniesCancel()
    {
        var policy = new SmbPolicy { DeniedCommands = [Command.Cancel, Command.Echo] };
        Assert.True(IsAllowed(policy, new RequestInfo { Command = Command.Cancel, Body = new CancelRequest() }));
        Assert.False(IsAllowed(policy, new RequestInfo { Command = Command.Echo, Body = new EchoRequest() }));
    }

    [Fact]
    public void PipesAndReadOnly()
    {
        var policy = new SmbPolicy { Shares = ["IPC$", "data"], Pipes = ["srvsvc"], ReadOnly = true };
        RequestInfo OnPipes(RequestBody body) => OnShare(body) with { Share = @"\\files\ipc$" };
        var pipe = new CreateRequest { Name = @"\SRVSVC", DesiredAccess = AccessMask.GenericAll };
        Assert.True(IsAllowed(policy, OnPipes(pipe)));
        Assert.False(IsAllowed(policy, OnPipes(new CreateRequest { Name = "samr" })));
        Assert.True(IsAllowed(policy, OnPipes(new WriteRequest())));
        Assert.False(IsAllowed(policy, OnShare(new WriteRequest())));
        Assert.True(IsAllowed(policy, OnShare(Open("a.txt"))));
        Assert.False(IsAllowed(policy, OnShare(Open("a.txt") with { DesiredAccess = AccessMask.Delete })));
        Assert.False(IsAllowed(policy, OnShare(Open("a.txt") with { CreateDisposition = CreateDisposition.OpenIf })));
        Assert.False(IsAllowed(policy, OnShare(Open("a.txt")) with { Share = @"\\files\other" }));
        Assert.False(IsAllowed(policy, OnShare(Open("a.txt")) with { Body = null }));
    }

    [Theory]
    [InlineData(ControlCode.SrvCopyChunk)]
    [InlineData(ControlCode.SrvCopyChunkWrite)]
    public void ACopyByTheServerIsAWrite(ControlCode code)
    {
        var copy = OnShare(new IoctlRequest { ControlCode = code });
        Assert.True(IsAllowed(new() { Shares = ["data"] }, copy));
        Assert.False(IsAllowed(new() { Shares = ["data"], ReadOnly = true }, copy));
        Assert.False(IsAllowed(new() { Shares = ["data"], ReadOnly = true, ControlCodes = [code] }, copy));
        Assert.False(IsAllowed(new() { Shares = ["data"], DeniedCommands = [Command.Write] }, copy));
        Assert.False(IsAllowed(new() { Shares = ["data"], ControlCodes = [] }, copy));
        Assert.True(IsAllowed(new() { Shares = ["data"], ControlCodes = [code] }, copy));
    }

    internal static CreateRequest Open(string name) => new()
    {
        DesiredAccess = AccessMask.GenericRead,
        ShareAccess = ShareAccess.Read | ShareAccess.Write | ShareAccess.Delete,
        CreateDisposition = CreateDisposition.Open,
        Name = name,
    };

    private static RequestInfo OnShare(RequestBody body) => new()
    {
        Command = body.Command,
        MessageId = 1,
        SessionId = 1,
        TreeId = 1,
        Share = @"\\files\data",
        Path = (body as CreateRequest)?.Name,
        Body = body,
    };

    private static bool IsAllowed(SmbPolicy policy, RequestInfo request) => policy.OnRequest(request) is Verdict.Allow;
}
