using Devolutions.IronWmi.WsCim;
using Xunit;
using static Devolutions.IronWmi.Tests.Dcom.ServerClasses;

namespace Devolutions.IronWmi.Tests.Dcom;

/// <summary>The shares of a server, as in Rust's <c>server_manager.rs</c>.</summary>
public class SmbShareTests
{
    private static readonly string[] Bob = [@"CONTOSO\bob"];
    private readonly ServerClasses _server = new(SmbShareManager.Namespace);

    public SmbShareTests()
    {
        string[] access = ["Output:string<MSFT_SmbShareAccessControlEntry>[]"];
        string[] accounts = ["AccountName:string[]"];
        _server.AddClass(
            "MSFT_SmbShare",
            [
                "*Name:string", "*ScopeName:string", "Path:string", "Description:string", "FolderEnumerationMode:uint32",
                "ConcurrentUserLimit:uint32", "CurrentUsers:uint32", "EncryptData:boolean", "Special:boolean",
                "Temporary:boolean", "ShareType:uint32", "SecurityDescriptor:string",
            ],
            Method(
                "CreateShare",
                true,
                [
                    "Name:string", "Path:string", "Description:string", "ConcurrentUserLimit:uint32", "EncryptData:boolean",
                    "FolderEnumerationMode:uint32", "Temporary:boolean", "FullAccess:string[]", "ChangeAccess:string[]",
                    "ReadAccess:string[]", "NoAccess:string[]",
                ],
                []),
            Method("GrantAccess", false, ["AccountName:string[]", "AccessRight:uint32"], access),
            Method("RevokeAccess", false, accounts, access),
            Method("BlockAccess", false, accounts, access),
            Method("UnblockAccess", false, accounts, access),
            Method("GetAccessControlEntries", false, [], access));
        _server.AddClass(
            "MSFT_SmbShareAccessControlEntry", ["AccountName:string", "AccessRight:uint32", "AccessControlType:uint32"]);
        _server.AddClass(
            "MSFT_SmbSession",
            [
                "*SessionId:uint64", "ClientComputerName:string", "ClientUserName:string", "Dialect:string", "NumOpens:uint64",
                "SecondsExists:uint32", "SecondsIdle:uint32",
            ],
            Method("ForceClose", false, [], []));
        _server.AddClass(
            "MSFT_SmbOpenFile",
            [
                "*FileId:uint64", "SessionId:uint64", "ClientComputerName:string", "ClientUserName:string", "Path:string",
                "Locks:uint32",
            ],
            Method("ForceClose", false, [], []));
        AddShare("C$", @"C:\", "true");
        AddShare("it's data", @"D:\Data", "false");
        _server.Add(
            "MSFT_SmbSession",
            ("SessionId", "18014402804449409"),
            ("ClientComputerName", "10.0.0.7"),
            ("ClientUserName", @"CONTOSO\alice"),
            ("Dialect", "3.1.1"),
            ("NumOpens", "1"),
            ("SecondsExists", "60"),
            ("SecondsIdle", "5"));
        _server.Add(
            "MSFT_SmbOpenFile",
            ("FileId", "4294967297"),
            ("SessionId", "18014402804449409"),
            ("ClientUserName", @"CONTOSO\alice"),
            ("Path", @"D:\Data\a.txt"));

        On("MSFT_SmbShare", "CreateShare", i => string.Join(
            ", ",
            i.Text("Name"),
            i.Text("Path"),
            i.Text("FolderEnumerationMode"),
            i.Text("Temporary"),
            Texts(i, "FullAccess"),
            Texts(i, "ReadAccess")));
        On("MSFT_SmbShare", "GrantAccess", i => $"{Texts(i, "AccountName")}, {i.Text("AccessRight")}");
        On("MSFT_SmbShare", "GetAccessControlEntries", _ => "");
        foreach (var method in new[] { "RevokeAccess", "BlockAccess", "UnblockAccess" })
        {
            On("MSFT_SmbShare", method, i => Texts(i, "AccountName"));
        }

        On("MSFT_SmbSession", "ForceClose", _ => "");
        On("MSFT_SmbOpenFile", "ForceClose", _ => "");
    }

    [Theory]
    [InlineData(WmiTransport.WinRm)]
    [InlineData(WmiTransport.Dcom)]
    public async Task Shares(WmiTransport transport)
    {
        await using var host = await _server.StartAsync(transport);
        var shares = new SmbShareManager(host.Client);
        var list = await shares.GetSharesAsync();
        Assert.Equal([true, false], list.Select(s => s.IsSpecial));
        var data = list[1];
        Assert.False(data.HidesUnreadable);
        Assert.Equal(("it's data", @"D:\Data", 2u), (data.Name, data.Folder, data.CurrentUsers));
        Assert.Equal(data.Path, Assert.Single(await shares.GetSharesAsync("it's data")).Path);
        Assert.Empty(await shares.GetSharesAsync("none"));

        SmbShareAccess[] access =
        [
            new("Everyone", SmbShareRight.Read, false),
            new(@"CONTOSO\eve", SmbShareRight.Full, true),

            // Without a right.
            new(@"CONTOSO\old", SmbShareRight.Custom, false),
        ];
        Assert.Equal(access, await shares.GetAccessAsync(data));
        Assert.Equal(access, await shares.GrantAsync(data, Bob, SmbShareRight.Change));
        await shares.RevokeAsync(data, Bob);
        await shares.BlockAsync(data, Bob);
        await shares.UnblockAsync(data, Bob);
        await Assert.ThrowsAsync<ArgumentException>(() => shares.GrantAsync(data, Bob, SmbShareRight.Custom));

        // The server of the test makes nothing: the share is there already.
        var added = new NewSmbShare("it's data", @"D:\Data")
        {
            FullAccess = [@"CONTOSO\alice", @"CONTOSO\bob"],
            HidesUnreadable = true,
            IsTemporary = true,
        };
        Assert.Equal(data.Path, (await shares.CreateAsync(added)).Path);
        var refused = await Assert.ThrowsAsync<WmiMethodException>(
            () => shares.CreateAsync(added with { Folder = @"D:\None" }));
        Assert.Equal(("CreateShare", 2u), (refused.Method, refused.Code));

        // Of two scopes of a cluster: no telling which one it made.
        foreach (var scope in new[] { "FS1", "FS2" })
        {
            _server.Add("MSFT_SmbShare", ("Name", "Both"), ("ScopeName", scope), ("Path", @"D:\Both"));
        }

        await Assert.ThrowsAsync<Devolutions.IronMeta.Core.WireFormatException>(() => shares.CreateAsync(new("Both", @"D:\Both")));

        // The new one of three.
        On("MSFT_SmbShare", "CreateShare", _ =>
        {
            _server.Add("MSFT_SmbShare", ("Name", "Both"), ("ScopeName", "FS3"), ("Path", @"D:\Both"));
            return "";
        });
        Assert.Contains("FS3", (await shares.CreateAsync(new("Both", @"D:\Both"))).Path, StringComparison.Ordinal);

        await shares.ChangeAsync(
            data, new() { Description = "Files", UserLimit = 5, IsEncrypted = true, HidesUnreadable = true });
        await shares.ChangeAsync(data, new());
        var changed = Assert.Single(await shares.GetSharesAsync("it's data"));
        Assert.True(changed is { IsEncrypted: true, HidesUnreadable: true });
        Assert.Equal(("Files", 5u, @"D:\Data"), (changed.Description, changed.UserLimit, changed.Folder));

        var session = Assert.Single(await shares.GetSessionsAsync());
        Assert.Equal(
            (18014402804449409ul, @"CONTOSO\alice", 1ul, TimeSpan.FromMinutes(1)),
            (session.Id, session.User, session.OpenFiles, session.Connected));
        var file = Assert.Single(await shares.GetOpenFilesAsync());
        Assert.Equal((session.Id, @"D:\Data\a.txt"), (file.SessionId, file.File));
        await shares.CloseFileAsync(file);
        await shares.CloseSessionAsync(session);

        await shares.RemoveAsync(data);
        Assert.Equal(4, (await shares.GetSharesAsync()).Count);
        await Assert.ThrowsAnyAsync<Exception>(() => shares.RemoveAsync(data));
        Assert.Equal(
            [
                "GetAccessControlEntries()",
                @"GrantAccess(CONTOSO\bob, 1)",
                @"RevokeAccess(CONTOSO\bob)",
                @"BlockAccess(CONTOSO\bob)",
                @"UnblockAccess(CONTOSO\bob)",
                @"CreateShare(it's data, D:\Data, 0, true, CONTOSO\alice+CONTOSO\bob, -)",
                @"CreateShare(it's data, D:\None, 0, true, CONTOSO\alice+CONTOSO\bob, -)",
                "ForceClose()",
                "ForceClose()",
            ],
            _server.Calls.Where(c => c != "CreateShare()" && !c.Contains("(Both,", StringComparison.Ordinal)));
    }

    private void AddShare(string name, string folder, string isSpecial) => _server.Add(
        "MSFT_SmbShare",
        ("Name", name),
        ("ScopeName", "*"),
        ("Path", folder),
        ("Description", ""),
        ("FolderEnumerationMode", "1"),
        ("ConcurrentUserLimit", "0"),
        ("CurrentUsers", "2"),
        ("EncryptData", "false"),
        ("Special", isSpecial));

    private void On(string className, string method, Func<Instance, string> arguments) => _server.Repository.OnMethod(
        SmbShareManager.Namespace,
        className,
        method,
        call =>
        {
            Assert.Equal(method == "CreateShare", call.Target is null);
            _server.Calls.Enqueue($"{method}({arguments(call.Input)})");
            List<(string Name, Value Value)> output =
                [("ReturnValue", Value.Text(call.Input.Text("Path") == @"D:\None" ? "2" : "0"))];
            if (className == "MSFT_SmbShare" && method != "CreateShare")
            {
                output.Add(("Output", new Value.ArrayValue(
                [
                    Entry("Everyone", "2", "0"),
                    Entry(@"CONTOSO\eve", "0", "1"),
                    new Value.InstanceValue(New(
                        "MSFT_SmbShareAccessControlEntry", ("AccountName", @"CONTOSO\old"), ("AccessControlType", "0"))),
                ])));
            }

            return output;
        });

    private static Value Entry(string account, string right, string kind) => new Value.InstanceValue(New(
        "MSFT_SmbShareAccessControlEntry",
        ("AccountName", account),
        ("AccessRight", right),
        ("AccessControlType", kind)));
}
