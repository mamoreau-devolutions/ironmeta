using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Registry;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronMsrpc.Tests.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>What takes several calls to the registry: deleting a key with its subkeys, and renaming a value.</summary>
public class RegistryOperationsTests
{
    private readonly RegistryServer _server = new();

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task DeletesATree(NdrSyntax syntax)
    {
        var software = _server.Root.Add("SOFTWARE");
        var tree = software.Add("Tree");
        for (var i = 0; i < 5; i++)
        {
            var key = tree.Add($"Key{i}");
            key.Values["Value"] = ("Value", RegistryValue.FromUInt32(1));
            key.Add("A").Add("B");
            key.Add("C");
        }

        software.Add("Tree2");
        await using var rpc = await ConnectAsync(syntax);
        var client = new RegistryClient(rpc);
        await using (var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine))
        {
            await client.DeleteTreeAsync(machine, @"SOFTWARE\Tree");
            Assert.Equal(["Tree2"], software.SubKeys.Select(k => k.Name));
            Assert.Single(_server.Handles);
            await FailsAsync(
                RegistryStatus.FileNotFound,
                @"SOFTWARE\Tree",
                () => client.DeleteTreeAsync(machine, @"SOFTWARE\Tree"));
        }

        Assert.Empty(_server.Handles);
    }

    [Theory]
    [InlineData("")]
    [InlineData(@"\")]
    [InlineData(@"\\")]
    [InlineData(@"SOFTWARE\")]
    [InlineData(@"\SOFTWARE")]
    [InlineData(@"a\\b")]
    [InlineData("\0")]
    [InlineData("SOFTWARE\0x")]
    public async Task ARootIsNotEmptied(string path)
    {
        _server.Root.Add("SOFTWARE");
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await Assert.ThrowsAsync<ArgumentException>(() => client.DeleteTreeAsync(machine, path));
        Assert.Single(_server.Root.SubKeys);
    }

    /// <summary>
    /// A link fails the call, and neither it nor its target changes: under the key, or as the key to delete.
    /// </summary>
    [Theory]
    [InlineData("Tree", @"Tree\Parent\Link", @"\Registry\Machine\Kept")]
    [InlineData("Tree", @"Tree\Parent\Link", @"\Registry\Machine\Nothing")]
    [InlineData("Tree", @"Tree\Parent\Link", @"\Registry\Machine\Tree")]
    [InlineData("Tree", @"Tree\Parent\Link", null)]
    [InlineData(@"Tree\Parent\Link", @"Tree\Parent\Link", @"\Registry\Machine\Kept")]
    [InlineData(@"Tree\Parent\Link", @"Tree\Parent\Link", null)]
    public async Task ALinkIsLeftAlone(string path, string linkPath, string? target)
    {
        var kept = _server.Root.Add("Kept");
        kept.Add("Child");
        var tree = _server.Root.Add("Tree");
        tree.Add("First");
        var parent = tree.Add("Parent");
        var link = parent.AddLink("Link", target ?? "");
        if (target is null)
        {
            // Somebody deleted what makes it known as a link.
            link.Values.Clear();
        }

        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        var error = await Assert.ThrowsAsync<NotSupportedException>(() => client.DeleteTreeAsync(machine, path));
        Assert.EndsWith(linkPath, error.Message, StringComparison.Ordinal);
        Assert.Contains("cannot delete a symbolic link", error.Message, StringComparison.Ordinal);

        // Only the key before it is deleted. Without its value, only the answer to a deletion tells that it is a link.
        string[] deleted = path == "Tree" ? ["delete First"] : [];
        string[] tried = target is not null ? [] : path == "Tree" ? ["delete Link"] : [$"delete {linkPath}"];
        Assert.Equal([.. deleted, .. tried], _server.Changes);
        Assert.Equal(path == "Tree" ? ["Parent"] : ["First", "Parent"], tree.SubKeys.Select(k => k.Name));
        Assert.Same(link, Assert.Single(parent.SubKeys));
        Assert.Equal(target ?? "", link.Target);
        Assert.False(link.IsDeleted);
        Assert.False(kept.IsDeleted);
        Assert.Equal("Child", Assert.Single(kept.SubKeys).Name);
        Assert.Single(_server.Handles);
    }

    [Fact]
    public async Task ARefusalHasThePathOfTheKey()
    {
        var tree = _server.Root.Add("Tree");
        tree.Add("First");
        var parent = tree.Add("Parent");
        var refused = parent.Add("Refused");
        refused.CannotBeDeleted = true;
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await FailsAsync(
            RegistryStatus.AccessDenied, @"Tree\Parent\Refused", () => client.DeleteTreeAsync(machine, "Tree"));
        Assert.Equal(["Parent"], tree.SubKeys.Select(k => k.Name));
        Assert.Single(_server.Handles);

        refused.CannotBeDeleted = false;
        refused.CannotBeOpened = true;
        await FailsAsync(
            RegistryStatus.AccessDenied, @"Tree\Parent\Refused", () => client.DeleteTreeAsync(machine, "Tree"));
        Assert.Single(_server.Handles);
    }

    /// <summary>Somebody else deletes keys while they are listed and before they are deleted, and adds one.</summary>
    [Fact]
    public async Task OthersActMeanwhile()
    {
        var tree = _server.Root.Add("Tree");
        var keys = Enumerable.Range(0, 8).Select(i => tree.Add($"Key{i}")).ToList();
        _server.Enumerated = (key, index) =>
        {
            // The next one takes its index, so that the list lacks it.
            if (key == tree && index == 2 && !keys[1].IsDeleted)
            {
                keys[1].Delete();
            }
        };
        _server.Deleting = key =>
        {
            if (key == keys[4])
            {
                keys[4].Delete();
                keys[5].Delete();
                tree.Add("New").Add("Child");
            }
        };
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await client.DeleteTreeAsync(machine, "Tree");
        Assert.Empty(_server.Root.SubKeys);
        Assert.Single(_server.Handles);
    }

    /// <summary>Somebody who adds keys for ever does not hold the call for ever.</summary>
    [Fact]
    public async Task KeysThatKeepComing()
    {
        var tree = _server.Root.Add("Tree");
        _server.Deleting = key =>
        {
            if (key == tree)
            {
                tree.Add("New");
            }
        };
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await FailsAsync(RegistryStatus.AccessDenied, "Tree", () => client.DeleteTreeAsync(machine, "Tree"));
        Assert.Single(_server.Handles);
    }

    [Theory]
    [InlineData(RemoteRegistry.MaxDepth, true)]
    [InlineData(RemoteRegistry.MaxDepth + 1, false)]
    public async Task ADeepTree(int levels, bool isDeleted)
    {
        var key = _server.Root;
        for (var i = 0; i < levels; i++)
        {
            key = key.Add("K");
        }

        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        var deleting = client.DeleteTreeAsync(machine, "K");
        if (isDeleted)
        {
            await deleting;
        }
        else
        {
            await Assert.ThrowsAsync<WireFormatException>(() => deleting);
        }

        Assert.Equal(isDeleted, _server.Root.SubKeys.Count == 0);
        Assert.Single(_server.Handles);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public async Task RenamesAValue(NdrSyntax syntax)
    {
        // Of a type that this library does not know, and larger than the first buffer.
        var value = new RegistryValue((RegistryValueType)0x1234, [.. Enumerable.Range(0, 5000).Select(i => (byte)i)]);
        var values = _server.Root.Values;
        values["Old"] = ("Old", value);
        values["Other"] = ("Other", RegistryValue.FromUInt32(1));
        await using var rpc = await ConnectAsync(syntax);
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await client.RenameValueAsync(machine, "Old", "New");
        AssertValues("New", "Other");

        await FailsAsync(RegistryStatus.AlreadyExists, "", () => client.RenameValueAsync(machine, "New", "OTHER"));
        await FailsAsync(RegistryStatus.FileNotFound, "", () => client.RenameValueAsync(machine, "Old", "x"));
        await client.RenameValueAsync(machine, "New", "New");
        await Assert.ThrowsAsync<ArgumentException>(() => client.RenameValueAsync(machine, "New", "a\0"));
        AssertValues("New", "Other");

        // The default value has an empty name.
        await client.RenameValueAsync(machine, "New", "");
        AssertValues("", "Other");
        await client.RenameValueAsync(machine, "", "New");

        // The case alone, although writing keeps it, and with the first name of the copy taken.
        values["ironmsrpc-rename-0"] = ("ironmsrpc-rename-0", RegistryValue.FromUInt32(2));
        await client.RenameValueAsync(machine, "New", "nEW");
        AssertValues("ironmsrpc-rename-0", "nEW", "Other");

        void AssertValues(params string[] names)
        {
            Assert.Equal(names, values.Values.Select(v => v.Name).Order(StringComparer.OrdinalIgnoreCase));
            var renamed = values[names.First(n => n is not ("Other" or "ironmsrpc-rename-0"))].Value;
            Assert.Equal((value.Type, 5000), (renamed.Type, renamed.Data.Length));
            Assert.Equal(value.Data, renamed.Data);
        }
    }

    /// <summary>After a failure at any step, the data is still there under one name at least.</summary>
    [Fact]
    public async Task ARenameThatFailsLosesNothing()
    {
        var values = _server.Root.Values;
        values["Old"] = ("Old", RegistryValue.FromUInt32(7));
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        foreach (var name in new[] { "New", "OLD" })
        {
            // The old value cannot be deleted: the copy goes.
            _server.RefusesToDelete = "Old";
            await FailsAsync(RegistryStatus.AccessDenied, "", () => client.RenameValueAsync(machine, "Old", name));
            Assert.Equal(["Old"], values.Values.Select(v => v.Name));
        }

        _server.RefusesToDelete = null;
        _server.RefusesToSet = "OLD";
        await FailsAsync(RegistryStatus.AccessDenied, "", () => client.RenameValueAsync(machine, "Old", "OLD"));
        var (kept, value) = Assert.Single(values).Value;
        Assert.Equal(("Old", 7u), (kept, value.AsUInt32()));

        // Nor one that is canceled once the old value is deleted, and the copy goes.
        _server.RefusesToSet = null;
        using var canceled = new CancellationTokenSource();
        _server.Setting = name =>
        {
            if (name == "OLD")
            {
                canceled.Cancel();
            }
        };
        await Assert.ThrowsAnyAsync<OperationCanceledException>(
            () => client.RenameValueAsync(machine, "Old", "OLD", canceled.Token));
        Assert.Equal(["Old"], values.Keys, StringComparer.OrdinalIgnoreCase);
        Assert.Equal(7u, values["Old"].Value.AsUInt32());
    }

    [Fact]
    public async Task OpensALinkItself()
    {
        _server.Root.Add("Kept").Values["Name"] = ("Name", RegistryValue.FromString("kept"));
        _server.Root.AddLink("Link", @"\Registry\Machine\Kept");
        await using var rpc = await ConnectAsync();
        var client = new RegistryClient(rpc);
        await using var machine = await client.OpenRootAsync(RegistryRoot.LocalMachine);
        await using (var target = await client.OpenKeyAsync(machine, "Link"))
        {
            Assert.Equal("kept", (await client.GetValueAsync(target, "Name")).AsString());
        }

        await using var link = await client.OpenKeyAsync(machine, "Link", options: RegistryKeyOptions.OpenLink);
        Assert.Equal(RegistryValueType.Link, (await client.GetValueAsync(link, "SymbolicLinkValue")).Type);
    }

    private static async Task FailsAsync(uint status, string path, Func<Task> call)
    {
        var error = await Assert.ThrowsAsync<RpcException>(call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
        Assert.EndsWith(path, error.Message, StringComparison.Ordinal);
    }

    private Task<RpcClient> ConnectAsync(NdrSyntax syntax = NdrSyntax.Ndr64) => TestServer.ConnectAsync(
        new RpcServer([_server.Service]),
        new Binder(new BindConfig(RemoteRegistry.Interface) { Ndr64 = syntax == NdrSyntax.Ndr64 }));
}
