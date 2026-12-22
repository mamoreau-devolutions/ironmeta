using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Registry;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.Client;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

public class RegistryTests
{
    private const long Time = 0x01DA_0000_8000_0001;

    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, 4, 4, 4, 4, 4, 4, 4, 4));

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    public static TheoryData<RegistryRoot, int> Roots => new()
    {
        { RegistryRoot.ClassesRoot, 0 },
        { RegistryRoot.CurrentUser, 1 },
        { RegistryRoot.LocalMachine, 2 },
        { RegistryRoot.PerformanceData, 3 },
        { RegistryRoot.Users, 4 },
        { RegistryRoot.CurrentConfig, 27 },
        { RegistryRoot.PerformanceText, 32 },
        { RegistryRoot.PerformanceNlsText, 33 },
    };

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("OpenRoot", RemoteRegistry.OpenLocalMachine)((null, (uint)RegistryAccess.Read));
        Check("Key", RemoteRegistry.CloseKey)(Handle);
        Check("Key", RemoteRegistry.FlushKey)(Handle);
        Check("Key", RemoteRegistry.GetVersion)(Handle);
        Check("OpenKey", RemoteRegistry.OpenKey)(
            (Handle, @"SOFTWARE\Test", 0, (uint)(RegistryAccess.Read | RegistryAccess.Wow64Key64)));
        Check("QueryInfoKey", RemoteRegistry.QueryInfoKey)((Handle, RrpString.Room(256)));
        Check("EnumKey", RemoteRegistry.EnumKey)((Handle, 3, RrpString.Room(256), RrpString.Room(256), 0));
        Check("EnumValue", RemoteRegistry.EnumValue)(
            (Handle, 3, RrpString.Room(16384), 0, new([], 1024), 1024, 0));
        Check("QueryValue", RemoteRegistry.QueryValue)((Handle, "ProductName", 0, new([], 1024), 1024, 0));
        Check("CreateKey", RemoteRegistry.CreateKey)(
            (Handle, @"a\b", default, (uint)RegistryKeyOptions.Volatile, (uint)RegistryAccess.AllAccess, null, 0));
        Check("KeyAndName", RemoteRegistry.DeleteKey)((Handle, "Odd"));
        Check("KeyAndName", RemoteRegistry.DeleteValue)((Handle, "Odd"));
        CheckSet("SetDword", "N", RegistryValue.FromUInt32(0x0102_0304));
        CheckSet("SetString", "", RegistryValue.FromString("h\u00E9"));
        CheckSet("SetExpandString", "N", RegistryValue.FromExpandString("%T%"));
        CheckSet("SetMultiString", "N", RegistryValue.FromStrings(["a", "bc"]));
        CheckSet("SetQword", "N", RegistryValue.FromUInt64(1ul << 40));
        CheckSet("SetBinary", "N", RegistryValue.FromBinary([1, 2, 3]));
        CheckSet("SetNone", "N", new RegistryValue(RegistryValueType.None, []));
        Check("GetKeySecurity", RemoteRegistry.GetKeySecurity)(
            (Handle, 7, new RpcSecurityDescriptor { Descriptor = new([], 512), BufferSize = 512 }));

        void CheckSet(string vector, string name, RegistryValue value) => Check(vector, RemoteRegistry.SetValue)(
            (Handle, name, (uint)value.Type, value.Data, (uint)value.Data.Length));

        // In two steps, for the type of the literals to come from the operation.
        Action<TRequest> Check<TRequest, TResponse>(
            string name, RpcOperation<TRequest, TResponse> operation) => request =>
        {
            var expected = RegistryVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        };
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Responses(NdrSyntax syntax)
    {
        Assert.Equal((Handle, 5u), CheckResponse("KeyResponse", RemoteRegistry.OpenLocalMachine, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("KeyResponse", RemoteRegistry.OpenKey, syntax)((Handle, 5)));
        Assert.Equal((Handle, 5u), CheckResponse("KeyResponse", RemoteRegistry.CloseKey, syntax)((Handle, 5)));
        Assert.Equal(5u, CheckResponse("Status", RemoteRegistry.DeleteKey, syntax)(5));
        Assert.Equal((5u, 0u), CheckResponse("Version", RemoteRegistry.GetVersion, syntax)((5, 0)));
        Assert.Equal(
            (Handle, 1u, 0u), CheckResponse("CreateKeyResponse", RemoteRegistry.CreateKey, syntax)((Handle, 1, 0)));

        var information = new RegistryKeyInformation
        {
            Class = "cls",
            SubKeyCount = 1,
            MaxSubKeyLength = 2,
            MaxClassLength = 3,
            ValueCount = 4,
            MaxValueNameLength = 5,
            MaxValueSize = 6,
            SecurityDescriptorSize = 7,
            LastWriteTime = DateTime.FromFileTimeUtc(Time),
        };
        var response = CheckResponse("QueryInfoKeyResponse", RemoteRegistry.QueryInfoKey, syntax)(
            new QueryInfoKeyResponse { Information = information });
        Assert.Equal((information, 0u), (response.Information, response.Status));

        // The FILETIME that follows the class is aligned to 4 bytes, not 8.
        Assert.Equal(
            ("Microsoft", "", Time, 0u),
            CheckResponse("EnumKeyResponse", RemoteRegistry.EnumKey, syntax)(("Microsoft", (RrpString)"", Time, 0)));
        Assert.Equal(
            (default, null, null, RegistryStatus.NoMoreItems),
            CheckResponse("EnumKeyEnd", RemoteRegistry.EnumKey, syntax)((default, null, null, 259)));

        var value = CheckResponse("EnumValueResponse", RemoteRegistry.EnumValue, syntax)(
            ("Odd", 4, new([1, 2, 3, 4], 1024), 4, 4, 0));
        Assert.Equal(("Odd", 4u, 4u, 4u, 0u), (value.Name, value.Type, value.Size, value.Length, value.Status));
        Assert.Equal([1, 2, 3, 4], value.Data!.Items);
        Assert.Equal(
            [1, 2, 3],
            CheckResponse("QueryValueResponse", RemoteRegistry.QueryValue, syntax)(
                (3, new([1, 2, 3], 1024), 3, 3, 0)).Data!.Items);
        Assert.Equal(
            (3u, null, 5000u, 0u, RegistryStatus.MoreData),
            CheckResponse("QueryValueMoreData", RemoteRegistry.QueryValue, syntax)((3, null, 5000, 0, 234)));

        var security = CheckResponse("GetKeySecurityResponse", RemoteRegistry.GetKeySecurity, syntax)(
            (new RpcSecurityDescriptor { Descriptor = new([1, 0, 4], 512), BufferSize = 512, Size = 3 }, 0));
        Assert.Equal([1, 0, 4], security.Descriptor.Descriptor!.Items);
        var small = CheckResponse("GetKeySecurityTooSmall", RemoteRegistry.GetKeySecurity, syntax)(
            (new RpcSecurityDescriptor { BufferSize = 0x90 }, RegistryStatus.InsufficientBuffer));
        Assert.Null(small.Descriptor.Descriptor);
        Assert.Equal(0x90u, small.Descriptor.BufferSize);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Strings(NdrSyntax syntax)
    {
        var name = RemoteRegistry.DeleteValue.Request;
        Assert.Equal(10, RrpString.Room(10).Capacity);
        Assert.Equal((null, 0), (default(RrpString).Text, default(RrpString).Capacity));
        foreach (var value in (RrpString[])
            [default, "", "SOFTWARE", new("a", 10), RrpString.Room(10), new string('x', 32766), "a\0b", "\uD800"])
        {
            Assert.Equal((Handle, value), name.Decode(syntax, name.Encode(syntax, (Handle, value))));
        }

        // The lengths have 16 bits.
        Assert.Throws<ArgumentException>(() => name.Encode(syntax, (Handle, new string('x', 32767))));
        Assert.Throws<ArgumentException>(() => name.Encode(syntax, (Handle, RrpString.Room(32768))));

        // Without the terminator, which other clients may forget.
        var stub = name.Encode(syntax, (Handle, "AB"));
        var actualCount = syntax == NdrSyntax.Ndr20 ? 20 + 8 + 8 : 24 + 16 + 16;
        stub[syntax == NdrSyntax.Ndr20 ? 20 : 24] = 4;
        Assert.Throws<WireFormatException>(() => name.Decode(syntax, stub));
        stub[actualCount] = 2;
        Assert.Equal("AB", name.Decode(syntax, stub).Name.Text);
    }

    [Fact]
    public void SecurityAttributes()
    {
        // MS-RRP 2.2.7: the referent, nLength, the descriptor (referent, cbIn, cbOut), bInheritHandle, then the buffer.
        var request = RemoteRegistry.CreateKey.Request;
        var attributes = new RpcSecurityAttributes
        {
            Length = 12,
            Descriptor = new RpcSecurityDescriptor { Descriptor = new([9]), BufferSize = 1, Size = 1 },
            InheritHandle = true,
        };
        var stub = request.Encode(NdrSyntax.Ndr20, (Handle, default, default, 0, 0, attributes, null));
        Assert.Equal(
            [
                0, 0, 2, 0, 12, 0, 0, 0, 4, 0, 2, 0, 1, 0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0,
                1, 0, 0, 0, 0, 0, 0, 0, 1, 0, 0, 0, 9, 0, 0, 0, 0, 0, 0, 0,
            ],
            stub[(20 + 8 + 8 + 8)..]);
        var decoded = request.Decode(NdrSyntax.Ndr20, stub).SecurityAttributes!;
        Assert.Equal((12u, true), (decoded.Length, decoded.InheritHandle));
        Assert.Equal([9], decoded.Descriptor.Descriptor!.Items);
    }

    [Fact]
    public void Values()
    {
        Assert.Equal("h\u00E9llo", RegistryValue.FromString("h\u00E9llo").AsString());
        Assert.Equal("%TEMP%", RegistryValue.FromExpandString("%TEMP%").AsString());
        Assert.Equal(["a", "bc"], RegistryValue.FromStrings(["a", "bc"]).AsStrings());
        Assert.Equal(7u, RegistryValue.FromUInt32(7).AsUInt32());
        Assert.Equal(1ul << 40, RegistryValue.FromUInt64(1ul << 40).AsUInt64());

        // A REG_MULTI_SZ ends with an empty string.
        Assert.Equal([(byte)'a', 0, 0, 0, 0, 0], RegistryValue.FromStrings(["a"]).Data);
        Assert.Equal([0, 0], RegistryValue.FromStrings([]).Data);
        Assert.Empty(RegistryValue.FromStrings([]).AsStrings()!);

        // Without a terminator, with more after it, or with half a character.
        Assert.Equal("a", new RegistryValue(RegistryValueType.String, [(byte)'a', 0]).AsString());
        Assert.Equal("a", new RegistryValue(RegistryValueType.String, [(byte)'a', 0, 0, 0, 1, 0]).AsString());
        Assert.Equal("a", new RegistryValue(RegistryValueType.String, [(byte)'a', 0, 1]).AsString());
        Assert.Equal("", new RegistryValue(RegistryValueType.String, []).AsString());

        // Of another type, or malformed.
        Assert.Null(new RegistryValue(RegistryValueType.UInt32, [1]).AsUInt32());
        Assert.Null(new RegistryValue(RegistryValueType.UInt64, [1, 2, 3, 4]).AsUInt64());
        var number = RegistryValue.FromUInt32(7);
        Assert.Null(number.AsString());
        Assert.Null(number.AsStrings());
        Assert.Null(number.AsUInt64());
        Assert.Null(RegistryValue.FromBinary([7, 0, 0, 0]).AsUInt32());
    }

    [Theory]
    [MemberData(nameof(Roots))]
    public async Task OpensRoots(RegistryRoot root, int opnum)
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;

        var operation = RemoteRegistry.OpenRoot(root);
        Assert.Equal(opnum, operation.Opnum);
        var opening = client.OpenRootAsync(root);
        Assert.Equal((null, 0x0002_0019u), await AnswerAsync(server, operation)((Handle, 0)));
        var key = await opening;
        Assert.Equal(Handle, key.Value);

        // The handle is closed once.
        var closing = key.DisposeAsync().AsTask();
        Assert.Equal(Handle, await AnswerAsync(server, RemoteRegistry.CloseKey)((default, 0)));
        await closing;
        await key.DisposeAsync();
        Assert.Throws<ObjectDisposedException>(() => key.Value);
        await Assert.ThrowsAsync<ObjectDisposedException>(() => client.GetSubKeysAsync(key));
    }

    [Fact]
    public async Task Keys()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;
        var key = await OpenAsync(client, server);

        var opening = client.OpenKeyAsync(key, @"SOFTWARE\Test");
        Assert.Equal(
            (Handle, @"SOFTWARE\Test", 0u, 0x0002_0019u),
            await AnswerAsync(server, RemoteRegistry.OpenKey)((Handle, 0)));
        await opening;
        opening = client.OpenKeyAsync(key, "missing");
        await AnswerAsync(server, RemoteRegistry.OpenKey)((default, RegistryStatus.FileNotFound));
        await AssertFailsAsync(opening, RegistryStatus.FileNotFound);

        var creating = client.CreateKeyAsync(key, "new", options: RegistryKeyOptions.Volatile);
        var created = await AnswerAsync(server, RemoteRegistry.CreateKey)((Handle, 1, 0));
        Assert.Equal(
            ("new", default, 1u, 0x0002_001Fu),
            (created.SubKey, created.Class, created.Options, created.DesiredAccess));
        Assert.True((await creating).IsNew);
        creating = client.CreateKeyAsync(key, "new");
        await AnswerAsync(server, RemoteRegistry.CreateKey)((Handle, 2, 0));
        Assert.False((await creating).IsNew);

        var getting = client.GetInformationAsync(key);
        Assert.Equal((Handle, RrpString.Room(256)), await AnswerAsync(server, RemoteRegistry.QueryInfoKey)(
            new QueryInfoKeyResponse { Information = new RegistryKeyInformation { SubKeyCount = 2 } }));
        Assert.Equal(new RegistryKeyInformation { SubKeyCount = 2 }, await getting);

        var enumerating = client.GetSubKeysAsync(key);
        Assert.Equal(0u, (await AnswerAsync(server, RemoteRegistry.EnumKey)(("one", (RrpString)"c", Time, 0))).Index);
        Assert.Equal(1u, (await AnswerAsync(server, RemoteRegistry.EnumKey)(("two", null, null, 0))).Index);
        Assert.Equal(2u, (await AnswerAsync(server, RemoteRegistry.EnumKey)((default, null, null, 259))).Index);
        Assert.Equal(
            [new("one", "c", DateTime.FromFileTimeUtc(Time)), new RegistrySubKey("two", "", null)], await enumerating);

        var deleting = client.DeleteKeyAsync(key, "new");
        Assert.Equal((Handle, "new"), await AnswerAsync(server, RemoteRegistry.DeleteKey)(0));
        await deleting;
        deleting = client.DeleteKeyAsync(key, "parent");
        await AnswerAsync(server, RemoteRegistry.DeleteKey)(RegistryStatus.AccessDenied);
        await AssertFailsAsync(deleting, RegistryStatus.AccessDenied);

        // An empty name would be the key itself.
        await Assert.ThrowsAsync<ArgumentException>(() => client.DeleteKeyAsync(key, ""));

        var versioning = client.GetVersionAsync(key);
        await AnswerAsync(server, RemoteRegistry.GetVersion)((5, 0));
        Assert.Equal(5u, await versioning);
        var flushing = client.FlushKeyAsync(key);
        Assert.Equal(Handle, await AnswerAsync(server, RemoteRegistry.FlushKey)(0));
        await flushing;
    }

    [Fact]
    public async Task KeyValues()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;
        var key = await OpenAsync(client, server);

        // The second value needs more room, which the calls after it keep.
        var enumerating = client.GetValuesAsync(key);
        var asked = await AnswerAsync(server, RemoteRegistry.EnumValue)(("", 1, new([(byte)'d', 0, 0, 0]), 4, 4, 0));
        Assert.Equal((0u, 1024L, 1024u), (asked.Index, asked.Data!.MaximumCount, asked.Size));
        asked = await AnswerAsync(server, RemoteRegistry.EnumValue)((default, 3, null, 5000, 0, 234));
        Assert.Equal((1u, 1024u), (asked.Index, asked.Size));
        asked = await AnswerAsync(server, RemoteRegistry.EnumValue)(("big", 3, new(new byte[5000]), 5000, 5000, 0));
        Assert.Equal((1u, 5000L, 5000u), (asked.Index, asked.Data!.MaximumCount, asked.Size));
        asked = await AnswerAsync(server, RemoteRegistry.EnumValue)((default, null, null, null, null, 259));
        Assert.Equal((2u, 5000u), (asked.Index, asked.Size));
        var values = await enumerating;
        Assert.Equal(["", "big"], values.Select(v => v.Name));
        Assert.Equal("d", values[0].Value.AsString());
        Assert.Equal((RegistryValueType.Binary, 5000), (values[1].Value.Type, values[1].Value.Data.Length));

        var getting = client.GetValueAsync(key, "N");
        Assert.Equal("N", (await AnswerAsync(server, RemoteRegistry.QueryValue)((4, new([7, 0, 0, 0]), 4, 4, 0))).Name);
        Assert.Equal(7u, (await getting).AsUInt32());
        getting = client.GetValueAsync(key, "missing");
        await AnswerAsync(server, RemoteRegistry.QueryValue)((0, null, 0, 0, RegistryStatus.FileNotFound));
        await AssertFailsAsync(getting, RegistryStatus.FileNotFound);

        var setting = client.SetValueAsync(key, "N", RegistryValue.FromUInt32(7));
        var set = await AnswerAsync(server, RemoteRegistry.SetValue)(0);
        Assert.Equal((Handle, "N", 4u, 4u), (set.Key, set.Name, set.Type, set.Size));
        Assert.Equal([7, 0, 0, 0], set.Data);
        await setting;

        var deleting = client.DeleteValueAsync(key, "N");
        Assert.Equal((Handle, "N"), await AnswerAsync(server, RemoteRegistry.DeleteValue)(0));
        await deleting;
    }

    [Fact]
    public async Task GrowsWithoutEnd()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;
        var key = await OpenAsync(client, server);

        // A server that always wants one more byte gets twice the room, up to the most that a call can return.
        var getting = client.GetValueAsync(key, "N");
        var calls = 0;
        for (var room = 0u; room < RemoteRegistry.MaxDataSize; calls++)
        {
            room = (await AnswerAsync(server, RemoteRegistry.QueryValue)((3, null, room + 1, 0, 234))).Size!.Value;
        }

        Assert.Equal(17, calls);
        await AssertFailsAsync(getting, RegistryStatus.MoreData);

        // More than a call can return is not asked for.
        getting = client.GetValueAsync(key, "N");
        await AnswerAsync(server, RemoteRegistry.QueryValue)((3, null, RemoteRegistry.MaxDataSize + 1, 0, 234));
        await AssertFailsAsync(getting, RegistryStatus.MoreData);
    }

    [Fact]
    public async Task Security()
    {
        var (client, server) = await ConnectAsync();
        await using var a = client.Rpc;
        await using var b = server;
        var key = await OpenAsync(client, server);

        var getting = client.GetSecurityAsync(key);
        var asked = await AnswerAsync(server, RemoteRegistry.GetKeySecurity)(
            (new RpcSecurityDescriptor { BufferSize = 2000 }, RegistryStatus.InsufficientBuffer));
        Assert.Equal((7u, 512u, 512L), (
            asked.SecurityInformation, asked.Descriptor.BufferSize, asked.Descriptor.Descriptor!.MaximumCount));
        asked = await AnswerAsync(server, RemoteRegistry.GetKeySecurity)(
            (new RpcSecurityDescriptor { Descriptor = new([1, 0, 4], 2000), BufferSize = 2000, Size = 3 }, 0));
        Assert.Equal(2000u, asked.Descriptor.BufferSize);
        Assert.Equal([1, 0, 4], await getting);
    }

    private static async Task<(RegistryClient Client, ScriptedServer Server)> ConnectAsync()
    {
        var (rpc, server) = await ScriptedServer.ConnectAsync(new BindConfig(RemoteRegistry.Interface));
        return (new RegistryClient(rpc), server);
    }

    private static async Task<RegistryKeyHandle> OpenAsync(RegistryClient client, ScriptedServer server)
    {
        var opening = client.OpenRootAsync(RegistryRoot.LocalMachine);
        await AnswerAsync(server, RemoteRegistry.OpenLocalMachine)((Handle, 0));
        return await opening;
    }

    private static Func<TResponse, Task<TRequest>> AnswerAsync<TRequest, TResponse>(
        ScriptedServer server, RpcOperation<TRequest, TResponse> operation) => async response =>
    {
        var pdu = await server.ReceiveAsync();
        Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
        Assert.True(pdu.IsLastFragment);

        // A response can be longer than a fragment.
        var stub = operation.Response.Encode(NdrSyntax.Ndr64, response);
        const int Size = 4096;
        for (var start = 0; start < stub.Length; start += Size)
        {
            var flags = (start == 0 ? PfcFlags.FirstFragment : 0)
                | (start + Size >= stub.Length ? PfcFlags.LastFragment : 0);
            await server.RespondAsync(pdu.CallId, stub[start..Math.Min(start + Size, stub.Length)], flags);
        }

        return operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData);
    };

    private static async Task AssertFailsAsync(Task call, uint status)
    {
        var error = await Assert.ThrowsAsync<RpcException>(() => call);
        Assert.Equal((RpcError.Status, status), (error.Error, error.Status));
    }

    /// <summary>Checks what the response encodes to, and returns it decoded.</summary>
    private static Func<TResponse, TResponse> CheckResponse<TRequest, TResponse>(
        string name, RpcOperation<TRequest, TResponse> operation, NdrSyntax syntax) => response =>
    {
        var expected = RegistryVectors.Get(name, syntax);
        Assert.Equal(expected, operation.Response.Encode(syntax, response));
        CheckHostile(operation.Response, syntax, expected);
        return operation.Response.Decode(syntax, expected);
    };

    /// <summary>A stub cut short or with a wrong byte decodes to something, or fails as malformed.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var i = 0; i < stub.Length; i++)
        {
            Assert.ThrowsAny<WireFormatException>(() => parameters.Decode(syntax, stub.AsMemory(0, i)));
            foreach (var value in (byte[])[0, 1, 0x7F, 0x80, 0xFF])
            {
                var changed = (byte[])stub.Clone();
                changed[i] = value;
                try
                {
                    parameters.Decode(syntax, changed);
                }
                catch (WireFormatException)
                {
                }
            }
        }
    }
}
