using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Tests.Client;
using Devolutions.IronMsrpc.Tests.Connector;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>
/// The tests of the Rust crate <c>ironmsrpc-scmr</c>, with a server that the tests script call by call.
/// </summary>
public class ServicesTests
{
    private const string Password = "p\u00E9!";
    private static readonly byte[] SessionKey = Convert.FromHexString("4E98C910B2A988D792FB5AA33E8EF786");

    private static readonly ContextHandle Handle = new(0, new Guid(1, 2, 3, [4, 4, 4, 4, 4, 4, 4, 4]));

    public static TheoryData<NdrSyntax> Syntaxes => [.. Enum.GetValues<NdrSyntax>()];

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Requests(NdrSyntax syntax)
    {
        Check("OpenManager", ServiceControl.OpenManager, (null, null, 5u));
        Check("OpenService", ServiceControl.OpenService, (Handle, "Dnscache", 4u));
        Check("Handle", ServiceControl.CloseServiceHandle, Handle);
        Check("Handle", ServiceControl.DeleteService, Handle);
        Check("Handle", ServiceControl.QueryServiceStatus, Handle);
        Check("QueryConfig", ServiceControl.QueryServiceConfig, (Handle, 8192u));
        Check("EnumServices", ServiceControl.EnumServicesStatus, (Handle, 0x30u, 3u, 262144u, 7u));
        Check("StatusEx", ServiceControl.QueryServiceStatusEx, (Handle, (ushort)0, 36u));
        Check("EnumDependents", ServiceControl.EnumDependentServices, (Handle, 3u, 4096u));
        Check("ServiceName", ServiceControl.GetServiceDisplayName, (Handle, "RpcSs", ServiceControl.MaxNameLength));
        Check("ServiceName", ServiceControl.GetServiceKeyName, (Handle, "RpcSs", ServiceControl.MaxNameLength));
        Check("QueryConfig2", ServiceControl.QueryServiceConfig2, (Handle, 1u, 512u));
        Check("Create", ServiceControl.CreateService, new CreateServiceRequest
        {
            Manager = Handle,
            ServiceName = "Test",
            DisplayName = "Test service",
            DesiredAccess = ServiceAccess.All,
            ServiceType = ServiceType.Win32OwnProcess,
            StartType = ServiceStartType.Manual,
            ErrorControl = ServiceErrorControl.Normal,
            BinaryPath = @"C:\test.exe",
            AccountName = @"NT AUTHORITY\LocalService",
        });
        Check("Start", ServiceControl.StartService, (Handle, 2, ["one", "two2"]));
        Check("StartWithoutArguments", ServiceControl.StartService, (Handle, 0, null));
        Check("Control", ServiceControl.ControlService, (Handle, (uint)ServiceControlCode.Stop));
        Check("ChangeConfig", ServiceControl.ChangeServiceConfig, new ChangeServiceConfigRequest
        {
            Service = Handle,
            StartType = (uint)ServiceStartType.Disabled,
            DisplayName = "Other",
        });
        Check("ChangePassword", ServiceControl.ChangeServiceConfig, new ChangeServiceConfigRequest
        {
            Service = Handle,
            AccountName = @".\svc",
            Password = Encoding.Unicode.GetBytes(Password + "\0"),
        });
        Check("Description", ServiceControl.ChangeServiceConfig2, (Handle, new(new ServiceConfigInfo.Description(
            new ServiceConfigInfo.DescriptionValue { Text = "x" }))));
        Check("DelayedAutoStart", ServiceControl.ChangeServiceConfig2, (Handle, new(
            new ServiceConfigInfo.DelayedAutoStart(new ServiceConfigInfo.DelayedAutoStartValue { IsDelayed = true }))));
        Check("QuerySecurity", ServiceControl.QueryServiceObjectSecurity, (Handle, 4u, 512u));
        Check("SetSecurity", ServiceControl.SetServiceObjectSecurity, (Handle, 4, [1, 0, 4, 0x80, 9], 5));

        void Check<TRequest, TResponse>(string name, RpcOperation<TRequest, TResponse> operation, TRequest request)
        {
            var expected = ServicesVectors.Get(name, syntax);
            Assert.Equal(expected, operation.Request.Encode(syntax, request));
            Assert.Equal(expected, operation.Request.Encode(syntax, operation.Request.Decode(syntax, expected)));
            CheckHostile(operation.Request, syntax, expected);
        }
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Configurations(NdrSyntax syntax)
    {
        var configuration = new ServiceConfiguration
        {
            ServiceType = ServiceType.Win32ShareProcess,
            StartType = ServiceStartType.Automatic,
            ErrorControl = ServiceErrorControl.Normal,
            BinaryPath = @"C:\Windows\system32\svchost.exe -k NetworkService",
            LoadOrderGroup = "TDI",
            Dependencies = ["nsi", "Tdx"],
            AccountName = @"NT AUTHORITY\NetworkService",
            DisplayName = "DNS Client",
        };
        var parameters = ServiceControl.QueryServiceConfig.Response;
        var stub = parameters.Encode(syntax, (configuration, 1000, 0));
        var (decoded, needed, error) = parameters.Decode(syntax, stub);
        Assert.Equal((1000u, 0u), (needed, error));
        Assert.Equal(["nsi", "Tdx"], decoded.Dependencies);
        Assert.Equal(configuration, decoded with { Dependencies = configuration.Dependencies });
        CheckHostile(parameters, syntax, stub);

        // Without a dependency.
        Assert.Empty(parameters.Decode(syntax, parameters.Encode(syntax, (new(), 0, 0))).Configuration.Dependencies);
    }

    [Theory]
    [MemberData(nameof(Syntaxes))]
    public void Enumerations(NdrSyntax syntax)
    {
        var buffer = EnumBuffer(
            ("Dnscache", "DNS Client", ServiceState.Running), ("W32Time", "Windows Time", ServiceState.Stopped));
        var parameters = ServiceControl.EnumServicesStatus.Response;
        var stub = parameters.Encode(syntax, (buffer, (uint)buffer.Length, 2, 0, 0));
        var response = parameters.Decode(syntax, stub);
        CheckHostile(parameters, syntax, stub);
        var services = ServiceEntry.DecodeAll(response.Buffer, response.Count);
        Assert.Equal(["Dnscache", "W32Time"], services.Select(s => s.ServiceName));
        Assert.Equal(["DNS Client", "Windows Time"], services.Select(s => s.DisplayName));
        Assert.Equal(ServiceState.Stopped, services[1].Status.State);

        // Counts that the buffer does not hold.
        Assert.Throws<WireFormatException>(() => ServiceEntry.DecodeAll(buffer, 3));
        Assert.Throws<WireFormatException>(() => ServiceEntry.DecodeAll(buffer, uint.MaxValue));
        Assert.Empty(ServiceEntry.DecodeAll([], 0));

        // A string out of the buffer, and one without a NUL, with half a character at the end.
        buffer[3] = 0x80;
        Assert.Throws<WireFormatException>(() => ServiceEntry.DecodeAll(buffer, 1));
        buffer[3] = 0;
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4), 72);
        Assert.Equal("Dnsc", ServiceEntry.DecodeAll(buffer.AsSpan(0, 72 + 9), 1)[0].ServiceName);
    }

    /// <summary>
    /// Every entry points to the same long string: a buffer of 1 MiB made gigabytes in the Rust crate.
    /// </summary>
    [Fact]
    public void EnumeratedStringsShareALimit()
    {
        var buffer = new byte[4096];
        for (var i = 0; i < 56; i++)
        {
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(36 * i), 2048);
            BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan((36 * i) + 4), 2048);
        }

        buffer.AsSpan(36 * 56).Fill(0x41);
        Assert.Single(ServiceEntry.DecodeAll(buffer, 1));
        Assert.Throws<WireFormatException>(() => ServiceEntry.DecodeAll(buffer, 56));
    }

    [Fact]
    public void Statuses()
    {
        var buffer = StatusBuffer(ServiceState.Running, 1234);
        var status = ServiceProcessStatus.Decode(buffer);
        Assert.Equal((1234u, 0u), (status.ProcessId, status.Flags));
        Assert.Equal(
            (ServiceType.Win32ShareProcess, ServiceState.Running), (status.Status.ServiceType, status.Status.State));
        Assert.Throws<WireFormatException>(() => ServiceProcessStatus.Decode(buffer.AsSpan(0, 35)));
    }

    [Fact]
    public void ConfigurationBuffers()
    {
        byte[] buffer = [8, 0, 0, 0, 0, 0, 0, 0, .. Encoding.Unicode.GetBytes("Remote calls\0")];
        Assert.Equal("Remote calls", RemoteService.DecodeDescription(buffer));
        Assert.Null(RemoteService.DecodeDescription(new byte[4]));
        Assert.Throws<WireFormatException>(() => RemoteService.DecodeDescription([0x40, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => RemoteService.DecodeDescription([0, 0, 0]));
        Assert.True(RemoteService.DecodeDelayedAutoStart([1, 0, 0, 0]));
        Assert.False(RemoteService.DecodeDelayedAutoStart([0, 0, 0, 0]));
        Assert.Throws<WireFormatException>(() => RemoteService.DecodeDelayedAutoStart([]));
    }

    [Fact]
    public void TheLevelOfAConfigurationIsThatOfItsUnion()
    {
        var stub = ServicesVectors.Get("Description", NdrSyntax.Ndr20);
        stub[20] = 3;
        Assert.Throws<WireFormatException>(
            () => ServiceControl.ChangeServiceConfig2.Request.Decode(NdrSyntax.Ndr20, stub));
    }

    [Fact]
    public async Task ListsServicesByPages()
    {
        await using var scm = await Scm.StartAsync();
        var call = scm.Manager.GetServicesAsync();
        var request = await scm.AnswerAsync(
            ServiceControl.EnumServicesStatus,
            (
                EnumBuffer(("A", "a", ServiceState.Running), ("B", "b", ServiceState.Running)),
                80u,
                2u,
                2u,
                ServiceError.MoreData));
        Assert.Equal(
            (Handle, (uint)ServiceType.Win32, (uint)ServiceStateFilter.All, ServiceControl.MaxEnumerationBuffer, 0u),
            request);
        request = await scm.AnswerAsync(
            ServiceControl.EnumServicesStatus, (EnumBuffer(("C", "c", ServiceState.Stopped)), 0u, 1u, 0u, 0u));
        Assert.Equal(2u, request.ResumeIndex);
        Assert.Equal(["A", "B", "C"], (await call).Select(s => s.ServiceName));
    }

    /// <summary>A server that gives the same page again and again, or an empty one.</summary>
    [Theory]
    [InlineData(1, 0u)]
    [InlineData(1, null)]
    [InlineData(0, 5u)]
    public async Task AStuckEnumerationEnds(int count, uint? resume)
    {
        await using var scm = await Scm.StartAsync();
        var call = scm.Manager.GetServicesAsync();
        await scm.AnswerAsync(
            ServiceControl.EnumServicesStatus,
            (EnumBuffer(("A", "a", ServiceState.Running)), 0u, (uint)count, resume, ServiceError.MoreData));
        Assert.Equal(ServiceError.MoreData, (await Assert.ThrowsAsync<RpcException>(() => call)).Status);
    }

    [Fact]
    public async Task ReadsAService()
    {
        await using var scm = await Scm.StartAsync();
        var service = await scm.OpenServiceAsync();

        var status = service.GetStatusAsync();
        await scm.AnswerAsync(
            ServiceControl.QueryServiceStatus,
            (new ServiceStatus { State = ServiceState.StartPending, WaitHint = 5 }, 0u));
        Assert.Equal((ServiceState.StartPending, 5u), ((await status).State, (await status).WaitHint));

        var process = service.GetProcessStatusAsync();
        var request = await scm.AnswerAsync(
            ServiceControl.QueryServiceStatusEx, (StatusBuffer(ServiceState.Running, 4242), 36u, 0u));
        Assert.Equal((Handle, (ushort)0, 36u), request);
        Assert.Equal(4242u, (await process).ProcessId);

        var delayed = service.IsDelayedAutoStartAsync();
        await scm.AnswerAsync(ServiceControl.QueryServiceConfig2, ([1, 0, 0, 0], 4, 0));
        Assert.True(await delayed);

        var name = scm.Manager.GetDisplayNameAsync("RpcSs");
        await scm.AnswerAsync(ServiceControl.GetServiceDisplayName, ("Remote Procedure Call (RPC)", 27u, 0u));
        Assert.Equal("Remote Procedure Call (RPC)", await name);

        name = scm.Manager.GetServiceNameAsync("nothing");
        await scm.AnswerAsync(ServiceControl.GetServiceKeyName, ("", 0u, ServiceError.ServiceDoesNotExist));
        var error = await Assert.ThrowsAsync<RpcException>(() => name);
        Assert.Equal((RpcError.Status, ServiceError.ServiceDoesNotExist), (error.Error, error.Status));
    }

    [Fact]
    public async Task BuffersGrowToTheSizeNeeded()
    {
        await using var scm = await Scm.StartAsync();
        var service = await scm.OpenServiceAsync();
        var security = service.GetSecurityAsync(ServiceSecurityInformation.Dacl);
        var request = await scm.AnswerAsync(
            ServiceControl.QueryServiceObjectSecurity, (new byte[512], 700u, ServiceError.InsufficientBuffer));
        Assert.Equal((Handle, 4u, 512u), request);
        var descriptor = Enumerable.Repeat((byte)7, 700).ToArray();
        request = await scm.AnswerAsync(ServiceControl.QueryServiceObjectSecurity, (descriptor, 700u, 0u));
        Assert.Equal(700u, request.BufferSize);
        Assert.Equal(descriptor, await security);

        var dependents = service.GetDependentServicesAsync();
        await scm.AnswerAsync(ServiceControl.EnumDependentServices, ([], 5000, 0, ServiceError.MoreData));
        var second = await scm.AnswerAsync(
            ServiceControl.EnumDependentServices, (EnumBuffer(("A", "a", ServiceState.Running)), 0u, 1u, 0u));
        Assert.Equal(5000u, second.BufferSize);
        Assert.Equal("A", Assert.Single(await dependents).ServiceName);
    }

    [Fact]
    public async Task ABufferDoesNotGrowForEver()
    {
        await using var scm = await Scm.StartAsync();
        var service = await scm.OpenServiceAsync();

        // A little more each time.
        var security = service.GetSecurityAsync(ServiceSecurityInformation.Dacl);
        for (var size = 513u; size <= 520; size++)
        {
            Assert.False(security.IsCompleted);
            await scm.AnswerAsync(
                ServiceControl.QueryServiceObjectSecurity, ([], size, ServiceError.InsufficientBuffer));
        }

        Assert.Equal(ServiceError.InsufficientBuffer, (await Assert.ThrowsAsync<RpcException>(() => security)).Status);

        // No more than the last time, and more than the protocol allows.
        foreach (var needed in new[] { 512u, uint.MaxValue })
        {
            var description = service.GetDescriptionAsync();
            await scm.AnswerAsync(ServiceControl.QueryServiceConfig2, ([], needed, ServiceError.InsufficientBuffer));
            Assert.Equal(
                ServiceError.InsufficientBuffer, (await Assert.ThrowsAsync<RpcException>(() => description)).Status);
        }
    }

    [Fact]
    public async Task LifeOfAService()
    {
        await using var scm = await Scm.StartAsync();
        var create = scm.Manager.CreateServiceAsync(
            new NewService { ServiceName = "Test", BinaryPath = @"C:\test.exe", DisplayName = "Test service" });
        var request = await scm.AnswerAsync(ServiceControl.CreateService, (null, Handle, 0));
        Assert.Equal(
            ("Test", "Test service", @"C:\test.exe"), (request.ServiceName, request.DisplayName, request.BinaryPath));
        Assert.Equal(
            (ServiceAccess.All, ServiceType.Win32OwnProcess, ServiceStartType.Manual, ServiceErrorControl.Normal),
            (request.DesiredAccess, request.ServiceType, request.StartType, request.ErrorControl));
        Assert.Null(request.AccountName);
        Assert.Null(request.Password);
        var service = await create;

        var change = service.ChangeConfigurationAsync(new ServiceConfigurationChange { DisplayName = "Other" });
        var changed = await scm.AnswerAsync(ServiceControl.ChangeServiceConfig, (null, 0));
        await change;
        Assert.Equal("Other", changed.DisplayName);
        var none = ChangeServiceConfigRequest.NoChange;
        Assert.Equal((none, none, none), (changed.ServiceType, changed.StartType, changed.ErrorControl));
        Assert.Null(changed.BinaryPath);
        Assert.Null(changed.AccountName);
        Assert.Null(changed.Password);

        var describe = service.SetDescriptionAsync(null);
        var (_, info) = await scm.AnswerAsync(ServiceControl.ChangeServiceConfig2, 0u);
        await describe;
        Assert.Equal("", Assert.IsType<ServiceConfigInfo.Description>(info.Info).Value!.Text);

        var start = service.StartAsync(["one", "two"]);
        var started = await scm.AnswerAsync(ServiceControl.StartService, 0u);
        await start;
        Assert.True(started.Arguments is ["one", "two"]);
        start = service.StartAsync();
        await scm.AnswerAsync(ServiceControl.StartService, ServiceError.ServiceAlreadyRunning);
        Assert.Equal(
            ServiceError.ServiceAlreadyRunning, (await Assert.ThrowsAsync<RpcException>(() => start)).Status);

        var stop = service.ControlAsync(ServiceControlCode.Stop);
        var control = await scm.AnswerAsync(
            ServiceControl.ControlService, (new ServiceStatus { State = ServiceState.Stopped }, 0u));
        Assert.Equal((uint)ServiceControlCode.Stop, control.Control);
        Assert.Equal(ServiceState.Stopped, (await stop).State);

        var delete = service.DeleteAsync();
        await scm.AnswerAsync(ServiceControl.DeleteService, 0u);
        await delete;

        // The handle is closed once, and refused after that.
        var close = service.DisposeAsync().AsTask();
        Assert.Equal(Handle, await scm.AnswerAsync(ServiceControl.CloseServiceHandle, (default, 0)));
        await close;
        await service.DisposeAsync();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => service.GetStatusAsync());
    }

    /// <summary>Without packet privacy, nothing is sent: the next call is the first that the server sees.</summary>
    [Fact]
    public async Task APasswordIsNotSentWithoutPrivacy()
    {
        await using var scm = await Scm.StartAsync();
        var service = await scm.OpenServiceAsync();
        Assert.Equal(AuthLevel.None, service.Rpc.AuthLevel);
        await RefusesAsync<InvalidOperationException>(service, Password);
        await RefusesAsync<InvalidOperationException>(service, "");

        var status = service.GetStatusAsync();
        await scm.AnswerAsync(ServiceControl.QueryServiceStatus, (new ServiceStatus(), 0u));
        await status;
    }

    [Theory]
    [InlineData(AuthLevel.Connect)]
    [InlineData(AuthLevel.PacketIntegrity)]
    public async Task APasswordIsNotSentWithLessThanPrivacy(AuthLevel level)
    {
        await using var server = await ProtectedServer.StartAsync(level, "135");
        await RefusesAsync<InvalidOperationException>(new RemoteService(server.Client, Handle), Password);
        Assert.False(server.HasReceived);

        // A pipe whose SMB session signs only. DES is not enough.
        await using var pipe = await ProtectedServer.StartAsync(level, @"\PIPE\svcctl", SessionKey);
        await RefusesAsync<InvalidOperationException>(new RemoteService(pipe.Client, Handle), Password);
        Assert.False(pipe.HasReceived);
    }

    /// <summary>A pipe in an anonymous SMB session, or a guest's.</summary>
    [Theory]
    [InlineData(AuthLevel.PacketPrivacy, false)]
    [InlineData(AuthLevel.PacketIntegrity, true)]
    public async Task APasswordIsNotSentOverAPipeWithoutAKey(AuthLevel level, bool isEncrypted)
    {
        await using var server = await ProtectedServer.StartAsync(
            level, @"\PIPE\svcctl", isEncrypted: isEncrypted);
        await RefusesAsync<InvalidOperationException>(new RemoteService(server.Client, Handle), Password);
        Assert.False(server.HasReceived);
    }

    [Fact]
    public async Task APasswordIsSentSealed()
    {
        await using var server = await ProtectedServer.StartAsync(AuthLevel.PacketPrivacy, "49664");
        var service = new RemoteService(server.Client, Handle);
        var change = service.ChangeConfigurationAsync(
            new ServiceConfigurationChange { AccountName = @".\svc", Password = Password });
        var (sent, request) = await server.AnswerAsync(
            ServiceControl.ChangeServiceConfig, (null, ServiceError.InvalidServiceAccount));
        byte[] expected = [.. Encoding.Unicode.GetBytes(Password), 0, 0];
        Assert.Equal(expected, request.Password);
        Assert.Equal(@".\svc", request.AccountName);
        Assert.Equal(-1, sent.AsSpan().IndexOf(expected.AsSpan(0, 6)));

        var error = await Assert.ThrowsAsync<RpcException>(() => change);
        Assert.Equal(ServiceError.InvalidServiceAccount, error.Status);
        Assert.DoesNotContain(Password, error.ToString());

        // The longest, which the specification limits to 514 bytes, and an empty one.
        // Windows takes half of a pair as a character.
        foreach (var password in new[] { new string('x', 256), "", "a\uD83Db" })
        {
            change = service.ChangeConfigurationAsync(new ServiceConfigurationChange { Password = password });
            (_, request) = await server.AnswerAsync(ServiceControl.ChangeServiceConfig, (null, 0));
            await change;
            Assert.Equal(password + "\0", string.Concat(request.Password!.Chunk(2).Select(c => (char)BitConverter.ToUInt16(c))));
        }

        await RefusesAsync<ArgumentException>(service, new string('x', 257));
        await RefusesAsync<ArgumentException>(service, "ab\0cd");
        Assert.False(server.HasReceived);
    }

    /// <summary>Packet privacy protects it, or the encryption of SMB: Windows takes only that one over
    /// the pipe.</summary>
    [Theory]
    [InlineData(AuthLevel.PacketPrivacy, false)]
    [InlineData(AuthLevel.PacketIntegrity, true)]
    public async Task APasswordIsEncryptedOverAPipe(AuthLevel level, bool isEncrypted)
    {
        await using var server = await ProtectedServer.StartAsync(level, @"\PIPE\svcctl", SessionKey, isEncrypted);
        var service = new RemoteService(server.Client, Handle);
        var change = service.ChangeConfigurationAsync(new ServiceConfigurationChange { Password = Password });
        var (_, request) = await server.AnswerAsync(ServiceControl.ChangeServiceConfig, (null, 0));
        await change;
        byte[] clear = [.. Encoding.Unicode.GetBytes(Password), 0, 0];
        Assert.Equal(clear, ServiceSecret.Decrypt(request.Password, SessionKey));

        var manager = new ServiceManager(server.Client, Handle);
        var create = manager.CreateServiceAsync(
            new NewService { ServiceName = "Test", BinaryPath = "x", AccountName = @".\svc", Password = Password });
        var (_, created) = await server.AnswerAsync(ServiceControl.CreateService, (null, Handle, 0));
        await create;
        Assert.Equal(@".\svc", created.AccountName);
        Assert.Equal(clear, ServiceSecret.Decrypt(created.Password, SessionKey));

        change = service.ChangeConfigurationAsync(new ServiceConfigurationChange { Password = new string('x', 251) });
        (_, request) = await server.AnswerAsync(ServiceControl.ChangeServiceConfig, (null, 0));
        await change;
        Assert.Equal(512, request.Password!.Length);
        await RefusesAsync<ArgumentException>(service, new string('x', 252));
        Assert.False(server.HasReceived);
    }

    /// <summary>The example of MS-LSAD 5.1.4.1.</summary>
    [Fact]
    public void Secrets()
    {
        var secret = Encoding.Unicode.GetBytes("Password123");
        var encrypted = ServiceSecret.Encrypt(secret, SessionKey);
        Assert.Equal(
            Convert.FromHexString("AF784403FBA092278C95FC7E88564CCD7CD0C241DA6F14415626CDA581E9223D"), encrypted);
        Assert.Equal(secret, ServiceSecret.Decrypt(encrypted, SessionKey));
        Assert.Null(ServiceSecret.Decrypt(encrypted, Convert.FromHexString("00112233445566778899AABBCCDDEEFF")));
        Assert.Null(ServiceSecret.Decrypt(encrypted[1..], SessionKey));
        Assert.Null(ServiceSecret.Decrypt([], SessionKey));
    }

    private static async Task RefusesAsync<TException>(RemoteService service, string password)
        where TException : Exception
    {
        var error = await Assert.ThrowsAsync<TException>(() => service.ChangeConfigurationAsync(
            new ServiceConfigurationChange { AccountName = @".\svc", Password = password }));
        if (password.Length > 0)
        {
            Assert.DoesNotContain(password, error.ToString());
        }
    }

    /// <summary>Truncated or changed, a stub throws nothing but a <see cref="WireFormatException"/>.</summary>
    private static void CheckHostile<T>(NdrParameters<T> parameters, NdrSyntax syntax, byte[] stub)
    {
        for (var length = 0; length < stub.Length; length++)
        {
            Try(stub[..length]);
        }

        for (var i = 0; i < stub.Length; i++)
        {
            foreach (var value in new byte[] { 0, 1, 0x7F, 0xFF })
            {
                byte[] changed = [.. stub];
                changed[i] = value;
                Try(changed);
            }
        }

        void Try(byte[] bytes)
        {
            try
            {
                parameters.Decode(syntax, bytes);
            }
            catch (WireFormatException)
            {
            }
        }
    }

    /// <summary>Entries, then their strings, as a server lays them out.</summary>
    private static byte[] EnumBuffer(params (string Name, string DisplayName, ServiceState State)[] services)
    {
        var entries = new List<byte>();
        var strings = new List<byte>();
        foreach (var (name, displayName, state) in services)
        {
            foreach (var text in new[] { name, displayName })
            {
                Put((uint)((36 * services.Length) + strings.Count));
                strings.AddRange(Encoding.Unicode.GetBytes(text + "\0"));
            }

            foreach (var value in new[] { 0x20u, (uint)state, 0u, 0u, 0u, 0u, 0u })
            {
                Put(value);
            }
        }

        return [.. entries, .. strings];

        void Put(uint value)
        {
            var bytes = new byte[4];
            BinaryPrimitives.WriteUInt32LittleEndian(bytes, value);
            entries.AddRange(bytes);
        }
    }

    private static byte[] StatusBuffer(ServiceState state, uint processId)
    {
        var buffer = new byte[36];
        BinaryPrimitives.WriteUInt32LittleEndian(buffer, (uint)ServiceType.Win32ShareProcess);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(4), (uint)state);
        BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(28), processId);
        return buffer;
    }

    /// <summary>A service control manager, whose handles all have the same value.</summary>
    private sealed class Scm(RpcClient client, ScriptedServer server) : IAsyncDisposable
    {
        public ServiceManager Manager { get; private set; } = null!;

        public static async Task<Scm> StartAsync()
        {
            var (client, server) = await ScriptedServer.ConnectAsync(new BindConfig(ServiceControl.Interface));
            var scm = new Scm(client, server);
            var open = new ServiceControlClient(client).OpenManagerAsync();
            var request = await scm.AnswerAsync(ServiceControl.OpenManager, (Handle, 0u));
            Assert.Equal((null, null, 5u), request);
            scm.Manager = await open;
            return scm;
        }

        public async Task<RemoteService> OpenServiceAsync()
        {
            var open = Manager.OpenServiceAsync("Test", ServiceAccess.QueryStatus);
            var request = await AnswerAsync(ServiceControl.OpenService, (Handle, 0u));
            Assert.Equal((Handle, "Test", 4u), request);
            return await open;
        }

        public async Task<TRequest> AnswerAsync<TRequest, TResponse>(
            RpcOperation<TRequest, TResponse> operation, TResponse response)
        {
            var pdu = await server.ReceiveAsync();
            Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);
            await server.RespondAsync(pdu.CallId, operation.Response.Encode(NdrSyntax.Ndr64, response));
            return operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData.ToArray());
        }

        /// <summary>The handles go with the connection: closing one here would wait for an answer.</summary>
        public async ValueTask DisposeAsync()
        {
            await server.DisposeAsync();
            await client.DisposeAsync();
        }
    }

    /// <summary>A server that authenticates with <see cref="MockSecurityContext"/>.</summary>
    private sealed class ProtectedServer(StreamTransport transport, PacketProtection protection) : IAsyncDisposable
    {
        private Task<byte[]?>? _next;

        public RpcClient Client { get; private set; } = null!;

        /// <summary>Whether a request came. A client writes one before its call returns a task that fails.</summary>
        public bool HasReceived => (_next ??= transport.ReceiveAsync().AsTask()).IsCompleted;

        public static async Task<ProtectedServer> StartAsync(
            AuthLevel level, string secondaryAddress, byte[]? sessionKey = null, bool isEncrypted = false)
        {
            var (clientStream, serverStream) = DuplexStream.Create();
            var transport = new StreamTransport(serverStream);
            var config = new BindConfig(ServiceControl.Interface) { AuthLevel = level };
            var binding = RpcClient.BindAsync(
                new KeyedTransport(clientStream, sessionKey, isEncrypted),
                new Binder(config, MockSecurityContext.ThreeLeg(), AuthType.WinNt));
            var bind = RpcPdu.Decode((await transport.ReceiveAsync())!);
            await transport.SendAsync(new RpcPdu(bind.CallId, new BindAck(PacketType.BindAck)
            {
                SecondaryAddress = secondaryAddress,
                Results =
                [
                    ContextResult.Rejected(ProviderReason.ProposedTransferSyntaxesNotSupported),
                    ContextResult.Accepted(SyntaxId.Ndr64),
                    ContextResult.NegotiateAck(BindTimeFeatures.None),
                ],
            })
            {
                Flags = PfcFlags.SingleFragment | PfcFlags.SupportHeaderSign,
                Auth = new AuthVerifier
                {
                    AuthType = AuthType.WinNt,
                    AuthLevel = level,
                    Token = Encoding.ASCII.GetBytes("CHALLENGE"),
                },
            }.Encode());
            Assert.Equal(PacketType.Auth3, RpcPdu.Decode((await transport.ReceiveAsync())!).Body.PacketType);
            var protection = new PacketProtection(MockSecurityContext.ThreeLeg(), AuthType.WinNt, level, true);
            return new ProtectedServer(transport, protection) { Client = await binding };
        }

        public async Task<(byte[] Sent, TRequest Request)> AnswerAsync<TRequest, TResponse>(
            RpcOperation<TRequest, TResponse> operation, TResponse response)
        {
            var bytes = (await transport.ReceiveAsync())!;
            byte[] sent = [.. bytes];
            protection.Unprotect(bytes, PduHeader.RequestSize);
            var pdu = RpcPdu.Decode(bytes);
            Assert.Equal(operation.Opnum, Assert.IsType<Request>(pdu.Body).Opnum);

            var stub = operation.Response.Encode(NdrSyntax.Ndr64, response);
            var padLength = AuthVerifier.PadLengthFor(stub.Length);
            var answer = new RpcPdu(
                pdu.CallId, new Response { ContextId = 1, StubData = [.. stub, .. new byte[padLength]] })
            {
                Auth = protection.CreateVerifier(padLength),
            }.Encode();
            protection.Protect(answer, PduHeader.ResponseSize);
            await transport.SendAsync(answer);
            return (sent, operation.Request.Decode(NdrSyntax.Ndr64, pdu.StubData.ToArray()));
        }

        public async ValueTask DisposeAsync()
        {
            await transport.DisposeAsync();
            await Client.DisposeAsync();
            protection.Dispose();
        }
    }
}
