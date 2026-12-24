using System.Buffers.Binary;
using System.Security.Cryptography;
using System.Text;
using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Pdu;

namespace Devolutions.IronMsrpc.Interfaces.Services;

/// <summary>
/// The service control manager of a server, on a connection bound to <see cref="ServiceControl.Interface"/>:
/// <code>
/// var client = new ServiceControlClient(rpc);
/// await using var manager = await client.OpenManagerAsync();
/// await using var service = await manager.OpenServiceAsync("Spooler", ServiceAccess.Start);
/// await service.StartAsync();
/// </code>
/// </summary>
/// <param name="rpc">The connection, which the client does not own.</param>
public sealed class ServiceControlClient(RpcClient rpc)
{
    public RpcClient Rpc { get; } = rpc ?? throw new ArgumentNullException(nameof(rpc));

    /// <summary>What time limits and pauses are measured with.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>Opens the active database.</summary>
    public async Task<ServiceManager> OpenManagerAsync(
        ServiceManagerAccess access = ServiceManagerAccess.Connect | ServiceManagerAccess.EnumerateServices,
        CancellationToken cancellationToken = default)
    {
        var (handle, error) = await Rpc
            .CallAsync(ServiceControl.OpenManager, (null, null, (uint)access), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.OpenManager.Name, error);
        return new ServiceManager(Rpc, handle) { Clock = Clock };
    }
}

/// <summary>
/// An open handle of the service control manager. Disposing it closes the handle; the server also closes those of a
/// connection that ends.
/// </summary>
public abstract class ServiceObject : IAsyncDisposable
{
    /// <summary>
    /// How many buffers a query tries. The size needed may grow between two calls, but a server could ask for a little
    /// more each time.
    /// </summary>
    private const int MaxAttempts = 8;

    private readonly ContextHandle _handle;
    private int _isDisposed;

    private protected ServiceObject(RpcClient rpc, ContextHandle handle) => (Rpc, _handle) = (rpc, handle);

    public RpcClient Rpc { get; }

    /// <summary>What time limits and pauses are measured with.</summary>
    internal TimeProvider Clock { get; init; } = TimeProvider.System;

    /// <summary>The context handle, for the operations of <see cref="ServiceControl"/>.</summary>
    public ContextHandle Handle
    {
        get
        {
            ObjectDisposedException.ThrowIf(_isDisposed != 0, this);
            return _handle;
        }
    }

    /// <summary>
    /// The self-relative security descriptor, with the parts asked for. It takes <c>ReadControl</c> access. Zeros may
    /// follow the descriptor.
    /// </summary>
    public Task<byte[]> GetSecurityAsync(
        ServiceSecurityInformation parts, CancellationToken cancellationToken = default) =>
        ReadBufferAsync(
            ServiceControl.QueryServiceObjectSecurity,
            size => (Handle, (uint)parts, size),
            ServiceControl.MaxSecurityBuffer,
            cancellationToken);

    /// <summary>
    /// Replaces parts of the security descriptor. It takes <c>WriteDac</c> access for the DACL, and <c>WriteOwner</c>
    /// for the owner and the group.
    /// </summary>
    /// <param name="parts">The parts to replace.</param>
    /// <param name="descriptor">A self-relative security descriptor.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task SetSecurityAsync(
        ServiceSecurityInformation parts, byte[] descriptor, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(descriptor);
        var error = await Rpc.CallAsync(
            ServiceControl.SetServiceObjectSecurity,
            (Handle, (uint)parts, descriptor, (uint)descriptor.Length),
            cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.SetServiceObjectSecurity.Name, error);
    }

    /// <summary>Closes the handle. A failure to do so is ignored.</summary>
    public async ValueTask DisposeAsync()
    {
        if (Interlocked.Exchange(ref _isDisposed, 1) == 0)
        {
            await Rpc.CloseAsync(ServiceControl.CloseServiceHandle, _handle).ConfigureAwait(false);
        }
    }

    /// <summary>Reads a buffer, grown to the size that the server asks for.</summary>
    private protected async Task<byte[]> ReadBufferAsync<TRequest>(
        RpcOperation<TRequest, (byte[] Buffer, uint Needed, uint Error)> operation,
        Func<uint, TRequest> request,
        uint maximum,
        CancellationToken cancellationToken)
    {
        var size = 512u;
        for (var attempt = 1; ; attempt++)
        {
            var (buffer, needed, error) = await Rpc.CallAsync(operation, request(size), cancellationToken)
                .ConfigureAwait(false);
            if (CanGrow(error == ServiceError.InsufficientBuffer, needed, maximum, attempt, ref size))
            {
                continue;
            }

            RpcException.ThrowIfFailed(operation.Name, error);
            return buffer;
        }
    }

    /// <summary>
    /// The password of a service in UTF-16 with its NUL, encrypted for a named pipe; <c>dwPwSize</c> is its size then.
    /// Throws unless the connection hides it, also over a named pipe: the protocol encrypts it with DES there.
    /// </summary>
    private protected byte[]? EncodePassword(string? password)
    {
        if (password is null)
        {
            return null;
        }

        if (Rpc.AuthLevel != AuthLevel.PacketPrivacy && !Rpc.IsTransportEncrypted)
        {
            throw new InvalidOperationException(
                $"the password of a service is only sent with {AuthLevel.PacketPrivacy}, not {Rpc.AuthLevel}, "
                + "or in an encrypted SMB session");
        }

        if (password.Contains('\0'))
        {
            throw new ArgumentException("the password of the service has a NUL");
        }

        var key = Rpc.GetSessionKey();

        // The secondary address of a connection over SMB is the pipe.
        if (key is null && Rpc.SecondaryAddress.StartsWith(@"\PIPE\", StringComparison.OrdinalIgnoreCase))
        {
            throw new InvalidOperationException(
                "the password of a service needs a session key over a named pipe, and the SMB session has none");
        }

        var bytes = new byte[(password.Length + 1) * 2];
        Encoding.Unicode.GetBytes(password, bytes);
        if (key is not null)
        {
            var clear = bytes;
            bytes = ServiceSecret.Encrypt(clear, key);
            CryptographicOperations.ZeroMemory(clear);
            CryptographicOperations.ZeroMemory(key);
        }

        if (bytes.Length > ServiceControl.MaxPasswordSize)
        {
            CryptographicOperations.ZeroMemory(bytes);
            throw new ArgumentException("the password of the service is too long");
        }

        return bytes;
    }

    private protected static bool CanGrow(bool isTooSmall, uint needed, uint maximum, int attempt, ref uint size)
    {
        if (!isTooSmall || needed <= size || needed > maximum || attempt >= MaxAttempts)
        {
            return false;
        }

        size = needed;
        return true;
    }
}

/// <summary>The service control manager: see <see cref="ServiceControlClient.OpenManagerAsync"/>.</summary>
public sealed class ServiceManager : ServiceObject
{
    /// <summary>The most services listed: a server could otherwise send more for ever.</summary>
    private const int MaxEntries = 1 << 20;

    internal ServiceManager(RpcClient rpc, ContextHandle handle)
        : base(rpc, handle)
    {
    }

    /// <summary>
    /// The services of these types and states. It takes <see cref="ServiceManagerAccess.EnumerateServices"/>.
    /// </summary>
    public async Task<IReadOnlyList<ServiceEntry>> GetServicesAsync(
        ServiceType types = ServiceType.Win32,
        ServiceStateFilter states = ServiceStateFilter.All,
        CancellationToken cancellationToken = default)
    {
        var services = new List<ServiceEntry>();
        var resume = 0u;
        while (true)
        {
            var response = await Rpc.CallAsync(
                ServiceControl.EnumServicesStatus,
                (Handle, (uint)types, (uint)states, ServiceControl.MaxEnumerationBuffer, resume),
                cancellationToken).ConfigureAwait(false);
            if (response.Error is not (0 or ServiceError.MoreData))
            {
                RpcException.ThrowIfFailed(ServiceControl.EnumServicesStatus.Name, response.Error);
            }

            var page = ServiceEntry.DecodeAll(response.Buffer, response.Count);
            services.AddRange(page);
            if (services.Count > MaxEntries)
            {
                throw new WireFormatException(
                    $"{ServiceControl.EnumServicesStatus.Name} did not end after {MaxEntries} entries");
            }

            if (response.Error == 0)
            {
                return services;
            }

            // The index only grows: a server that goes back would be asked for ever.
            if (page.Count == 0 || response.ResumeIndex is not { } next || next <= resume)
            {
                RpcException.ThrowIfFailed(ServiceControl.EnumServicesStatus.Name, response.Error);
            }
            else
            {
                resume = next;
            }
        }
    }

    public async Task<RemoteService> OpenServiceAsync(
        string serviceName, ServiceAccess access, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serviceName);
        var (service, error) = await Rpc
            .CallAsync(ServiceControl.OpenService, (Handle, serviceName, (uint)access), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.OpenService.Name, error);
        return new RemoteService(Rpc, service) { Name = serviceName, Clock = Clock };
    }

    /// <summary>Creates a service. It takes <see cref="ServiceManagerAccess.CreateService"/>.</summary>
    /// <exception cref="InvalidOperationException">
    /// There is a password, and the connection does not hide it: see <see cref="RemoteService.ChangeConfigurationAsync"/>.
    /// Nothing is sent.
    /// </exception>
    /// <param name="service">The service.</param>
    /// <param name="access">The access to the service that is returned.</param>
    /// <param name="cancellationToken">Cancels the call; the service may exist then.</param>
    public async Task<RemoteService> CreateServiceAsync(
        NewService service, ServiceAccess access = ServiceAccess.All, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(service);
        var password = EncodePassword(service.Password);
        try
        {
            var request = new CreateServiceRequest
            {
                Manager = Handle,
                ServiceName = service.ServiceName,
                DisplayName = service.DisplayName,
                DesiredAccess = access,
                ServiceType = service.ServiceType,
                StartType = service.StartType,
                ErrorControl = service.ErrorControl,
                BinaryPath = service.BinaryPath,
                AccountName = service.AccountName,
                Password = password,
            };
            var (_, handle, error) = await Rpc.CallAsync(ServiceControl.CreateService, request, cancellationToken)
                .ConfigureAwait(false);
            RpcException.ThrowIfFailed(ServiceControl.CreateService.Name, error);
            return new RemoteService(Rpc, handle) { Name = service.ServiceName, Clock = Clock };
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    /// <summary>
    /// Stops a service, after the active services that depend on it, and waits until each is stopped. Nothing is done
    /// if it is stopped.
    /// </summary>
    /// <remarks>
    /// Without the right to stop one of them, none is stopped. If something fails later, those that ran are started
    /// again as well as that goes, for 30 seconds at most, and the first error is thrown.
    /// </remarks>
    /// <param name="serviceName">The service.</param>
    /// <param name="timeout">The time limit for all of them.</param>
    /// <param name="cancellationToken">Cancels, which counts as a failure.</param>
    /// <returns>The dependents that ran, in the order in which to start them again after the service.</returns>
    /// <exception cref="TimeoutException">The time is over. The message tells what was waited for.</exception>
    public Task<IReadOnlyList<string>> StopServiceAsync(
        string serviceName, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serviceName);
        return ServiceTransition.RunAsync(timeout, Clock, t => t.StopAsync(this, serviceName), cancellationToken);
    }

    /// <summary>
    /// Restarts a service: stops it as <see cref="StopServiceAsync"/> does, starts it, then starts again the dependents
    /// that ran, and waits until each runs. A service that is stopped only starts.
    /// </summary>
    /// <remarks>
    /// A failure is as that of <see cref="StopServiceAsync"/>. A dependent that was paused runs afterwards. Restarting
    /// a service that carries this connection ends it: the services that stopped then stay so.
    /// </remarks>
    /// <param name="serviceName">The service.</param>
    /// <param name="timeout">The time limit for all of it.</param>
    /// <param name="cancellationToken">Cancels, which counts as a failure.</param>
    /// <exception cref="TimeoutException">The time is over. The message tells what was waited for.</exception>
    /// <exception cref="ServiceStoppedException">A service stopped again when it was started.</exception>
    public Task RestartServiceAsync(
        string serviceName, TimeSpan timeout, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(serviceName);
        return ServiceTransition.RunAsync(timeout, Clock, t => t.RestartAsync(this, serviceName), cancellationToken);
    }

    /// <summary>The display name of the service <paramref name="serviceName"/>.</summary>
    public Task<string> GetDisplayNameAsync(string serviceName, CancellationToken cancellationToken = default) =>
        TranslateAsync(ServiceControl.GetServiceDisplayName, serviceName, cancellationToken);

    /// <summary>The name of the service that is displayed as <paramref name="displayName"/>.</summary>
    public Task<string> GetServiceNameAsync(string displayName, CancellationToken cancellationToken = default) =>
        TranslateAsync(ServiceControl.GetServiceKeyName, displayName, cancellationToken);

    private async Task<string> TranslateAsync(
        RpcOperation<(ContextHandle, string, uint), (string Name, uint Length, uint Error)> operation,
        string name,
        CancellationToken cancellationToken)
    {
        ArgumentNullException.ThrowIfNull(name);
        var response = await Rpc
            .CallAsync(operation, (Handle, name, ServiceControl.MaxNameLength), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(operation.Name, response.Error);
        return response.Name;
    }
}

/// <summary>A service: see <see cref="ServiceManager.OpenServiceAsync"/>.</summary>
public sealed class RemoteService : ServiceObject
{
    internal RemoteService(RpcClient rpc, ContextHandle handle)
        : base(rpc, handle)
    {
    }

    /// <summary>For the errors.</summary>
    internal string Name { get; init; } = "";

    /// <summary>The status. It takes <see cref="ServiceAccess.QueryStatus"/>.</summary>
    public async Task<ServiceStatus> GetStatusAsync(CancellationToken cancellationToken = default)
    {
        var (status, error) = await Rpc.CallAsync(ServiceControl.QueryServiceStatus, Handle, cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.QueryServiceStatus.Name, error);
        return status;
    }

    /// <summary>The status and the process. It takes <see cref="ServiceAccess.QueryStatus"/>.</summary>
    public async Task<ServiceProcessStatus> GetProcessStatusAsync(CancellationToken cancellationToken = default)
    {
        var (buffer, _, error) = await Rpc
            .CallAsync(
                ServiceControl.QueryServiceStatusEx,
                (Handle, (ushort)0, (uint)ServiceProcessStatus.Size),
                cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.QueryServiceStatusEx.Name, error);
        return ServiceProcessStatus.Decode(buffer);
    }

    /// <summary>The configuration. It takes <see cref="ServiceAccess.QueryConfiguration"/>.</summary>
    public async Task<ServiceConfiguration> GetConfigurationAsync(CancellationToken cancellationToken = default)
    {
        var (configuration, _, error) = await Rpc
            .CallAsync(
                ServiceControl.QueryServiceConfig, (Handle, ServiceControl.MaxConfigurationBuffer), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.QueryServiceConfig.Name, error);
        return configuration;
    }

    /// <summary>
    /// The buffer of <c>RQueryServiceConfig2W</c> at a level (MS-SCMR 3.1.4.37). It takes
    /// <see cref="ServiceAccess.QueryConfiguration"/>.
    /// </summary>
    public Task<byte[]> GetConfigurationAsync(
        ServiceConfigurationLevel level, CancellationToken cancellationToken = default) =>
        ReadBufferAsync(
            ServiceControl.QueryServiceConfig2,
            size => (Handle, (uint)level, size),
            ServiceControl.MaxConfigurationBuffer,
            cancellationToken);

    /// <summary>
    /// The description; null if there is none. It takes <see cref="ServiceAccess.QueryConfiguration"/>.
    /// </summary>
    public async Task<string?> GetDescriptionAsync(CancellationToken cancellationToken = default) => DecodeDescription(
        await GetConfigurationAsync(ServiceConfigurationLevel.Description, cancellationToken).ConfigureAwait(false));

    /// <summary>
    /// Whether the service, when it is automatic, starts after the others. It takes
    /// <see cref="ServiceAccess.QueryConfiguration"/>.
    /// </summary>
    public async Task<bool> IsDelayedAutoStartAsync(CancellationToken cancellationToken = default) =>
        DecodeDelayedAutoStart(
            await GetConfigurationAsync(ServiceConfigurationLevel.DelayedAutoStart, cancellationToken)
                .ConfigureAwait(false));

    /// <summary>
    /// The services that depend on this one. It takes <see cref="ServiceAccess.EnumerateDependents"/>.
    /// </summary>
    public async Task<IReadOnlyList<ServiceEntry>> GetDependentServicesAsync(
        ServiceStateFilter states = ServiceStateFilter.All, CancellationToken cancellationToken = default)
    {
        var size = 4096u;
        for (var attempt = 1; ; attempt++)
        {
            var (buffer, needed, count, error) = await Rpc
                .CallAsync(ServiceControl.EnumDependentServices, (Handle, (uint)states, size), cancellationToken)
                .ConfigureAwait(false);
            if (CanGrow(
                error == ServiceError.MoreData, needed, ServiceControl.MaxEnumerationBuffer, attempt, ref size))
            {
                continue;
            }

            RpcException.ThrowIfFailed(ServiceControl.EnumDependentServices.Name, error);
            return ServiceEntry.DecodeAll(buffer, count);
        }
    }

    /// <summary>
    /// Starts the service, which may still be starting after that. It takes <see cref="ServiceAccess.Start"/>.
    /// </summary>
    public async Task StartAsync(
        IReadOnlyCollection<string>? arguments = null, CancellationToken cancellationToken = default)
    {
        string[]? values = arguments is { Count: > 0 } ? [.. arguments] : null;
        var error = await Rpc
            .CallAsync(ServiceControl.StartService, (Handle, (uint)(values?.Length ?? 0), values), cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.StartService.Name, error);
    }

    /// <summary>
    /// Sends a control, which takes <see cref="ServiceAccess.Stop"/>, <see cref="ServiceAccess.PauseContinue"/> or
    /// <see cref="ServiceAccess.Interrogate"/>; returns the status, whose change may still be pending.
    /// </summary>
    public async Task<ServiceStatus> ControlAsync(
        ServiceControlCode control, CancellationToken cancellationToken = default)
    {
        var (status, error) = await Rpc
            .CallAsync(ServiceControl.ControlService, (Handle, (uint)control), cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.ControlService.Name, error);
        return status;
    }

    /// <summary>
    /// Waits until the service is in a state, such as after <see cref="StartAsync"/> or <see cref="ControlAsync"/>,
    /// which return before that. It takes <see cref="ServiceAccess.QueryStatus"/>.
    /// </summary>
    /// <param name="state">The state.</param>
    /// <param name="timeout">For how long.</param>
    /// <param name="cancellationToken">Cancels the wait.</param>
    /// <exception cref="TimeoutException">The time is over. The message tells the last state.</exception>
    /// <exception cref="ServiceStoppedException">
    /// The service stopped, after it was seen in another state, while it was waited for to run.
    /// </exception>
    public Task<ServiceStatus> WaitForStateAsync(
        ServiceState state, TimeSpan timeout, CancellationToken cancellationToken = default) =>
        ServiceTransition.RunAsync(timeout, Clock, t => t.WaitAsync(this, state), cancellationToken);

    /// <summary>
    /// Changes the configuration (<c>RChangeServiceConfigW</c>, MS-SCMR 3.1.4.11). It takes
    /// <see cref="ServiceAccess.ChangeConfiguration"/>. A service that runs keeps its old configuration until it
    /// restarts, but for its display name.
    /// </summary>
    /// <remarks>
    /// Over TCP the password travels in clear text inside the call, so only the protection of the connection hides it: it
    /// takes <see cref="AuthLevel.PacketPrivacy"/>. Over a named pipe it is encrypted with the session key of SMB, but with
    /// DES, and Windows refuses the authentication of RPC there: the SMB session has to be encrypted, which its
    /// client asks for (<c>EncryptionMode.Required</c>). Windows does not check the password,
    /// and does not give the account the right to log on as a service: <c>SecurityPolicy</c> can.
    /// </remarks>
    /// <exception cref="InvalidOperationException">
    /// There is a password, and the connection has neither <see cref="AuthLevel.PacketPrivacy"/> nor an encrypted SMB
    /// session, or is a named pipe without a session key. Nothing is sent.
    /// </exception>
    public async Task ChangeConfigurationAsync(
        ServiceConfigurationChange change, CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(change);
        var password = EncodePassword(change.Password);
        try
        {
            var request = new ChangeServiceConfigRequest
            {
                Service = Handle,
                ServiceType = (uint?)change.ServiceType ?? ChangeServiceConfigRequest.NoChange,
                StartType = (uint?)change.StartType ?? ChangeServiceConfigRequest.NoChange,
                ErrorControl = (uint?)change.ErrorControl ?? ChangeServiceConfigRequest.NoChange,
                BinaryPath = change.BinaryPath,
                AccountName = change.AccountName,
                Password = password,
                DisplayName = change.DisplayName,
            };
            var (_, error) = await Rpc.CallAsync(ServiceControl.ChangeServiceConfig, request, cancellationToken)
                .ConfigureAwait(false);
            RpcException.ThrowIfFailed(ServiceControl.ChangeServiceConfig.Name, error);
        }
        finally
        {
            CryptographicOperations.ZeroMemory(password);
        }
    }

    /// <summary>
    /// Changes the description, or removes it if it is null or empty. It takes
    /// <see cref="ServiceAccess.ChangeConfiguration"/>.
    /// </summary>
    public Task SetDescriptionAsync(string? description, CancellationToken cancellationToken = default) =>
        ChangeConfigurationAsync(
            new ServiceConfigInfo.Description(new ServiceConfigInfo.DescriptionValue { Text = description ?? "" }),
            cancellationToken);

    /// <summary>
    /// Whether the service, when it is automatic, starts after the others. It takes
    /// <see cref="ServiceAccess.ChangeConfiguration"/>.
    /// </summary>
    public Task SetDelayedAutoStartAsync(bool isDelayed, CancellationToken cancellationToken = default) =>
        ChangeConfigurationAsync(
            new ServiceConfigInfo.DelayedAutoStart(
                new ServiceConfigInfo.DelayedAutoStartValue { IsDelayed = isDelayed }),
            cancellationToken);

    /// <summary>
    /// Deletes the service, which goes once it is stopped and every handle to it is closed. It takes
    /// <see cref="ServiceAccess.Delete"/>.
    /// </summary>
    public async Task DeleteAsync(CancellationToken cancellationToken = default)
    {
        var error = await Rpc.CallAsync(ServiceControl.DeleteService, Handle, cancellationToken).ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.DeleteService.Name, error);
    }

    /// <summary>
    /// The description in a buffer: a <c>SERVICE_DESCRIPTION_WOW64</c>, which is the offset of the string, or 0.
    /// </summary>
    internal static string? DecodeDescription(ReadOnlySpan<byte> buffer)
    {
        var offset = ReadUInt32(buffer);
        return offset == 0 ? null : BufferText.Read(buffer, offset);
    }

    internal static bool DecodeDelayedAutoStart(ReadOnlySpan<byte> buffer) => ReadUInt32(buffer) != 0;

    private static uint ReadUInt32(ReadOnlySpan<byte> buffer) =>
        BinaryPrimitives.TryReadUInt32LittleEndian(buffer, out var value)
            ? value
            : throw new WireFormatException($"a service configuration of {buffer.Length} bytes");

    private async Task ChangeConfigurationAsync(ServiceConfigInfo info, CancellationToken cancellationToken)
    {
        var error = await Rpc
            .CallAsync(
                ServiceControl.ChangeServiceConfig2,
                (Handle, new ServiceConfigInfo.LeveledInfo(info)),
                cancellationToken)
            .ConfigureAwait(false);
        RpcException.ThrowIfFailed(ServiceControl.ChangeServiceConfig2.Name, error);
    }
}
