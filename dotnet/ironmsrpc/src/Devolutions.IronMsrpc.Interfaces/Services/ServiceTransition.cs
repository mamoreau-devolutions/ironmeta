using Devolutions.IronMeta.Core;
using Devolutions.IronMsrpc.Connector;

namespace Devolutions.IronMsrpc.Interfaces.Services;

/// <summary>
/// A service stopped while it was waited for to run. <see cref="RpcException.Status"/> is its exit code, which may be
/// 0: its own one (<see cref="ServiceStatus.ServiceSpecificExitCode"/>) if it has one, or else a Win32 error.
/// </summary>
public sealed class ServiceStoppedException : RpcException
{
    /// <summary><c>ERROR_SERVICE_SPECIFIC_ERROR</c>: the service has an exit code of its own.</summary>
    private const uint ServiceSpecific = 1066;

    public ServiceStoppedException(string serviceName, ServiceStatus serviceStatus)
        : base(RpcError.Status, Describe(serviceName, serviceStatus), ExitCode(serviceStatus))
    {
        ServiceName = serviceName;
        ServiceStatus = serviceStatus;
    }

    public string ServiceName { get; }

    public ServiceStatus ServiceStatus { get; }

    private static uint ExitCode(ServiceStatus status)
    {
        ArgumentNullException.ThrowIfNull(status);
        return status.Win32ExitCode == ServiceSpecific ? status.ServiceSpecificExitCode : status.Win32ExitCode;
    }

    private static string Describe(string serviceName, ServiceStatus status) =>
        $"the service {serviceName} stopped instead of running, with the "
        + (status.Win32ExitCode == ServiceSpecific ? "exit code of its own " : "exit code ") + ExitCode(status);
}

/// <summary>
/// Services that stop and start, within one time limit. The calls that change a state return before it has changed, so
/// that the status is polled.
/// </summary>
internal sealed class ServiceTransition
{
    internal const ServiceAccess Access = ServiceAccess.QueryStatus | ServiceAccess.Start | ServiceAccess.Stop;

    /// <summary>What is left of a failed restart must not hold the caller for longer than this.</summary>
    private static readonly TimeSpan RecoveryTimeout = TimeSpan.FromSeconds(30);

    /// <summary><c>SERVICE_ACCEPT_STOP</c> of <see cref="ServiceStatus.ControlsAccepted"/>.</summary>
    private const uint AcceptStop = 1;

    private static readonly TimeSpan RecoveryPause = TimeSpan.FromMilliseconds(250);
    private static readonly TimeSpan ShortestPause = TimeSpan.FromMilliseconds(50);
    private static readonly TimeSpan LongestPause = TimeSpan.FromSeconds(1);

    private readonly TimeProvider _clock;
    private readonly CancellationToken _cancellationToken;
    private string _step = "the first call";

    private ServiceTransition(TimeProvider clock, CancellationToken cancellationToken) =>
        (_clock, _cancellationToken) = (clock, cancellationToken);

    /// <summary>Runs something with a time limit, whose error tells what was waited for.</summary>
    /// <exception cref="TimeoutException">The time is over.</exception>
    public static async Task<T> RunAsync<T>(
        TimeSpan timeout,
        TimeProvider clock,
        Func<ServiceTransition, Task<T>> action,
        CancellationToken cancellationToken)
    {
        using var time = new CancellationTokenSource(timeout, clock);
        using var limit = CancellationTokenSource.CreateLinkedTokenSource(cancellationToken, time.Token);
        var transition = new ServiceTransition(clock, limit.Token);
        try
        {
            return await action(transition).ConfigureAwait(false);
        }
        catch (OperationCanceledException e) when (!cancellationToken.IsCancellationRequested)
        {
            throw new TimeoutException($"the time of {timeout} was over while waiting for {transition._step}", e);
        }
    }

    /// <summary>
    /// Stops the services that depend on a service, then the service. Returns the dependents to start again, in that
    /// order.
    /// </summary>
    public async Task<IReadOnlyList<string>> StopAsync(ServiceManager manager, string serviceName)
    {
        var services = new OpenServices(manager, _cancellationToken);
        await using var closing = services.ConfigureAwait(false);
        var service = await OpenTargetAsync(services, serviceName).ConfigureAwait(false);
        var stopped = new Stack<RemoteService>();
        try
        {
            await StopAsync(services, service, stopped).ConfigureAwait(false);
        }
        catch (Exception)
        {
            await RecoverAsync(stopped, _clock).ConfigureAwait(false);
            throw;
        }

        // The last that stopped is the first to start; the service itself is not among the dependents.
        return [.. stopped.Where(s => s != service).Select(s => s.Name)];
    }

    /// <summary>Stops a service and those that depend on it, and starts them again.</summary>
    public async Task<bool> RestartAsync(ServiceManager manager, string serviceName)
    {
        var services = new OpenServices(manager, _cancellationToken);
        await using var closing = services.ConfigureAwait(false);
        var service = await OpenTargetAsync(services, serviceName).ConfigureAwait(false);
        var stopped = new Stack<RemoteService>();
        try
        {
            await StopAsync(services, service, stopped).ConfigureAwait(false);
            if (!stopped.TryPeek(out var last) || last != service)
            {
                // It was stopped already, or stopping: it starts all the same.
                stopped.Push(service);
            }

            // One that does not start is not tried again.
            while (stopped.TryPop(out var next))
            {
                await StartAsync(next).ConfigureAwait(false);
            }

            return true;
        }
        catch (Exception)
        {
            await RecoverAsync(stopped, _clock).ConfigureAwait(false);
            throw;
        }
    }

    /// <summary>
    /// Waits for a state. A service that stops while it is waited for to run fails: at once if it has just been
    /// started, or else once it was seen in another state.
    /// </summary>
    public async Task<ServiceStatus> WaitAsync(RemoteService service, ServiceState state, bool isStarted = false)
    {
        var pace = new Pace();
        _step = $"the service {service.Name} to be {state}";
        while (true)
        {
            var status = await service.GetStatusAsync(_cancellationToken).ConfigureAwait(false);
            _step = $"the service {service.Name} to be {state}, which is {status.State}";
            if (status.State == state)
            {
                return status;
            }

            if (state == ServiceState.Running && status.State == ServiceState.Stopped && isStarted)
            {
                throw new ServiceStoppedException(service.Name, status);
            }

            isStarted |= status.State != ServiceState.Stopped;
            await Task.Delay(pace.Next(status), _clock, _cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Whether it runs, or is about to: not if somebody stops it already.</summary>
    private static bool IsRunning(ServiceStatus status) =>
        status.State is not (ServiceState.Stopped or ServiceState.StopPending);

    /// <summary>
    /// Starts again what had stopped, as well as that goes. The error to report is the one that led here.
    /// </summary>
    private static async Task RecoverAsync(Stack<RemoteService> stopped, TimeProvider clock)
    {
        using var limit = new CancellationTokenSource(RecoveryTimeout, clock);
        var transition = new ServiceTransition(clock, limit.Token);
        try
        {
            // One that did not stop in time may still do so. It must not hold up those that it does not concern.
            IReadOnlyList<RemoteService> left = [.. stopped];
            while (true)
            {
                var (isStopping, later) = (false, new List<RemoteService>());
                foreach (var service in left)
                {
                    var state = await transition.TryStartAsync(service).ConfigureAwait(false);
                    isStopping |= state == ServiceState.StopPending;
                    if (isStopping && state != ServiceState.Running)
                    {
                        later.Add(service);
                    }
                }

                if (!isStopping)
                {
                    return;
                }

                left = later;
                await Task.Delay(RecoveryPause, clock, limit.Token).ConfigureAwait(false);
            }
        }
        catch (OperationCanceledException)
        {
            // No more time.
        }
    }

    /// <summary>Starts a service if it is stopped. Returns its state, or null after a failure.</summary>
    private async Task<ServiceState?> TryStartAsync(RemoteService service)
    {
        try
        {
            var status = await service.GetStatusAsync(_cancellationToken).ConfigureAwait(false);
            if (status.State == ServiceState.Stopped)
            {
                await StartAsync(service).ConfigureAwait(false);
            }

            return status.State == ServiceState.StopPending ? status.State : ServiceState.Running;
        }
        catch (Exception e) when (e is RpcException or WireFormatException)
        {
            // The next one may start.
            return null;
        }
    }

    private async Task<RemoteService> OpenTargetAsync(OpenServices services, string serviceName)
    {
        _step = $"the service {serviceName} to open";
        return await services.OpenAsync(serviceName, Access | ServiceAccess.EnumerateDependents).ConfigureAwait(false);
    }

    /// <summary>
    /// Stops a service after those that depend on it. Those that run are added to <paramref name="stopped"/> before
    /// they are told to stop.
    /// </summary>
    private async Task StopAsync(OpenServices services, RemoteService service, Stack<RemoteService> stopped)
    {
        var status = await service.GetStatusAsync(_cancellationToken).ConfigureAwait(false);
        if (status.State == ServiceState.Stopped)
        {
            return;
        }

        _step = $"the services that depend on {service.Name}";
        var entries = await service.GetDependentServicesAsync(ServiceStateFilter.Active, _cancellationToken)
            .ConfigureAwait(false);

        // All are opened first: one that cannot be stopped fails before another one is.
        var dependents = new List<(RemoteService Service, bool IsRunning)>();
        foreach (var entry in entries)
        {
            _step = $"the service {entry.ServiceName} to open";
            var dependent = await services.OpenAsync(entry.ServiceName, Access).ConfigureAwait(false);
            dependents.Add((dependent, IsRunning(entry.Status)));
        }

        // The server lists them in the opposite of the order in which they start.
        foreach (var (dependent, isRunning) in dependents.Append((service, IsRunning(status))))
        {
            if (isRunning)
            {
                stopped.Push(dependent);
            }

            await StopAsync(dependent).ConfigureAwait(false);
        }
    }

    /// <summary>Stops one service, and waits until it is.</summary>
    private async Task StopAsync(RemoteService service)
    {
        var pace = new Pace();
        var isAsked = false;
        while (true)
        {
            _step = $"the service {service.Name} to stop";
            var status = await service.GetStatusAsync(_cancellationToken).ConfigureAwait(false);
            _step = $"the service {service.Name} to stop, which is {status.State}";
            if (status.State == ServiceState.Stopped)
            {
                return;
            }

            // It takes no control while it starts, pauses or continues.
            if (!isAsked && status.State is ServiceState.Running or ServiceState.Paused)
            {
                isAsked = await AskToStopAsync(service).ConfigureAwait(false);
            }

            await Task.Delay(pace.Next(status), _clock, _cancellationToken).ConfigureAwait(false);
        }
    }

    /// <summary>Returns false if the service cannot be told now, or stopped on its own meanwhile.</summary>
    private async Task<bool> AskToStopAsync(RemoteService service)
    {
        try
        {
            await service.ControlAsync(ServiceControlCode.Stop, _cancellationToken).ConfigureAwait(false);
            return true;
        }
        catch (RpcException e) when (e is
        {
            Error: RpcError.Status,
            Status: ServiceError.ServiceNotActive or ServiceError.CannotAcceptControl,
        })
        {
            // It takes no control while it changes state, or it never takes this one.
            if (e.Status == ServiceError.CannotAcceptControl
                && await service.GetStatusAsync(_cancellationToken).ConfigureAwait(false) is
                {
                    State: ServiceState.Running,
                } status
                && (status.ControlsAccepted & AcceptStop) == 0)
            {
                throw;
            }

            return false;
        }
    }

    /// <summary>Starts one service, and waits until it runs.</summary>
    private async Task StartAsync(RemoteService service)
    {
        _step = $"the service {service.Name} to start";
        try
        {
            await service.StartAsync(null, _cancellationToken).ConfigureAwait(false);
        }
        catch (RpcException e) when (e is { Error: RpcError.Status, Status: ServiceError.ServiceAlreadyRunning })
        {
            // Somebody else started it, or a service that depends on it.
        }

        await WaitAsync(service, ServiceState.Running, isStarted: true).ConfigureAwait(false);
    }

    /// <summary>
    /// How long to wait before the next poll: a tenth of the hint of the service, then longer while it makes no
    /// progress.
    /// </summary>
    internal struct Pace
    {
        private TimeSpan _pause;
        private (ServiceState State, uint CheckPoint) _last;

        public TimeSpan Next(ServiceStatus status)
        {
            var current = (status.State, status.CheckPoint);
            var pause = _pause == TimeSpan.Zero || current != _last
                ? TimeSpan.FromMilliseconds(status.WaitHint / 10.0)
                : _pause * 2;
            _last = current;
            _pause = pause < ShortestPause ? ShortestPause : pause > LongestPause ? LongestPause : pause;
            return _pause;
        }
    }

    /// <summary>The services opened for a transition, which are closed together.</summary>
    private sealed class OpenServices(ServiceManager manager, CancellationToken cancellationToken) : IAsyncDisposable
    {
        private readonly List<RemoteService> _services = [];

        public async Task<RemoteService> OpenAsync(string serviceName, ServiceAccess access)
        {
            var service = await manager.OpenServiceAsync(serviceName, access, cancellationToken).ConfigureAwait(false);
            _services.Add(service);
            return service;
        }

        public async ValueTask DisposeAsync() =>
            await Task.WhenAll(_services.Select(s => s.DisposeAsync().AsTask())).ConfigureAwait(false);
    }
}
