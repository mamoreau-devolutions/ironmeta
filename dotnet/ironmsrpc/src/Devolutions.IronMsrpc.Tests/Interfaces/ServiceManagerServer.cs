using System.Buffers.Binary;
using System.Text;
using Devolutions.IronMsrpc.Interfaces.Services;
using Devolutions.IronMsrpc.Ndr;
using Devolutions.IronMsrpc.Server;

namespace Devolutions.IronMsrpc.Tests.Interfaces;

/// <summary>A service control manager in memory, whose services take a few polls to change their state.</summary>
internal sealed class ServiceManagerServer
{
    private int _nextHandle = 1;

    public ServiceManagerServer(params FakeService[] services)
    {
        // In the order in which they start.
        Services = services.ToDictionary(s => s.Name, StringComparer.OrdinalIgnoreCase);
        Rpc = new RpcService(ServiceControl.Interface)
            .Serve(ServiceControl.OpenManager, (_, _) => (NewHandle(null), 0u))
            .Serve(ServiceControl.CloseServiceHandle, (_, h) => (default, Handles.Remove(h.Uuid) ? 0u : 6u))
            .Serve(ServiceControl.OpenService, (_, r) =>
                !Services.TryGetValue(r.ServiceName, out var s) ? (default, ServiceError.ServiceDoesNotExist)
                : s.CannotBeOpened ? (default, ServiceError.AccessDenied)
                : (NewHandle(s), 0u))
            .Serve(ServiceControl.QueryServiceStatus, (_, h) => (Handles[h.Uuid]!.Poll(), 0u))
            .Serve(ServiceControl.EnumDependentServices, (_, r) =>
                EnumDependents(Handles[r.Service.Uuid]!, r.BufferSize))
            .Serve(ServiceControl.StartService, (_, r) => Start(Handles[r.Service.Uuid]!))
            .Serve(ServiceControl.ControlService, (_, r) =>
            {
                Assert.Equal((uint)ServiceControlCode.Stop, r.Control);
                var service = Handles[r.Service.Uuid]!;
                var error = Stop(service);
                return (service.Status, error);
            });
    }

    public RpcService Rpc { get; }

    public Dictionary<string, FakeService> Services { get; }

    public Dictionary<Guid, FakeService?> Handles { get; } = [];

    /// <summary>The services stopped and started.</summary>
    public List<string> Log { get; } = [];

    private static bool IsActive(FakeService service) => service.Status.State != ServiceState.Stopped;

    private ContextHandle NewHandle(FakeService? service)
    {
        var handle = new ContextHandle(0, new Guid(_nextHandle++, 0, 0, new byte[8]));
        Handles.Add(handle.Uuid, service);
        return handle;
    }

    /// <summary>All that depend on it, also through others, the last to start first.</summary>
    private IEnumerable<FakeService> Dependents(FakeService service) =>
        Services.Values.Reverse().Where(s => DependsOn(s, service));

    private bool DependsOn(FakeService a, FakeService b) =>
        a.DependsOn.Any(name => name == b.Name || DependsOn(Services[name], b));

    private uint Stop(FakeService service)
    {
        service.Stopping?.Invoke(service);
        if (service.Status.State == ServiceState.Stopped)
        {
            return ServiceError.ServiceNotActive;
        }

        if (service.CannotBeStopped)
        {
            return ServiceError.AccessDenied;
        }

        if (service.Status.State != ServiceState.Running || service.TakesNoStop || service.BusyControls-- > 0)
        {
            return ServiceError.CannotAcceptControl;
        }

        if (Dependents(service).Any(IsActive))
        {
            return ServiceError.DependentServicesRunning;
        }

        Log.Add($"stop {service.Name}");
        service.Change(ServiceState.StopPending, ServiceState.Stopped);
        return 0;
    }

    private uint Start(FakeService service)
    {
        service.Starting?.Invoke(service);
        if (IsActive(service))
        {
            return ServiceError.ServiceAlreadyRunning;
        }

        // ERROR_SERVICE_DEPENDENCY_FAIL. Windows would start them.
        if (service.DependsOn.Any(name => Services[name].Status.State != ServiceState.Running))
        {
            return 1068;
        }

        Log.Add($"start {service.Name}");
        service.Change(
            ServiceState.StartPending, service.FailsToRun ? ServiceState.Stopped : ServiceState.Running);
        return 0;
    }

    private (byte[] Buffer, uint Needed, uint Count, uint Error) EnumDependents(FakeService service, uint size)
    {
        var dependents = Dependents(service).Where(IsActive).ToList();
        var buffer = new byte[size];
        var (position, text) = (0, dependents.Count * 36);
        foreach (var dependent in dependents)
        {
            var name = Encoding.Unicode.GetBytes(dependent.Name + "\0");
            var status = dependent.Status;
            name.CopyTo(buffer, text);
            foreach (var value in (uint[])[
                (uint)text, (uint)text, (uint)status.ServiceType, (uint)status.State, status.ControlsAccepted,
                status.Win32ExitCode, status.ServiceSpecificExitCode, status.CheckPoint, status.WaitHint])
            {
                BinaryPrimitives.WriteUInt32LittleEndian(buffer.AsSpan(position), value);
                position += 4;
            }

            text += name.Length;
        }

        return (buffer, 0, (uint)dependents.Count, 0);
    }

    public sealed class FakeService(string name, params string[] dependsOn)
    {
        private ServiceState _next;
        private int _polls;

        public string Name => name;

        public string[] DependsOn => dependsOn;

        public ServiceStatus Status
        {
            // SERVICE_ACCEPT_STOP, which a service has only while it runs.
            get => field with { ControlsAccepted = field.State == ServiceState.Running && !TakesNoStop ? 1u : 0 };
            private set;
        } = new() { State = ServiceState.Running };

        /// <summary>How many polls see a change that goes on.</summary>
        public int Polls { get; set; } = 2;

        /// <summary>Whether it stays in the state in which it changes.</summary>
        public bool IsStuck { get; set; }

        /// <summary>How many controls it does not take yet.</summary>
        public int BusyControls { get; set; }

        public bool CannotBeOpened { get; init; }

        public bool CannotBeStopped { get; init; }

        /// <summary>Whether it runs without ever taking a stop, and says so.</summary>
        public bool TakesNoStop { get; init; }

        /// <summary>Whether it stops again right after its start.</summary>
        public bool FailsToRun { get; set; }

        /// <summary>Called when it is told to stop or to start: something may happen just before.</summary>
        public Action<FakeService>? Stopping { get; set; }

        public Action<FakeService>? Starting { get; set; }

        public FakeService Set(ServiceState state)
        {
            Status = new ServiceStatus { State = state };
            return this;
        }

        public FakeService Change(ServiceState now, ServiceState next)
        {
            Set(now);
            (_next, _polls) = (next, Polls);
            return this;
        }

        public ServiceStatus Poll()
        {
            if (Status.State is ServiceState.StartPending or ServiceState.StopPending && !IsStuck)
            {
                if (_polls-- == 0)
                {
                    Set(_next);
                    if (_next == ServiceState.Stopped && FailsToRun)
                    {
                        Status = Status with { Win32ExitCode = 1066, ServiceSpecificExitCode = 42 };
                    }
                }
                else
                {
                    Status = Status with { CheckPoint = Status.CheckPoint + 1, WaitHint = 100 };
                }
            }

            return Status;
        }
    }
}
