using Devolutions.IronMsrpc.Connector;
using Devolutions.IronMsrpc.Dcom;
using Devolutions.IronMsrpc.Pdu;
using Devolutions.IronMsrpc.Server;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.Server;

/// <summary><c>IWbemServices</c> and <c>IWbemRefreshingServices</c> of a namespace.</summary>
/// <param name="context">The server.</param>
/// <param name="ns">The namespace, normalized.</param>
/// <param name="generation">That of the repository when the client opened the namespace.</param>
internal sealed class ServicesObject(DcomContext context, string ns, int generation) : WmiDcomObject
{
    private readonly Repository _repository = context.Repository;

    protected override ValueTask<byte[]> RespondAsync(
        Guid iid, ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        if (generation != context.Generation)
        {
            // A fault, whatever the response of the call holds.
            throw RpcException.Fault("the namespace", WbemStatus.InvalidNamespace.Value);
        }

        return iid == WmiId.IidWbemRefreshingServices
            ? new(new RefreshingServices(context, ns).Respond(opnum, stub) ?? throw OutOfRange(opnum))
            : ServeAsync(opnum, stub, cancellationToken);
    }

    private static bool IsSemisynchronous(int flags) => (flags & WbemFlags.ReturnImmediately) != 0;

    /// <summary>Runs an operation that may fail.</summary>
    private static Outcome Run(Func<Outcome> operation)
    {
        try
        {
            return operation();
        }
        catch (WbemFailure e)
        {
            return new Outcome.Failed(e.Status);
        }
    }

    private async ValueTask<byte[]> ServeAsync(
        ushort opnum, ReadOnlyMemory<byte> stub, CancellationToken cancellationToken)
    {
        switch (opnum)
        {
            case ServicesOpnum.OpenNamespace:
                return OpenNamespace(OpenNamespaceRequest.Decode(stub, out _));

            case ServicesOpnum.QueryObjectSink:
                _ = QueryObjectSinkRequest.Decode(stub, out _);
                return new InterfaceResponse(
                    context.Export(new EventSinkObject(context, ns), WmiId.IidWbemObjectSink), WbemStatus.NoError).Encode();

            case ServicesOpnum.GetObject:
                var get = GetObjectRequest.Decode(stub, out _);
                return Respond(Run(() => new Outcome.Object(GetObject(get.Path))), get.Flags, get.WantsObject, get.WantsCallResult);

            case ServicesOpnum.ExecMethod:
                var call = ExecMethodRequest.Decode(stub, out _);
                Outcome outcome;
                try
                {
                    outcome = new Outcome.Object(await ExecMethodAsync(call, cancellationToken).ConfigureAwait(false));
                }
                catch (WbemFailure e)
                {
                    outcome = new Outcome.Failed(e.Status);
                }

                return Respond(outcome, call.Flags, call.WantsObject, call.WantsCallResult);

            case ServicesOpnum.PutInstance:
                var instance = PutObjectRequest.Decode(stub, out _);
                return Respond(
                    Run(() => new Outcome.Path(PutInstance(instance))), instance.Flags, instance.WantsCallResult);

            case ServicesOpnum.PutClass:
                var definition = PutObjectRequest.Decode(stub, out _);
                return Respond(Run(() => PutClass(definition)), definition.Flags, definition.WantsCallResult);

            case ServicesOpnum.DeleteInstance or ServicesOpnum.DeleteClass:
                var delete = DeleteObjectRequest.Decode(stub, out _);
                return Respond(
                    Run(() => opnum == ServicesOpnum.DeleteInstance ? DeleteInstance(delete.Path) : DeleteClass(delete.Path)),
                    delete.Flags,
                    delete.WantsCallResult);

            case ServicesOpnum.CreateInstanceEnum:
                var instances = CreateEnumRequest.Decode(stub, out _);
                return Enumerate(() => Instances(instances.ClassName, instances.Flags), instances.Flags);

            case ServicesOpnum.CreateClassEnum:
                var classes = CreateEnumRequest.Decode(stub, out _);
                return Enumerate(() => Classes(classes.ClassName, classes.Flags), classes.Flags);

            case ServicesOpnum.ExecQuery or ServicesOpnum.ExecNotificationQuery:
                var query = ExecQueryRequest.Decode(stub, out _);
                return Enumerate(
                    () => !AsciiCase.Equals(query.Language, "WQL") ? throw new WbemFailure(WbemStatus.InvalidQueryType)
                        : opnum == ServicesOpnum.ExecQuery ? Query(query.Query, query.Flags)
                        : EventQuery(query.Query),
                    query.Flags);

            // The asynchronous operations have odd numbers, after those that they are the other form of.
            case >= ServicesOpnum.GetObjectAsync and <= ServicesOpnum.ExecMethodAsync:
                return Status(WbemStatus.NotSupported);

            case ServicesOpnum.CancelAsyncCall:
                // There is no such call.
                return Status(WbemStatus.InvalidParameter);

            default:
                throw OutOfRange(opnum);
        }
    }

    private byte[] OpenNamespace(OpenNamespaceRequest request)
    {
        var child = Repository.Normalize($"{ns}/{Repository.Normalize(request.Namespace)}");
        Outcome outcome = _repository.HasNamespace(child)
            ? new Outcome.Services(child)
            : new Outcome.Failed(WbemStatus.InvalidNamespace);
        if (IsSemisynchronous(request.Flags))
        {
            return new NamespaceResponse(null, CallResult(outcome, request.WantsCallResult), WbemStatus.NoError)
                .Encode(request.WantsServices, request.WantsCallResult);
        }

        var services = outcome is Outcome.Services && request.WantsServices ? context.ExportServices(child) : null;
        return new NamespaceResponse(services, null, outcome.Status)
            .Encode(request.WantsServices, request.WantsCallResult);
    }

    /// <summary>The object of a call that succeeded, or the call result that holds it.</summary>
    private byte[] Respond(Outcome outcome, int flags, bool wantsObject, bool wantsCallResult) =>
        (IsSemisynchronous(flags)
            ? new ObjectResponse(null, CallResult(outcome, wantsCallResult), WbemStatus.NoError)
            : new ObjectResponse((outcome as Outcome.Object)?.Value, null, outcome.Status))
        .Encode(wantsObject, wantsCallResult);

    private byte[] Respond(Outcome outcome, int flags, bool wantsCallResult) =>
        (IsSemisynchronous(flags)
            ? new CallResponse(CallResult(outcome, wantsCallResult), WbemStatus.NoError)
            : new CallResponse(null, outcome.Status))
        .Encode(wantsCallResult);

    private ObjRef? CallResult(Outcome outcome, bool isWanted) =>
        isWanted ? context.Export(new CallResultObject(context, outcome), WmiId.IidWbemCallResult) : null;

    private byte[] Enumerate(Func<ResultSource> operation, int flags)
    {
        ResultSource source;
        try
        {
            source = operation();
        }
        catch (WbemFailure e)
        {
            return new InterfaceResponse(null, e.Status).Encode();
        }

        var isForwardOnly = (flags & WbemFlags.ForwardOnly) != 0;
        return new InterfaceResponse(context.ExportEnumerator(source, isForwardOnly), WbemStatus.NoError).Encode();
    }

    /// <summary>The class or the instance at a path.</summary>
    private EncodingUnit GetObject(string path)
    {
        var objects = new WmiObjects(_repository, ns);
        if (WmiObjects.IsInstancePath(path))
        {
            return objects.Decorate(objects.Find(path));
        }

        var definition = objects.Class(WmiObjects.ClassOfPath(path)) ?? throw new WbemFailure(WbemStatus.NotFound);
        return objects.Decorate(ObjectBlock.Class(definition));
    }

    /// <summary>The instances of a class and, unless the flags say otherwise, of its subclasses.</summary>
    private ResultSource Instances(string className, int flags) =>
        Results(_repository.InstancesOf(ns, className, (flags & WbemFlags.Shallow) == 0));

    /// <summary>
    /// The subclasses of a class, all of them unless the flags say otherwise. Those of no class are all the classes, or those
    /// without a superclass.
    /// </summary>
    private ResultSource Classes(string superclass, int flags)
    {
        var objects = new WmiObjects(_repository, ns);
        if (superclass.Length > 0 && objects.Schema(superclass) is null)
        {
            throw new WbemFailure(WbemStatus.InvalidClass);
        }

        var isShallow = (flags & WbemFlags.Shallow) != 0;
        return new ObjectSource(
        [
            .. objects.Schemas().Where(IsSelected).Select(c => objects.Decorate(ObjectBlock.Class(objects.Class(c)))),
        ]);

        bool IsSelected(ClassSchema schema)
        {
            var chain = objects.Ancestors(schema);
            return superclass.Length == 0 ? !isShallow || chain.Count == 0
                : (isShallow ? chain.Take(1) : chain).Any(c => AsciiCase.Equals(c, superclass));
        }
    }

    /// <summary>
    /// <c>SELECT</c>, which also gives the instances of the subclasses, <c>ASSOCIATORS OF</c> and <c>REFERENCES OF</c>. The
    /// instances of <c>__NAMESPACE</c> are the namespaces right below this one.
    /// </summary>
    private ResultSource Query(string text, int flags)
    {
        if (AssociationQuery.Is(text))
        {
            var association = AssociationQuery.Parse(text) ?? throw new WbemFailure(WbemStatus.InvalidQuery);
            CheckClass(association.Class);
            return Results(association.Evaluate(_repository, ns));
        }

        var query = Wql.Parse(text) ?? throw new WbemFailure(WbemStatus.InvalidQuery);
        CheckClass(query.Class);
        var instances = _repository.InstancesOf(ns, query.Class, deep: true);
        return Results(instances.Where(query.Selects), query.Properties, (flags & WbemFlags.EnsureLocatable) != 0);
    }

    private void CheckClass(string className)
    {
        if (!_repository.HasClass(ns, className))
        {
            throw new WbemFailure(WbemStatus.InvalidClass);
        }
    }

    private ResultSource EventQuery(string text) => new EventSource(
        _repository, ns, Wql.Parse(text) ?? throw new WbemFailure(WbemStatus.InvalidQuery), _repository.EventCursor());

    private ObjectSource Results(
        IEnumerable<Instance> instances, IReadOnlyList<string>? selected = null, bool isLocatable = false)
    {
        var objects = new WmiObjects(_repository, ns);
        return new ObjectSource([.. instances.Select(i => objects.Decorate(i, Properties(i)))]);

        IReadOnlyList<string>? Properties(Instance instance) =>
            selected is null || !isLocatable ? selected : [.. selected, .. _repository.Keys(ns, instance.ClassName ?? "")];
    }

    /// <summary>Calls a method; gives its output parameters, null when it has none.</summary>
    private async Task<EncodingUnit?> ExecMethodAsync(ExecMethodRequest request, CancellationToken cancellationToken)
    {
        var objects = new WmiObjects(_repository, ns);
        var (className, _) = objects.ParsePath(request.Path);
        var handler = _repository.Method(ns, className, request.Method)
            ?? throw new WbemFailure(WbemStatus.InvalidMethod);
        var target = WmiObjects.IsInstancePath(request.Path) ? objects.Find(request.Path) : null;
        var input = request.Input is null ? new Instance() : objects.FromClient(request.Input);
        (string, string)[] values = [.. request.Context?.Properties.Select(p => (p.Name, p.Value.ToText())) ?? []];
        IReadOnlyList<(string Name, Value Value)> output;
        try
        {
            output = await handler(new WmiMethodCall(target, input, values), cancellationToken).ConfigureAwait(false);
        }
        catch (WsManFaultException e)
        {
            throw new WbemFailure(e.Fault.WsManCode is { } code and not 0 ? new WbemStatus(code) : WbemStatus.Failed);
        }

        var parameters = objects.OutputParameters(objects.Schema(className)?.Method(request.Method), output);
        return parameters is null ? null : objects.Decorate(ObjectBlock.Instance(parameters));
    }

    /// <summary>Creates or updates an instance, and gives its path; empty when it has no key.</summary>
    private string PutInstance(PutObjectRequest request)
    {
        var objects = new WmiObjects(_repository, ns);
        var instance = objects.FromClient(request.Object);
        var className = instance.ClassName is { Length: > 0 } name
            ? name
            : throw new WbemFailure(WbemStatus.InvalidParameter);
        var keys = _repository.Keys(ns, className);
        (string, string)[] selectors =
        [
            .. instance.Properties
                .Where(p => keys.Count == 0 || keys.Any(k => AsciiCase.Equals(k, p.Name)))
                .Select(p => (p.Name, Text: Repository.KeyText(p.Value)!))
                .Where(p => p.Text is not null),
        ];
        var isCreateOnly = (request.Flags & WbemFlags.CreateOnly) != 0;
        var isUpdateOnly = (request.Flags & WbemFlags.UpdateOnly) != 0;
        try
        {
            if (!isCreateOnly
                && selectors.Length > 0
                && _repository.Update(ns, className, selectors, instance.Properties) is { } updated)
            {
                return PathOf(updated);
            }
        }
        catch (WsManFaultException)
        {
            // Its properties are those of several instances.
            throw new WbemFailure(WbemStatus.InvalidParameter);
        }

        if (isUpdateOnly)
        {
            throw new WbemFailure(WbemStatus.NotFound);
        }

        return _repository.Create(ns, instance) is null
            ? throw new WbemFailure(WbemStatus.AlreadyExists)
            : PathOf(instance);

        string PathOf(Instance written)
        {
            try
            {
                return objects.PathOf(written);
            }
            catch (WbemFailure)
            {
                return "";
            }
        }
    }

    private Outcome.Done DeleteInstance(string path)
    {
        var (className, selectors) = new WmiObjects(_repository, ns).ParsePath(path);
        if (!WmiObjects.IsInstancePath(path))
        {
            // Every instance of the class would match.
            throw new WbemFailure(WbemStatus.InvalidObjectPath);
        }

        try
        {
            return _repository.Remove(ns, className, selectors)
                ? new Outcome.Done()
                : throw new WbemFailure(WbemStatus.NotFound);
        }
        catch (WsManFaultException)
        {
            throw new WbemFailure(WbemStatus.InvalidObjectPath);
        }
    }

    /// <summary>Stores a class as CIM-XML.</summary>
    private Outcome.Done PutClass(PutObjectRequest request)
    {
        if (request.Object?.Object.AsClass() is not { } definition)
        {
            throw new WbemFailure(WbemStatus.InvalidParameter);
        }

        if (definition.Name is not { Length: > 0 } className)
        {
            throw new WbemFailure(WbemStatus.InvalidClass);
        }

        var exists = _repository.Class(ns, className) is not null;
        if (exists && (request.Flags & WbemFlags.CreateOnly) != 0)
        {
            throw new WbemFailure(WbemStatus.AlreadyExists);
        }

        if (!exists && (request.Flags & WbemFlags.UpdateOnly) != 0)
        {
            throw new WbemFailure(WbemStatus.NotFound);
        }

        try
        {
            _repository.AddClass(ns, WmiObjects.ToCimXml(definition));
            return new Outcome.Done();
        }
        catch (WsManException)
        {
            throw new WbemFailure(WbemStatus.InvalidClass);
        }
    }

    /// <summary>Deletes a class, its subclasses and their instances.</summary>
    private Outcome.Done DeleteClass(string className) => _repository.RemoveClass(ns, className)
        ? new Outcome.Done()
        : throw new WbemFailure(WbemStatus.NotFound);
}
