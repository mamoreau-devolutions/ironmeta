using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi;

/// <summary>Calls on objects named by a path, with the same values as <see cref="WmiClient"/> gives and takes.</summary>
public sealed partial class WinRmClient
{
    /// <summary>The object at a path, as <see cref="WmiClient.GetRowAsync"/> gives it too.</summary>
    /// <exception cref="ArgumentException">The path is not valid, or of another namespace.</exception>
    public async Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken = default)
    {
        var target = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var request = Request.Get(Uri(target.Class), target.Keys);
        var instance = WmiResponse.Instance(await SendToAsync(target, request, cancellationToken).ConfigureAwait(false));
        var schema = await GetClassAsync(instance.ClassName ?? target.Class, cancellationToken).ConfigureAwait(false);
        return await RowOfAsync(schema, instance, null, PathOf(target, schema.Name), cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.InvokeRowAsync"/>
    public async Task<WmiRow> InvokeRowAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        var target = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var schema = await GetClassAsync(target.Class, cancellationToken).ConfigureAwait(false);
        var signature = schema.Method(method)
            ?? throw new ArgumentException($"{target.Class} has no method {method}", nameof(method));
        var inputs = Values(signature.Name, signature.Parameters.Where(p => p.Input), arguments ?? []);
        var request = WmiRequest.Invoke(Uri(target.Class), target.Keys, signature.Name, inputs);
        var output = WmiResponse.MethodOutput(await SendToAsync(target, request, cancellationToken).ConfigureAwait(false));
        var outputs = signature.Parameters.Where(p => p.Output).ToList();
        if (signature.ReturnType is { } type)
        {
            outputs.Add(new() { Name = "ReturnValue", Type = type });
        }

        // The class that WMI gives the parameters of a method.
        var parameters = new ClassSchema { Name = "__PARAMETERS", Properties = outputs };
        return await RowOfAsync(parameters, output, null, null, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.NewObjectAsync"/>
    public async Task<CimValue> NewObjectAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var schema = await GetClassAsync(Home.Within(className), cancellationToken).ConfigureAwait(false);
        var part = new ClassPart { Name = schema.Name };
        foreach (var (order, property) in schema.Properties.Select((property, order) => (order, property)))
        {
            var type = property.Embedded ? property.Type with { Base = CimBaseType.Object } : property.Type;
            part.Properties.Add(new(property.Name, type, (ushort)order, 0));
        }

        part.SortProperties();
        var instance = InstanceType.OfClass(part);
        WmiClient.Set(instance, properties, Home);
        return new CimValue.Object(ObjectBlock.Instance(instance));
    }

    /// <inheritdoc cref="WmiClient.CreateRowAsync"/>
    public async Task<string> CreateRowAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var schema = await GetClassAsync(Home.Within(className), cancellationToken).ConfigureAwait(false);
        var values = Values(schema.Name, schema.Properties, properties);
        var reference = await CreateAsync(schema.Name, values, cancellationToken).ConfigureAwait(false);
        return ObjectPathOf(reference) ?? FullPath(reference);
    }

    /// <inheritdoc cref="WmiClient.UpdateRowAsync"/>
    public async Task UpdateRowAsync(
        string path,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var target = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var schema = await GetClassAsync(target.Class, cancellationToken).ConfigureAwait(false);

        // An array without items has no element, and the server keeps what the message does not have.
        (string Name, Value Value)[] values =
        [
            .. Values(schema.Name, schema.Properties, properties)
                .Select(p => (p.Name, p.Value is Value.ArrayValue { Items.Count: 0 } ? Value.Null : p.Value)),
        ];
        var request = PutRequest(target.Class, target.Keys, values);
        WmiResponse.Instance(await SendToAsync(target, request, cancellationToken).ConfigureAwait(false));
    }

    /// <inheritdoc cref="WmiClient.ToCimXmlAsync(string, IReadOnlyList{ValueTuple{string, object}}, CancellationToken)"/>
    public async Task<string> ToCimXmlAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var schema = await GetClassAsync(Home.Within(className), cancellationToken).ConfigureAwait(false);
        return WmiClient.ToCimXml(
            schema.Name,
            name => schema.Properties.Find(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Type,
            properties,
            Home);
    }

    /// <inheritdoc cref="WmiClient.ToCimXmlAsync(WmiRow, IReadOnlyList{ValueTuple{string, object}}, CancellationToken)"/>
    public Task<string> ToCimXmlAsync(
        WmiRow row,
        IReadOnlyList<(string Name, object? Value)>? changes = null,
        CancellationToken cancellationToken = default) =>
        ToCimXmlAsync(WmiClient.ClassOf(row), WmiClient.Changed(row, changes), cancellationToken);

    /// <summary>Deletes the object at a path.</summary>
    /// <exception cref="ArgumentException">The path is that of a class, or not valid.</exception>
    public async Task DeleteRowAsync(string path, CancellationToken cancellationToken = default)
    {
        WmiClient.CheckInstance(path);
        var target = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var request = Request.Delete(Uri(target.Class), target.Keys);
        Response.Body(await SendToAsync(target, request, cancellationToken).ConfigureAwait(false));
    }

    /// <summary>The class and the keys of a path. A key without its name is the only one of the class.</summary>
    private async Task<Target> TargetAsync(string path, CancellationToken cancellationToken)
    {
        var (_, className, keys) = PathParts.Parse(Home.Within(path))
            ?? throw new ArgumentException($"{path} is not an object path", nameof(path));
        if (keys is [("", var value)])
        {
            var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
            keys = [(schema.Keys().FirstOrDefault() ?? throw new ArgumentException($"{className} has no key", nameof(path)), value)];
        }

        // The path of an instance has a `=`.
        if (!keys.Any(k => k.Value.Contains('=', StringComparison.Ordinal)))
        {
            return new Target(className, keys, []);
        }

        var definition = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        var others = new List<(string Name, string Value)>();
        var references = new List<(string Name, Reference Value)>();
        foreach (var (name, text) in keys)
        {
            var type = definition.Properties.Find(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))?.Type;
            if (type?.Base == CimBaseType.Reference && Reference.FromPath(text, Namespace) is { } reference)
            {
                references.Add((name, reference));
            }
            else
            {
                others.Add((name, text));
            }
        }

        return new Target(className, others, references);
    }

    private Task<string> SendToAsync(Target target, Request request, CancellationToken cancellationToken)
    {
        request.References = [.. target.References.Select(r => (r.Name, r.Value.EprXml()))];
        return SendAsync(request, cancellationToken);
    }

    /// <summary>The path of the object, whose class is <paramref name="className"/>.</summary>
    private string? PathOf(Target target, string className)
    {
        var references = target.References.Select(r => (r.Name, PathOf(r.Value)));
        return WmiRow.ObjectPath(WmiRow.InstancePath(className, [.. target.Keys, .. references]), Namespace, _ => false);
    }

    /// <param name="Class">The class of a path.</param>
    /// <param name="Keys">Its keys.</param>
    /// <param name="References">Those whose value is a reference.</param>
    private sealed record Target(
        string Class,
        IReadOnlyList<(string Name, string Value)> Keys,
        IReadOnlyList<(string Name, Reference Value)> References);

    private List<(string Name, Value Value)> Values(
        string owner, IEnumerable<PropertySchema> declarations, IReadOnlyList<(string Name, object? Value)> values)
    {
        var declared = declarations.ToDictionary(p => p.Name, StringComparer.OrdinalIgnoreCase);
        var result = new List<(string Name, Value Value)>(values.Count);
        foreach (var (name, value) in values)
        {
            var declaration = declared.GetValueOrDefault(name) ?? throw new UnknownPropertyException(owner, name);
            result.Add((declaration.Name, WmiArgument.Convert(name, value, declaration.Type, declaration.Embedded) is { } converted
                ? Value.FromCimIn(converted, Namespace)
                    ?? throw new ArgumentException($"{name} cannot be sent over WinRM", nameof(values))
                : Value.Null));
        }

        return result;
    }
}
