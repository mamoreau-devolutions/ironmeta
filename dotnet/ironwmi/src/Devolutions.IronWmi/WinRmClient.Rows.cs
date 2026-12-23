using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;

namespace Devolutions.IronWmi;

/// <summary>Calls on objects named by a path, with the same values as <see cref="WmiClient"/> gives and takes.</summary>
public sealed partial class WinRmClient
{
    /// <summary>The object at a path, as <see cref="WmiClient.GetRowAsync"/> gives it too.</summary>
    /// <exception cref="ArgumentException">The path is not valid.</exception>
    public async Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken = default)
    {
        var (className, keys) = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var instance = await GetAsync(className, keys, cancellationToken).ConfigureAwait(false);
        return await RowAsync(instance.ClassName ?? className, instance, null, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.InvokeRowAsync"/>
    public async Task<WmiRow> InvokeRowAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        var (className, keys) = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        var signature = schema.Method(method)
            ?? throw new ArgumentException($"{className} has no method {method}", nameof(method));
        var inputs = Values(signature.Name, signature.Parameters.Where(p => p.Input), arguments ?? []);
        var output = await InvokeAsync(className, keys, signature.Name, inputs, cancellationToken).ConfigureAwait(false);
        var outputs = signature.Parameters.Where(p => p.Output).ToList();
        if (signature.ReturnType is { } type)
        {
            outputs.Add(new() { Name = "ReturnValue", Type = type });
        }

        // The class that WMI gives the parameters of a method.
        var parameters = new ClassSchema { Name = "__PARAMETERS", Properties = outputs };
        return await RowOfAsync(parameters, output, null, cancellationToken).ConfigureAwait(false);
    }

    /// <inheritdoc cref="WmiClient.CreateRowAsync"/>
    public async Task<string> CreateRowAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var schema = await GetClassAsync(PathParts.Relative(className), cancellationToken).ConfigureAwait(false);
        var values = Values(schema.Name, schema.Properties, properties);
        return PathOf(await CreateAsync(schema.Name, values, cancellationToken).ConfigureAwait(false));
    }

    /// <inheritdoc cref="WmiClient.UpdateRowAsync"/>
    public async Task UpdateRowAsync(
        string path,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var (className, keys) = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
        await PutAsync(className, keys, Values(schema.Name, schema.Properties, properties), cancellationToken)
            .ConfigureAwait(false);
    }

    /// <summary>Deletes the object at a path.</summary>
    /// <exception cref="ArgumentException">The path is that of a class, or not valid.</exception>
    public async Task DeleteRowAsync(string path, CancellationToken cancellationToken = default)
    {
        WmiClient.CheckInstance(path);
        var (className, keys) = await TargetAsync(path, cancellationToken).ConfigureAwait(false);
        await DeleteAsync(className, keys, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>The class and the keys of a path. A key without its name is the only one of the class.</summary>
    private async Task<(string Class, IReadOnlyList<(string Name, string Value)> Keys)> TargetAsync(
        string path, CancellationToken cancellationToken)
    {
        var (_, className, keys) = PathParts.Parse(path)
            ?? throw new ArgumentException($"{path} is not an object path", nameof(path));
        if (keys is [("", var value)])
        {
            var schema = await GetClassAsync(className, cancellationToken).ConfigureAwait(false);
            keys = [(schema.Keys().FirstOrDefault() ?? throw new ArgumentException($"{className} has no key", nameof(path)), value)];
        }

        return (className, keys);
    }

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
