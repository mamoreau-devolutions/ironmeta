using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>Calls on objects named by a path, with the same values as <see cref="WinRmClient"/> gives and takes.</summary>
public sealed partial class WmiClient
{
    /// <summary>The object at a path, as <see cref="WinRmClient.GetRowAsync"/> gives it too.</summary>
    /// <param name="path">
    /// Such as <c>Win32_Service.Name="W32Time"</c>. It may name the namespace of the client, as <see cref="WmiRow.Path"/> does,
    /// but no other. A server in it is left out.
    /// </param>
    /// <param name="cancellationToken">Cancels the call.</param>
    /// <exception cref="ArgumentException">The path is of another namespace.</exception>
    public async Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken = default)
    {
        path = await FoundByAsync(path, cancellationToken).ConfigureAwait(false);
        return WmiRow.Located(await GetAsync(path, cancellationToken).ConfigureAwait(false), Home, path);
    }

    /// <summary>
    /// Calls a method of the object or, for a static one, of the class at a path, and returns its output parameters,
    /// <c>ReturnValue</c> included, which says whether the method itself succeeded.
    /// </summary>
    /// <remarks>
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and any number for a
    /// real. A <see cref="DateTimeOffset"/>, a <see cref="DateTime"/>, a <see cref="TimeSpan"/> or a string in the form of WMI
    /// does for a date, a path or a <see cref="WmiRow"/> that has one for a reference, and any sequence for an array. A <see cref="CimValue"/> is one of these too, and
    /// null an argument without value.
    /// </remarks>
    /// <param name="path">The path of the object, or the name of the class.</param>
    /// <param name="method">The method.</param>
    /// <param name="arguments">The input parameters. Those left out are null.</param>
    /// <param name="cancellationToken">Cancels the wait; the method may still run.</param>
    /// <exception cref="ArgumentException">
    /// The class has no such method, or the method no such parameter, or the parameter another type.
    /// </exception>
    public async Task<WmiRow> InvokeRowAsync(
        string path,
        string method,
        IReadOnlyList<(string Name, object? Value)>? arguments = null,
        CancellationToken cancellationToken = default)
    {
        path = await FoundByAsync(path, cancellationToken).ConfigureAwait(false);
        var input = await InputAsync(path, method, null, cancellationToken).ConfigureAwait(false);
        if (arguments is { Count: > 0 })
        {
            Set(input ?? throw new ArgumentException($"{method} has no input parameters", nameof(arguments)), arguments);
        }

        var output = await CallAsync(ServicesOperation.ExecMethod(path, method, input, 0, Context), cancellationToken)
            .ConfigureAwait(false);
        return output is null ? new WmiRow("", Array.Empty<(string, object?)>(), Home) : WmiRow.Portable(output, Home);
    }

    /// <summary>
    /// A new object of a class: an argument for a method that takes one. It is not in the namespace: see
    /// <see cref="CreateRowAsync"/>.
    /// </summary>
    /// <param name="className">The class.</param>
    /// <param name="properties">Its properties, of the types that <see cref="InvokeRowAsync"/> takes.</param>
    /// <param name="cancellationToken">Cancels the read of the class.</param>
    /// <exception cref="ArgumentException">The class has no such property, or it has another type.</exception>
    public async Task<CimValue> NewObjectAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        var definition = await CachedClassAsync(Home.Within(className), cancellationToken).ConfigureAwait(false);
        var instance = definition.SpawnInstance();
        Set(instance, properties);
        return new CimValue.Object(ObjectBlock.Instance(instance));
    }

    /// <summary>Creates an instance and returns its path, in the form of <see cref="WmiRow.Path"/>.</summary>
    /// <param name="className">The class.</param>
    /// <param name="properties">Its properties, of the types that <see cref="InvokeRowAsync"/> takes.</param>
    /// <param name="cancellationToken">Cancels the wait; the object may still be made.</param>
    /// <exception cref="ArgumentException">The class has no such property, or it has another type.</exception>
    public async Task<string> CreateRowAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        var definition = await GetClassAsync(Home.Within(className), false, cancellationToken).ConfigureAwait(false);
        var instance = definition.SpawnInstance();
        Set(instance, properties);

        // The provider may make the keys itself: only the end of the call has the path.
        var call = await StartPutAsync(instance, PutMode.CreateOnly, cancellationToken).ConfigureAwait(false);
        await using (call.ConfigureAwait(false))
        {
            var path = await call.GetResultAsync(cancellationToken).ConfigureAwait(false) ?? "";
            return WmiRow.ObjectPath(path, Namespace, k => WmiRow.IsReference(instance.Class, k)) ?? path;
        }
    }

    /// <summary>Gives properties of the object at a path new values.</summary>
    /// <param name="path">The path.</param>
    /// <param name="properties">The new values, of the types that <see cref="InvokeRowAsync"/> takes.</param>
    /// <param name="cancellationToken">Cancels the wait; the object may still change.</param>
    /// <exception cref="ArgumentException">The class has no such property, or it has another type.</exception>
    public async Task UpdateRowAsync(
        string path,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        ArgumentNullException.ThrowIfNull(properties);
        path = await FoundByAsync(path, cancellationToken).ConfigureAwait(false);
        var instance = await GetAsync(path, cancellationToken).ConfigureAwait(false);
        Set(instance, properties);
        await PutAsync(instance, PutMode.UpdateOnly, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// The text of a new instance of a class, an <c>INSTANCE</c> element of the DMTF's CIM DTD 2.0, which some methods take:
    /// the settings of a virtual machine, for instance. WMI gives the properties that are not in it the values that the class
    /// has for them.
    /// </summary>
    /// <param name="className">The class.</param>
    /// <param name="properties">Its properties, of the types that <see cref="InvokeRowAsync"/> takes.</param>
    /// <param name="cancellationToken">Cancels the wait for the definition of the class.</param>
    /// <exception cref="ArgumentException">The class has no such property, or it has another type.</exception>
    public async Task<string> ToCimXmlAsync(
        string className,
        IReadOnlyList<(string Name, object? Value)> properties,
        CancellationToken cancellationToken = default)
    {
        className = Home.Within(className);
        var part = (await CachedClassAsync(className, cancellationToken).ConfigureAwait(false)).Current.Class;
        return ToCimXml(part.Name ?? className, name => part.Property(name)?.CimType, properties, Home);
    }

    /// <summary>
    /// The text of an object got earlier, as the other overload gives it, with changes to its properties. The object itself does
    /// not change.
    /// </summary>
    /// <exception cref="ArgumentException">Also for a row that has an embedded object.</exception>
    public Task<string> ToCimXmlAsync(
        WmiRow row,
        IReadOnlyList<(string Name, object? Value)>? changes = null,
        CancellationToken cancellationToken = default) =>
        ToCimXmlAsync(ClassOf(row), Changed(row, changes), cancellationToken);

    internal static string ClassOf(WmiRow row)
    {
        ArgumentNullException.ThrowIfNull(row);
        return row.ClassName;
    }

    /// <summary>The properties of a row, with the changes in their place.</summary>
    internal static List<(string Name, object? Value)> Changed(WmiRow row, IReadOnlyList<(string Name, object? Value)>? changes)
    {
        changes ??= [];
        var names = changes.Select(c => c.Name).ToHashSet(StringComparer.OrdinalIgnoreCase);
        return [.. row.Where(p => !names.Contains(p.Key)).Select(p => (p.Key, p.Value)), .. changes];
    }

    /// <summary>The text of an instance of a class whose properties have the types that <paramref name="typeOf"/> gives.</summary>
    internal static string ToCimXml(
        string className, Func<string, CimType?> typeOf, IReadOnlyList<(string Name, object? Value)> properties, WmiHome home)
    {
        ArgumentNullException.ThrowIfNull(properties);
        return CimXmlText.Instance(className, properties.Select(property =>
        {
            var (name, value) = property;
            if (value is WmiRow { Path: null } or WmiRow[])
            {
                throw new ArgumentException($"{name} is an embedded object", nameof(properties));
            }

            var type = typeOf(name) ?? throw new UnknownPropertyException(className, name);
            var converted = WmiArgument.Convert(name, value, type);
            return (name, type, converted is null ? null : FullReference(converted, home));
        }));
    }

    /// <summary>Deletes the object at a path: not a class, which <see cref="DeleteClassAsync"/> does.</summary>
    /// <exception cref="ArgumentException">The path is that of a class, or not valid.</exception>
    public async Task DeleteRowAsync(string path, CancellationToken cancellationToken = default)
    {
        CheckInstance(path);
        path = await FoundByAsync(path, cancellationToken).ConfigureAwait(false);
        await DeleteAsync(path, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>
    /// A path as WMI finds the object by it. The references among its keys are as those that WinRM makes or, for an object that
    /// has them so, without a namespace.
    /// </summary>
    private async Task<string> FoundByAsync(string path, CancellationToken cancellationToken)
    {
        path = Home.Within(path);
        if (PathParts.Parse(path) is not { } parts || !parts.Keys.Any(k => k.Value.Contains('=', StringComparison.Ordinal)))
        {
            return path;
        }

        var part = (await CachedClassAsync(parts.Class, cancellationToken).ConfigureAwait(false)).Current.Class;
        if (!parts.Keys.Any(k => WmiRow.IsReference(part, k.Name)))
        {
            return path;
        }

        var full = WmiRow.InstancePath(
            parts.Class,
            [.. parts.Keys.Select(k => (k.Name, WmiRow.IsReference(part, k.Name) ? FullReference(k.Value, Home) : k.Value))]);
        try
        {
            await GetAsync(full, cancellationToken).ConfigureAwait(false);
            return full;
        }
        catch (WmiException e) when (e.Status == WbemStatus.NotFound)
        {
            return path;
        }
    }

    /// <summary>
    /// A reference as WinRM gives it to WMI: with the namespace, on the local server. WMI finds the associations that it keeps
    /// itself by the text of their references.
    /// </summary>
    private static string FullReference(string path, WmiHome home) =>
        path is ['\\' or '/', ..] || !path.Contains('=', StringComparison.Ordinal)
            ? path
            : $@"\\.\{PathParts.Parse(path)?.Namespace ?? home.Namespace}:{PathParts.Relative(path)}";

    private static CimValue FullReference(CimValue value, WmiHome home) => value switch
    {
        CimValue.Reference reference => new CimValue.Reference(FullReference(reference.Value, home)),
        CimValue.Array array =>
            new CimValue.Array([.. array.Items.Select(i => FullReference(i, home))]) { ElementType = array.ElementType },
        _ => value,
    };

    internal static void CheckInstance(string path)
    {
        if (PathParts.Parse(path) is not { } parts
            || (parts.Keys.Count == 0 && !path.TrimEnd().EndsWith("=@", StringComparison.Ordinal)))
        {
            throw new ArgumentException($"{path} is not the path of an object", nameof(path));
        }
    }

    private void Set(InstanceType instance, IReadOnlyList<(string Name, object? Value)> values) => Set(instance, values, Home);

    internal static void Set(
        InstanceType instance, IReadOnlyList<(string Name, object? Value)> values, WmiHome home)
    {
        foreach (var (name, value) in values)
        {
            var property = instance.Class.Properties.Find(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                ?? throw new UnknownPropertyException(instance.ClassName, name);
            if (WmiArgument.Convert(name, value, property.CimType) is { } converted)
            {
                instance.Set(name, FullReference(converted, home));
            }
            else
            {
                instance.SetNull(name);
            }
        }
    }
}
