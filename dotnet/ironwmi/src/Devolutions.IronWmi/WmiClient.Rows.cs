using Devolutions.IronWmi.Connector;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;

namespace Devolutions.IronWmi;

/// <summary>Calls on objects named by a path, with the same values as <see cref="WinRmClient"/> gives and takes.</summary>
public sealed partial class WmiClient
{
    /// <summary>The object at a path, as <see cref="WinRmClient.GetRowAsync"/> gives it too.</summary>
    /// <param name="path">Such as <c>Win32_Service.Name="W32Time"</c>. Its server and its namespace are left out.</param>
    /// <param name="cancellationToken">Cancels the call.</param>
    public async Task<WmiRow> GetRowAsync(string path, CancellationToken cancellationToken = default) =>
        WmiRow.Portable(await GetAsync(PathParts.Relative(path), cancellationToken).ConfigureAwait(false), Namespace);

    /// <summary>
    /// Calls a method of the object or, for a static one, of the class at a path, and returns its output parameters,
    /// <c>ReturnValue</c> included, which says whether the method itself succeeded.
    /// </summary>
    /// <remarks>
    /// The arguments get the types that the method declares: any integer does for an integer that holds it, and any number for a
    /// real. A <see cref="DateTimeOffset"/>, a <see cref="DateTime"/>, a <see cref="TimeSpan"/> or a string in the form of WMI
    /// does for a date, a path for a reference, and any sequence for an array. A <see cref="CimValue"/> is one of these too, and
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
        path = PathParts.Relative(path);
        var input = await InputAsync(path, method, null, cancellationToken).ConfigureAwait(false);
        if (arguments is { Count: > 0 })
        {
            Set(input ?? throw new ArgumentException($"{method} has no input parameters", nameof(arguments)), arguments);
        }

        var output = await CallAsync(ServicesOperation.ExecMethod(path, method, input, 0, Context), cancellationToken)
            .ConfigureAwait(false);
        return output is null ? new WmiRow("", Array.Empty<(string, object?)>()) : WmiRow.Portable(output, Namespace);
    }

    /// <summary>Creates an instance and returns its path, without the server and the namespace.</summary>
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
        var definition = await GetClassAsync(PathParts.Relative(className), false, cancellationToken).ConfigureAwait(false);
        var instance = definition.SpawnInstance();
        Set(instance, properties);

        // The provider may make the keys itself: only the end of the call has the path.
        var call = await StartPutAsync(instance, PutMode.CreateOnly, cancellationToken).ConfigureAwait(false);
        await using (call.ConfigureAwait(false))
        {
            var path = await call.GetResultAsync(cancellationToken).ConfigureAwait(false);
            return WmiRow.RelativePath(path ?? "", Namespace);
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
        var instance = await GetAsync(PathParts.Relative(path), cancellationToken).ConfigureAwait(false);
        Set(instance, properties);
        await PutAsync(instance, PutMode.UpdateOnly, cancellationToken).ConfigureAwait(false);
    }

    /// <summary>Deletes the object at a path: not a class, which <see cref="DeleteClassAsync"/> does.</summary>
    /// <exception cref="ArgumentException">The path is that of a class, or not valid.</exception>
    public Task DeleteRowAsync(string path, CancellationToken cancellationToken = default)
    {
        CheckInstance(path);
        return DeleteAsync(PathParts.Relative(path), cancellationToken);
    }

    internal static void CheckInstance(string path)
    {
        if (PathParts.Parse(path) is not { } parts
            || (parts.Keys.Count == 0 && !path.TrimEnd().EndsWith("=@", StringComparison.Ordinal)))
        {
            throw new ArgumentException($"{path} is not the path of an object", nameof(path));
        }
    }

    private static void Set(InstanceType instance, IReadOnlyList<(string Name, object? Value)> values)
    {
        foreach (var (name, value) in values)
        {
            var property = instance.Class.Properties.Find(p => p.Name.Equals(name, StringComparison.OrdinalIgnoreCase))
                ?? throw new UnknownPropertyException(instance.ClassName, name);
            if (WmiArgument.Convert(name, value, property.CimType) is { } converted)
            {
                instance.Set(name, converted);
            }
            else
            {
                instance.SetNull(name);
            }
        }
    }
}
