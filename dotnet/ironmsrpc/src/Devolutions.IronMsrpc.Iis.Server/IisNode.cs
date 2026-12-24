using System.Globalization;
using Devolutions.IronMsrpc.Dcom;

namespace Devolutions.IronMsrpc.Iis.Server;

/// <summary>
/// An element of the configuration of an <see cref="IisStore"/>: its properties, children, collection and methods.
/// </summary>
public sealed class IisNode(string name)
{
    private const int Started = 1;

    /// <summary>The states of an application pool or a site, by their numbers.</summary>
    private static readonly string[] States = ["Starting", "Started", "Stopping", "Stopped", "Unknown"];

    public string Name => name;

    /// <summary>The items of the collection, or null without one.</summary>
    public IReadOnlyList<IisNode>? Items => ItemList;

    internal List<IisSetting> Settings { get; private init; } = [];

    internal List<IisNode> Children { get; private init; } = [];

    internal List<IisNode>? ItemList { get; private set; }

    /// <summary>What a new item of the collection is, for each name of an item.</summary>
    internal List<IisNode> Templates { get; private init; } = [];

    internal List<string> Methods { get; private init; } = [];

    /// <summary>The text of the first property, which tells the items of a collection apart.</summary>
    internal string Key => Settings is [var first, ..] ? first.Text : "";

    /// <summary>The section of the application pools, without a pool.</summary>
    public static IisNode ApplicationPools()
    {
        static IisNode Process() => new IisNode("processModel")
            .WithEnum(
                "identityType",
                "LocalSystem",
                "LocalService",
                "NetworkService",
                "SpecificUser",
                "ApplicationPoolIdentity")
            .Set("identityType", "ApplicationPoolIdentity")
            .With("userName", "")
            .With("password", "");
        var pool = new IisNode("add")
            .With("name", "")
            .With("autoStart", true)
            .With("managedRuntimeVersion", "v4.0")
            .WithEnum("managedPipelineMode", "Integrated", "Classic")
            .WithEnum("state", States)
            .Set("state", Started)
            .With("queueLength", 1000u)
            .WithChild(Process())
            .WithMethods("Start", "Stop", "Recycle");
        return new IisNode("applicationPools")
            .WithItems(pool)
            .WithChild(new IisNode("applicationPoolDefaults").WithChild(Process()));
    }

    /// <summary>The section of the sites, without a site.</summary>
    public static IisNode Sites()
    {
        static IisNode Directory(string name) =>
            new IisNode(name).With("path", "").With("physicalPath", "").With("userName", "").With("password", "");
        var application = new IisNode("application")
            .With("path", "")
            .With("applicationPool", "")
            .WithItems(Directory("virtualDirectory"));
        var site = new IisNode("site")
            .With("name", "")
            .With("id", 0u)
            .With("serverAutoStart", true)
            .WithEnum("state", States)
            .Set("state", Started)
            .WithChild(new IisNode("bindings")
                .WithItems(new IisNode("binding").With("protocol", "").With("bindingInformation", "")))
            .WithItems(application)
            .WithMethods("Start", "Stop");
        return new IisNode("sites").WithItems(site).WithChild(Directory("virtualDirectoryDefaults"));
    }

    /// <summary>Adds a property with its default value.</summary>
    public IisNode With(string property, AppHostValue defaultValue)
    {
        Settings.Add(new(property, defaultValue, []));
        return this;
    }

    /// <summary>Adds an enumeration, whose first name is the default.</summary>
    public IisNode WithEnum(string property, params string[] names)
    {
        Settings.Add(new(property, 0, names));
        return this;
    }

    public IisNode WithChild(IisNode child)
    {
        Children.Add(child);
        return this;
    }

    /// <summary>Gives the element a collection of items like <paramref name="template"/>.</summary>
    public IisNode WithItems(IisNode template)
    {
        ItemList ??= [];
        Templates.Add(template);
        return this;
    }

    public IisNode WithMethods(params string[] methods)
    {
        Methods.AddRange(methods);
        return this;
    }

    /// <summary>Sets a property that the element has.</summary>
    public IisNode Set(string property, AppHostValue value)
    {
        Settings.Single(setting => setting.Name == property).Accept(value);
        return this;
    }

    /// <summary>Changes a child that the element has.</summary>
    public IisNode Edit(string child, Action<IisNode> edit)
    {
        ArgumentNullException.ThrowIfNull(edit);
        edit(Children.Single(node => node.Name == child));
        return this;
    }

    /// <summary>Adds an item like the template of this name.</summary>
    public IisNode Add(string item, Action<IisNode> edit)
    {
        ArgumentNullException.ThrowIfNull(edit);
        var added = Templates.Single(template => template.Name == item).Clone();
        edit(added);
        (ItemList ??= []).Add(added);
        return this;
    }

    /// <summary>The value of a property, or null without the property.</summary>
    public AppHostValue? GetValue(string property) =>
        Settings.Find(setting => setting.Name == property)?.Value;

    public IisNode? GetChild(string child) => Children.Find(node => node.Name == child);

    /// <summary>The item whose property <paramref name="property"/> is the text <paramref name="value"/>.</summary>
    public IisNode? GetItem(string property, string value) =>
        ItemList?.Find(item => item.GetValue(property)?.Content is string text && text == value);

    internal IisNode Clone() => new(Name)
    {
        Settings = [.. Settings.Select(setting => setting.Clone())],
        Children = [.. Children.Select(child => child.Clone())],
        ItemList = ItemList?.ConvertAll(item => item.Clone()),
        Templates = Templates,
        Methods = Methods,
    };
}

/// <summary>A property of an <see cref="IisNode"/>.</summary>
/// <param name="name">Its name.</param>
/// <param name="defaultValue">Its default, whose type every value has.</param>
/// <param name="names">The names of the values of an enumeration, which are numbered from zero.</param>
internal sealed class IisSetting(string name, AppHostValue defaultValue, string[] names)
{
    public string Name => name;

    public AppHostValue Default { get; } = defaultValue;

    public AppHostValue Value { get; private set; } = defaultValue;

    public bool IsDefault => Value == Default;

    /// <summary>The value as text, with the name of an enumeration's.</summary>
    public string Text => Value.Content switch
    {
        null => "",
        bool value => value ? "true" : "false",
        int number when number >= 0 && number < names.Length => names[number],
        var content => Convert.ToString(content, CultureInfo.InvariantCulture) ?? "",
    };

    public void Reset() => Value = Default;

    /// <summary>Sets a value that the property may have.</summary>
    public void Accept(AppHostValue value)
    {
        if (names.Length > 0)
        {
            var number = value.Content switch
            {
                string text => Array.FindIndex(names, n => n.Equals(text, StringComparison.OrdinalIgnoreCase)),
                int known when known < names.Length => known,
                _ => -1,
            };
            HResult.ThrowIfFailed("Value", number < 0 ? AppHostError.InvalidData : HResult.Ok);
            Value = number;
        }
        else
        {
            var isSameType = value.Content?.GetType() == Default.Content?.GetType();
            HResult.ThrowIfFailed("Value", isSameType ? HResult.Ok : AppHostError.InvalidData);
            Value = value;
        }
    }

    public IisSetting Clone() => new(name, Default, names) { Value = Value };
}
