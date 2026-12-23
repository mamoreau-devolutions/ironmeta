using System.Text;
using Devolutions.IronWmi.Pdu;
using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsCim;
using Devolutions.IronWmi.WsMan;
using Signature = System.Collections.Generic.List<(string Name, Devolutions.IronWmi.Wmio.CimType Type,
    System.Collections.Generic.List<Devolutions.IronWmi.Wmio.Qualifier> Qualifiers)>;

namespace Devolutions.IronWmi.Server;

/// <summary>An operation failed: the client gets the status.</summary>
internal sealed class WbemFailure(WbemStatus status) : Exception(status.ToString())
{
    public WbemStatus Status => status;
}

/// <summary>
/// The objects of a namespace as DCOM clients get them ([MS-WMIO]), for one operation. They are typed by the CIM-XML classes
/// of the repository. Without a class, properties are strings, but date-times, references and embedded objects keep their type,
/// and the class is made from an instance.
/// </summary>
internal sealed class WmiObjects(Repository repository, string ns)
{
    /// <summary>The server name of the objects (<c>__SERVER</c>).</summary>
    public const string ServerName = "IRONWMI";

    /// <summary>The superclasses followed.</summary>
    private const int MaxInheritance = 64;

    /// <summary>The definitions read, by name in lower case.</summary>
    private readonly Dictionary<string, ClassSchema?> _schemas = [];

    /// <summary>The definition of a class; null if there is none.</summary>
    public ClassSchema? Schema(string className)
    {
        var key = AsciiCase.ToLower(className);
        if (!_schemas.TryGetValue(key, out var schema))
        {
            _schemas[key] = schema = repository.Class(ns, className) is { } xml ? Parse(xml) : null;
        }

        return schema;
    }

    /// <summary>The definitions of the namespace.</summary>
    public List<ClassSchema> Schemas() => repository.ClassesIn(ns).ConvertAll(Parse);

    /// <summary>The superclasses that the namespace defines, nearest first.</summary>
    public List<string> Ancestors(ClassSchema schema)
    {
        var chain = new List<string>();
        for (var parent = schema.Superclass; parent is not null && chain.Count <= MaxInheritance;)
        {
            if (AsciiCase.Equals(parent, schema.Name)
                || chain.Exists(c => AsciiCase.Equals(c, parent))
                || Schema(parent) is not { } definition)
            {
                break;
            }

            chain.Add(definition.Name);
            parent = definition.Superclass;
        }

        return chain;
    }

    /// <summary>A class: its definition, or one made from its first instance; null if there is neither.</summary>
    public ClassType? Class(string className)
    {
        if (Schema(className) is { } schema)
        {
            return Class(schema);
        }

        return repository.Instances(ns, className) is [var instance, ..]
            ? new ClassType
            {
                Current = new ClassAndMethods
                {
                    Class = Part(instance.ClassName ?? className, null, Untyped(instance)),
                },
            }
            : null;
    }

    /// <summary>
    /// A class with the properties and methods it inherits from the superclasses that the namespace defines, those of the root
    /// class first. Its parent part is the superclass.
    /// </summary>
    public ClassType Class(ClassSchema schema)
    {
        // From the root class down, so that each class has its parent.
        var chain = Ancestors(schema);
        ClassAndMethods? parent = null;
        for (var i = chain.Count - 1; i >= 0; i--)
        {
            parent = Derive(FromSchema(Schema(chain[i])!), parent, chain[(i + 1)..]);
        }

        return parent is null
            ? new ClassType { Current = FromSchema(schema) }
            : new ClassType { Current = Derive(FromSchema(schema), parent, chain), Parent = parent };
    }

    /// <summary>An instance. A value that does not fit its declared type stays NULL.</summary>
    /// <param name="instance">The instance.</param>
    /// <param name="selected">The properties that a query selects, which its class has then only; null for all.</param>
    public InstanceType Instance(Instance instance, IReadOnlyList<string>? selected = null)
    {
        var className = instance.ClassName ?? "";
        var schema = Schema(className);
        var declared = new Signature();
        var known = new HashSet<string>();
        foreach (var property in schema?.Properties ?? [])
        {
            if (known.Add(AsciiCase.ToLower(property.Name)))
            {
                // Clients make the path of an instance from its keys.
                declared.Add((property.Name, TypeOf(property), property.Key ? [Flag("key")] : []));
            }
        }

        declared.AddRange(Untyped(instance).Where(p => known.Add(AsciiCase.ToLower(p.Name))));
        if (selected is not null)
        {
            declared.RemoveAll(p => !selected.Any(name => AsciiCase.Equals(name, p.Item1)));
        }

        var result = InstanceType.OfClass(Part(className, schema?.Superclass, declared));
        if (schema?.Keys().Any() == false && IsSingleton(className))
        {
            result.Class.Qualifiers.Add(Flag("singleton"));
        }

        Fill(result, instance);
        return result;
    }

    /// <summary>Whether the definition of a class says that it has a single instance.</summary>
    private bool IsSingleton(string className) =>
        repository.Class(ns, className) is { } xml
        && Xml.Parse(xml).ChildrenNamed("QUALIFIER").Any(q =>
            AsciiCase.Equals(q.Attribute("NAME") ?? "", "singleton")
            && !AsciiCase.Equals(q.Child("VALUE")?.Text.Trim() ?? "", "false"));

    /// <summary>A class or an instance, with the names of the server and the namespace.</summary>
    public EncodingUnit Decorate(ObjectBlock block)
    {
        block.Decoration = new Decoration
        {
            Server = ServerName,
            Namespace = ns.Replace('/', '\\').ToUpperInvariant(),
        };
        return new EncodingUnit(block);
    }

    public EncodingUnit Decorate(Instance instance, IReadOnlyList<string>? selected = null) =>
        Decorate(ObjectBlock.Instance(Instance(instance, selected)));

    /// <summary>The output parameters of a call, typed by the method when it is known; null when there are none.</summary>
    public InstanceType? OutputParameters(MethodSchema? method, IReadOnlyList<(string Name, Value Value)> output)
    {
        var parameters = new Instance { Properties = [.. output] };
        var signature = method is null ? Untyped(parameters) : OutputOf(method);
        if (signature.Count == 0)
        {
            return null;
        }

        var result = InstanceType.OfClass(Part("__PARAMETERS", null, signature));
        Fill(result, parameters);
        return result;
    }

    /// <summary>
    /// The path of an instance, from the keys of its class, or from all its properties when the class has none.
    /// </summary>
    /// <exception cref="WbemFailure">The instance has none of them.</exception>
    public string PathOf(Instance instance)
    {
        string[] keys = Schema(instance.ClassName ?? "") is { } schema ? [.. schema.Keys()] : [];
        var values = instance.Properties
            .Where(p => keys.Length == 0 || keys.Any(k => AsciiCase.Equals(k, p.Name)))
            .Where(p => p.Value is Value.TextValue or Value.DateTimeValue or Value.ReferenceValue)
            .Select(p => $"{p.Name}=\"{Quote(Repository.KeyText(p.Value)!)}\"")
            .ToArray();
        return values.Length > 0
            ? $"{instance.ClassName}.{string.Join(",", values)}"
            : throw new WbemFailure(WbemStatus.InvalidObjectPath);

        static string Quote(string text) =>
            text.Replace("\\", "\\\\", StringComparison.Ordinal).Replace("\"", "\\\"", StringComparison.Ordinal);
    }

    /// <summary>The class and the keys of a path; an unnamed key is the only one of the class.</summary>
    /// <exception cref="WbemFailure">The path is invalid.</exception>
    public (string Class, List<(string Name, string Value)> Selectors) ParsePath(string path)
    {
        var (_, className, keys) = PathParts.Parse(path) ?? throw new WbemFailure(WbemStatus.InvalidObjectPath);
        List<(string Name, string Value)> selectors = [.. keys];
        if (selectors is [("", var value)] && repository.Keys(ns, className) is [var key])
        {
            selectors = [(key, value)];
        }

        return (className, selectors);
    }

    /// <summary>The class of a path, which may also be its name only.</summary>
    public static string ClassOfPath(string path) => PathParts.Parse(path)?.Class ?? path;

    /// <summary>The instance at a path.</summary>
    /// <exception cref="WbemFailure">There is none, or several.</exception>
    public Instance Find(string path)
    {
        var (className, selectors) = ParsePath(path);
        try
        {
            return repository.FindOne(ns, className, selectors) ?? throw new WbemFailure(WbemStatus.NotFound);
        }
        catch (WsManFaultException)
        {
            throw new WbemFailure(WbemStatus.InvalidObjectPath);
        }
    }

    /// <summary>Whether a path is that of an instance, not of a class.</summary>
    public static bool IsInstancePath(string path) => path.AsSpan().IndexOfAny('.', '=') >= 0
        && (PathParts.Parse(path) is not { Keys.Count: 0 } || path.Contains('='));

    /// <summary>An instance that a client sent, for the repository.</summary>
    /// <exception cref="WbemFailure">There is none, or it is not an instance.</exception>
    public Instance FromClient(EncodingUnit? unit)
    {
        if (unit?.Object.AsInstance() is not { } instance)
        {
            throw new WbemFailure(WbemStatus.InvalidParameter);
        }

        var result = WsCim.Instance.New(instance.ClassName, "");
        foreach (var (name, value) in instance.Properties())
        {
            if (value is not null)
            {
                result.Properties.Add(
                    (name, Value.FromCimIn(value, ns) ?? throw new WbemFailure(WbemStatus.InvalidParameter)));
            }
        }

        return result;
    }

    /// <summary>A class that a client sent, as the CIM-XML that <see cref="Repository.AddClass"/> takes.</summary>
    public static string ToCimXml(ClassType definition)
    {
        var part = definition.Current.Class;
        var xml = new StringBuilder("<CLASS").Append(Attribute("NAME", part.Name ?? ""));
        if (part.Derivation is [var superclass, ..])
        {
            xml.Append(Attribute("SUPERCLASS", superclass));
        }

        xml.Append('>');
        foreach (var property in part.Properties.OrderBy(p => p.DeclarationOrder))
        {
            AppendProperty(xml, "PROPERTY", property);
        }

        foreach (var method in definition.Current.Methods)
        {
            var input = Parameters(method.Input);
            var output = Parameters(method.Output);
            xml.Append("<METHOD").Append(Attribute("NAME", method.Name));
            if (output.Find(IsReturnValue) is { } returned)
            {
                xml.Append(Attribute("TYPE", TypeName(returned.CimType)));
            }

            xml.Append('>');
            if (IsSet(method.Qualifiers, "static"))
            {
                AppendFlag(xml, "Static");
            }

            foreach (var parameter in input)
            {
                if (output.Exists(o => AsciiCase.Equals(o.Name, parameter.Name)))
                {
                    AppendProperty(xml, "PARAMETER", parameter, "In", "Out");
                }
                else
                {
                    AppendProperty(xml, "PARAMETER", parameter, "In");
                }
            }

            foreach (var parameter in output)
            {
                if (!IsReturnValue(parameter) && !input.Exists(i => AsciiCase.Equals(i.Name, parameter.Name)))
                {
                    AppendProperty(xml, "PARAMETER", parameter, "Out");
                }
            }

            xml.Append("</METHOD>");
        }

        return xml.Append("</CLASS>").ToString();

        static bool IsReturnValue(Property property) => AsciiCase.Equals(property.Name, "ReturnValue");

        static List<Property> Parameters(ObjectBlock? signature) =>
            [.. (signature?.AsClass()?.Current.Class.Properties ?? []).OrderBy(p => p.DeclarationOrder)];
    }

    private static ClassSchema Parse(string xml) => ClassSchema.FromElement(Xml.Parse(xml));

    private static string Attribute(string name, string value) => $" {name}=\"{Xml.Escape(value)}\"";

    private static string TypeName(CimType type) =>
        type.Base == CimBaseType.Object ? "string" : WsCim.Schema.CimTypeName(type.Base);

    private static bool IsSet(List<Qualifier> qualifiers, string name) =>
        Qualifier.Find(qualifiers, name) is { Value: not CimValue.Boolean { Value: false } };

    private static void AppendFlag(StringBuilder xml, string name) =>
        xml.Append("<QUALIFIER NAME=\"").Append(name).Append("\" TYPE=\"boolean\"><VALUE>true</VALUE></QUALIFIER>");

    private static void AppendProperty(
        StringBuilder xml, string element, Property property, params ReadOnlySpan<string> flags)
    {
        // CIMTYPE names the class of a reference (ref:Class) or of an embedded object (object:Class).
        var className = Qualifier.Find(property.Qualifiers, "CIMTYPE")?.Value is CimValue.String { Value: var cimType }
            && cimType.IndexOf(':', StringComparison.Ordinal) is >= 0 and var colon
                ? cimType[(colon + 1)..]
                : null;
        var type = property.CimType;
        var isReference = type.Base == CimBaseType.Reference;
        var tag = isReference ? element + (type.IsArray ? ".REFARRAY" : ".REFERENCE")
            : type.IsArray ? element + ".ARRAY"
            : element;
        xml.Append('<').Append(tag).Append(Attribute("NAME", property.Name));
        if (!isReference)
        {
            xml.Append(Attribute(element == "PARAMETER" ? "PARAMTYPE" : "TYPE", TypeName(type)));
        }
        else if (className is not null)
        {
            xml.Append(Attribute("REFERENCECLASS", className));
        }

        xml.Append('>');
        foreach (var flag in flags)
        {
            AppendFlag(xml, flag);
        }

        if (IsSet(property.Qualifiers, "key"))
        {
            AppendFlag(xml, "key");
        }

        if (type.Base == CimBaseType.Object)
        {
            if (className is null)
            {
                AppendFlag(xml, "EmbeddedObject");
            }
            else
            {
                xml.Append("<QUALIFIER NAME=\"EmbeddedInstance\" TYPE=\"string\"><VALUE>")
                    .Append(Xml.Escape(className))
                    .Append("</VALUE></QUALIFIER>");
            }
        }

        xml.Append("</").Append(tag).Append('>');
    }

    /// <summary>A class without what it inherits.</summary>
    private static ClassAndMethods FromSchema(ClassSchema schema)
    {
        var properties = new Signature();
        foreach (var property in schema.Properties)
        {
            var qualifiers = new List<Qualifier>();
            if (property.Key)
            {
                qualifiers.Add(Flag("key"));
            }

            AddCimType(qualifiers, property);
            properties.Add((property.Name, TypeOf(property), qualifiers));
        }

        return new ClassAndMethods
        {
            Class = Part(schema.Name, schema.Superclass, properties),
            Methods = schema.Methods.ConvertAll(method => new Method(method.Name)
            {
                Qualifiers = method.IsStatic ? [Flag("Static")] : [],
                Input = ParametersClass(InputOf(method)),
                Output = ParametersClass(OutputOf(method)),
            }),
        };
    }

    /// <summary>
    /// Adds to a class what it inherits: its declaration order follows the derivation. What it declares again keeps its origin.
    /// </summary>
    private static ClassAndMethods Derive(ClassAndMethods own, ClassAndMethods? parent, List<string> derivation)
    {
        if (parent is null)
        {
            return own;
        }

        // The class of origin counts from the root class: a class is the length of its derivation.
        var depth = (uint)derivation.Count;
        var inherited = parent.Clone();
        var properties = inherited.Class.Properties;
        properties.ForEach(p => p.Inherited = true);
        foreach (var property in own.Class.Properties.OrderBy(p => p.DeclarationOrder))
        {
            property.ClassOfOrigin = depth;
            var index = properties.FindIndex(p => AsciiCase.Equals(p.Name, property.Name));
            if (index < 0)
            {
                properties.Add(property);
            }
            else
            {
                property.Inherited = true;
                property.ClassOfOrigin = properties[index].ClassOfOrigin;
                property.DeclarationOrder = properties[index].DeclarationOrder;
                properties[index] = property;
            }
        }

        properties = [.. properties.OrderBy(p => p.ClassOfOrigin).ThenBy(p => p.DeclarationOrder)];
        for (var i = 0; i < properties.Count; i++)
        {
            properties[i].DeclarationOrder = Order(i);
        }

        var methods = inherited.Methods;
        foreach (var method in own.Methods)
        {
            method.Origin = depth;
            var index = methods.FindIndex(m => AsciiCase.Equals(m.Name, method.Name));
            if (index < 0)
            {
                methods.Add(method);
            }
            else
            {
                method.Origin = methods[index].Origin;
                methods[index] = method;
            }
        }

        var part = own.Class;
        part.Derivation = derivation;
        part.Properties = properties;
        part.SortProperties();
        return new ClassAndMethods { Class = part, Methods = methods };
    }

    private static ushort Order(int index) => (ushort)Math.Min(index, ushort.MaxValue);

    private static ClassPart Part(string name, string? superclass, Signature properties)
    {
        var part = new ClassPart
        {
            Name = name,
            Derivation = superclass is null ? [] : [superclass],
            Properties =
            [
                .. properties.Select((p, i) => new Property(p.Name, p.Type, Order(i), 0) { Qualifiers = p.Qualifiers }),
            ],
        };
        part.SortProperties();
        return part;
    }

    private static ObjectBlock? ParametersClass(Signature signature) => signature.Count == 0
        ? null
        : ObjectBlock.Class(new ClassType
        {
            Current = new ClassAndMethods { Class = Part("__PARAMETERS", null, signature) },
        });

    private static Signature InputOf(MethodSchema method)
    {
        var signature = new Signature();
        for (var id = 0; id < method.Parameters.Count; id++)
        {
            var parameter = method.Parameters[id];
            if (parameter.Input)
            {
                List<Qualifier> qualifiers = [Qualified("ID", CimBaseType.Sint32, new CimValue.Sint32(id)), Flag("In")];
                AddCimType(qualifiers, parameter);
                signature.Add((parameter.Name, TypeOf(parameter), qualifiers));
            }
        }

        return signature;
    }

    private static Signature OutputOf(MethodSchema method)
    {
        var signature = new Signature();
        if (method.ReturnType is { } type)
        {
            signature.Add(("ReturnValue", type, [Flag("Out")]));
        }

        foreach (var parameter in method.Parameters.Where(p => p.Output))
        {
            List<Qualifier> qualifiers = [Flag("Out")];
            AddCimType(qualifiers, parameter);
            signature.Add((parameter.Name, TypeOf(parameter), qualifiers));
        }

        return signature;
    }

    private static Qualifier Flag(string name) => Qualified(name, CimBaseType.Boolean, new CimValue.Boolean(true));

    private static Qualifier Qualified(string name, CimBaseType type, CimValue value) => new(name, default, type, value);

    /// <summary>The class of a reference (<c>ref:Class</c>) or of an embedded object (<c>object:Class</c>).</summary>
    private static void AddCimType(List<Qualifier> qualifiers, PropertySchema property)
    {
        var kind = TypeOf(property).Base switch
        {
            CimBaseType.Reference => "ref",
            CimBaseType.Object => "object",
            _ => null,
        };
        if (kind is not null && property.Class is { } className)
        {
            qualifiers.Add(Qualified("CIMTYPE", CimBaseType.String, new CimValue.String($"{kind}:{className}")));
        }
    }

    private static CimType TypeOf(PropertySchema property) =>
        property.Embedded ? new CimType(CimBaseType.Object, property.Type.IsArray) : property.Type;

    /// <summary>The properties of an instance, typed by their values, each name once.</summary>
    private static Signature Untyped(Instance instance)
    {
        var known = new HashSet<string>();
        return
        [
            .. instance.Properties
                .Where(p => known.Add(AsciiCase.ToLower(p.Name)))
                .Select(p => (p.Name, TypeOf(p.Value), new List<Qualifier>())),
        ];

        static CimType TypeOf(Value value) => value is Value.ArrayValue { Items: var items }
            ? CimType.ArrayOf(items is [var first, ..] ? BaseOf(first) : CimBaseType.String)
            : BaseOf(value);

        static CimBaseType BaseOf(Value value) => value switch
        {
            Value.DateTimeValue or Value.IntervalValue => CimBaseType.DateTime,
            Value.ReferenceValue => CimBaseType.Reference,
            Value.InstanceValue => CimBaseType.Object,
            _ => CimBaseType.String,
        };
    }

    private void Fill(InstanceType target, Instance source)
    {
        foreach (var (name, value) in source.Properties)
        {
            if (target.Class.Property(name) is { } property && ToCim(value, property.CimType) is { } converted)
            {
                try
                {
                    target.Set(name, converted);
                }
                catch (PropertyTypeException)
                {
                    // Stays NULL.
                }
            }
        }
    }

    private CimValue? ToCim(Value value, CimType type)
    {
        switch (value)
        {
            case Value.InstanceValue embedded:
                return new CimValue.Object(ObjectBlock.Instance(Instance(embedded.Instance)));

            case Value.ArrayValue array when type.Base == CimBaseType.Object:
                var items = new List<CimValue>();
                foreach (var item in array.Items)
                {
                    if ((item is Value.NullValue ? CimValue.Null.Instance : ToCim(item, CimBaseType.Object)) is not { } converted)
                    {
                        return null;
                    }

                    items.Add(converted);
                }

                return new CimValue.Array(items);

            default:
                // Without a NULL among numbers, which the encoding cannot have.
                return value.ToCim(type) is { } typed && typed.TryConform(type, out var conformed) ? conformed : null;
        }
    }
}
