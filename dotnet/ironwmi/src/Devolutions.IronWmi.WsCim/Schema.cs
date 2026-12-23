using Devolutions.IronWmi.Wmio;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WsCim;

/// <summary>A property or a method parameter.</summary>
public sealed record PropertySchema
{
    /// <summary>The name.</summary>
    public string Name { get; init; } = "";

    /// <summary>The type.</summary>
    public CimType Type { get; init; }

    /// <summary>The class of a reference (<c>REFERENCECLASS</c>), or of an embedded instance (<c>EmbeddedInstance</c>
    /// qualifier).</summary>
    public string? Class { get; init; }

    /// <summary>An embedded object or instance (<c>EmbeddedObject</c> / <c>EmbeddedInstance</c> qualifier on a
    /// string).</summary>
    public bool Embedded { get; init; }

    /// <summary>The <c>key</c> qualifier.</summary>
    public bool Key { get; init; }

    /// <summary>The <c>In</c> qualifier of a method parameter.</summary>
    public bool Input { get; set; }

    /// <summary>The <c>Out</c> qualifier of a method parameter.</summary>
    public bool Output { get; set; }
}

/// <summary>A method: its return type and parameters.</summary>
public sealed record MethodSchema
{
    /// <summary>The name.</summary>
    public string Name { get; init; } = "";

    /// <summary>The return type; null for <c>void</c>.</summary>
    public CimType? ReturnType { get; init; }

    /// <summary>The parameters.</summary>
    public List<PropertySchema> Parameters { get; init; } = [];

    /// <summary>The <c>static</c> qualifier.</summary>
    public bool IsStatic { get; init; }

    /// <summary>The output parameters of a call (<c>Method_OUTPUT</c>) typed with this method, <c>ReturnValue</c>
    /// first.</summary>
    public List<(string Name, CimValue? Value)> TypeOutput(Instance output)
    {
        var values = new List<(string Name, CimValue? Value)>();
        if (ReturnType is { } type && output.Get("ReturnValue") is { } value)
        {
            values.Add(("ReturnValue", value.ToCim(type)));
        }

        values.AddRange(Schema.TypeValues(Parameters.Where(p => p.Output), output));
        return values;
    }
}

/// <summary>A class definition.</summary>
public sealed record ClassSchema
{
    /// <summary>The name.</summary>
    public string Name { get; init; } = "";

    /// <summary>The superclass, if any.</summary>
    public string? Superclass { get; init; }

    /// <summary>The properties.</summary>
    public List<PropertySchema> Properties { get; init; } = [];

    /// <summary>The methods.</summary>
    public List<MethodSchema> Methods { get; init; } = [];

    /// <summary>
    /// The definition of a class read over DCOM (an [MS-WMIO] class object), in the form WinRM gives it: the keys and the
    /// classes of references and embedded objects from their qualifiers (an embedded object typed as a string, as WinRM
    /// declares it), the parameters of each method from its signatures (<c>ReturnValue</c> giving the return type), the
    /// properties sorted by name.
    /// </summary>
    public static ClassSchema FromClass(ClassType classType)
    {
        static bool Has(IEnumerable<Qualifier> qualifiers, string name) =>
            Qualifier.Find(qualifiers, name) is { } q && !q.Value.Equals(new CimValue.Boolean(false));

        static PropertySchema Describe(Property property, bool input, bool output)
        {
            // CIMTYPE is `ref:Class` for a typed reference, `object:Class` for an embedded instance.
            var cimType = Qualifier.Find(property.Qualifiers, "CIMTYPE")?.Value is CimValue.String text ? text.Value : null;
            var colon = cimType?.IndexOf(':', StringComparison.Ordinal) ?? -1;
            var embedded = cimType?.StartsWith("object:", StringComparison.Ordinal) == true;
            return new PropertySchema
            {
                Name = property.Name,

                // WinRM declares an embedded instance as a string with an EmbeddedInstance qualifier.
                Type = embedded ? new CimType(CimBaseType.String, property.CimType.IsArray) : property.CimType,
                Embedded = embedded,
                Class = colon >= 0 ? cimType![(colon + 1)..] : null,
                Key = Has(property.Qualifiers, "key"),
                Input = input,
                Output = output,
            };
        }

        // The parameters of a method signature, in declaration order.
        static IEnumerable<Property> Signature(ObjectBlock? block) =>
            block?.AsClass()?.Current.Class.Properties.OrderBy(p => p.DeclarationOrder) ?? Enumerable.Empty<Property>();

        var current = classType.Current;
        var methods = new List<MethodSchema>();
        foreach (var method in current.Methods)
        {
            var parameters = Signature(method.Input).Select(p => Describe(p, true, false)).ToList();
            CimType? returnType = null;
            foreach (var property in Signature(method.Output))
            {
                if (AsciiCase.Equals(property.Name, "ReturnValue"))
                {
                    returnType = property.CimType;
                }
                else if (parameters.Find(p => AsciiCase.Equals(p.Name, property.Name)) is { } both)
                {
                    both.Output = true;
                }
                else
                {
                    parameters.Add(Describe(property, false, true));
                }
            }

            methods.Add(new MethodSchema
            {
                Name = method.Name,
                ReturnType = returnType,
                Parameters = parameters,
                IsStatic = Has(method.Qualifiers, "static"),
            });
        }

        return new ClassSchema
        {
            Name = classType.Name ?? "",
            Superclass = current.Class.Derivation.Count > 0 ? current.Class.Derivation[0] : null,
            Properties = current.Class.Properties
                .OrderBy(p => AsciiCase.ToLower(p.Name), StringComparer.Ordinal)
                .Select(p => Describe(p, false, false))
                .ToList(),
            Methods = methods,
        };
    }

    /// <summary>The class of a <c>CLASS</c> element.</summary>
    /// <exception cref="WsManException">The element lacks a name, or holds an unknown type.</exception>
    public static ClassSchema FromElement(Element element)
    {
        var properties = new List<PropertySchema>();
        var methods = new List<MethodSchema>();
        foreach (var child in element.Children)
        {
            if (child.Name == "METHOD")
            {
                var parameters = new List<PropertySchema>();
                foreach (var parameter in child.Children)
                {
                    if (Schema.Property(parameter) is { } p)
                    {
                        parameters.Add(p);
                    }
                }

                methods.Add(new MethodSchema
                {
                    Name = child.Attribute("NAME") ?? "",
                    ReturnType = child.Attribute("TYPE") is { } type && Schema.BaseType(type) is { } b
                        ? CimType.Scalar(b)
                        : null,
                    Parameters = parameters,
                    IsStatic = Schema.Flag(child, "static"),
                });
            }
            else if (Schema.Property(child) is { } property)
            {
                properties.Add(property);
            }
        }

        return new ClassSchema
        {
            Name = element.Attribute("NAME") ?? throw WsManException.Protocol("CLASS without NAME"),
            Superclass = element.Attribute("SUPERCLASS"),
            Properties = properties,
            Methods = methods,
        };
    }

    /// <summary>The property <paramref name="name"/> (ASCII case-insensitive).</summary>
    public PropertySchema? Property(string name) => Properties.Find(p => AsciiCase.Equals(p.Name, name));

    /// <summary>The method <paramref name="name"/> (ASCII case-insensitive).</summary>
    public MethodSchema? Method(string name) => Methods.Find(m => AsciiCase.Equals(m.Name, name));

    /// <summary>The names of the key properties.</summary>
    public IEnumerable<string> Keys() => Properties.Where(p => p.Key).Select(p => p.Name);

    /// <summary>The properties of <paramref name="instance"/> typed with this class, in class order; properties the
    /// instance does not carry are left out (a WQL query that selects properties), NULLs and untypable values are
    /// null.</summary>
    public List<(string Name, CimValue? Value)> TypeInstance(Instance instance) => Schema.TypeValues(Properties, instance);
}

/// <summary>An instance whose values are typed with its class.</summary>
public sealed record TypedInstance
{
    /// <summary>The class name.</summary>
    public string ClassName { get; init; } = "";

    /// <summary>The properties in class order; null for a NULL or an embedded object.</summary>
    public List<(string Name, CimValue? Value)> Properties { get; init; } = [];

    /// <summary><paramref name="instance"/> typed with <paramref name="classSchema"/>.</summary>
    public static TypedInstance New(ClassSchema classSchema, Instance instance) => new()
    {
        ClassName = classSchema.Name,
        Properties = classSchema.TypeInstance(instance),
    };

    /// <summary>The value of the property <paramref name="name"/> (ASCII case-insensitive).</summary>
    public CimValue? Get(string name)
    {
        foreach (var (n, v) in Properties)
        {
            if (AsciiCase.Equals(n, name))
            {
                return v;
            }
        }

        return null;
    }
}

/// <summary>Class definitions in CIM-XML (DSP0201), as WinRM returns them for <see cref="WmiRequest.GetClass"/>, and the
/// typing of <see cref="Instance"/> values with them.</summary>
public static class Schema
{
    /// <summary>The CIM-XML name of a type (<c>uint32</c>, <c>datetime</c>, <c>reference</c>), with <c>[]</c> for an
    /// array.</summary>
    public static string CimTypeName(CimType type)
    {
        var name = type.Base switch
        {
            CimBaseType.Boolean => "boolean",
            CimBaseType.String => "string",
            CimBaseType.Char16 => "char16",
            CimBaseType.Uint8 => "uint8",
            CimBaseType.Sint8 => "sint8",
            CimBaseType.Uint16 => "uint16",
            CimBaseType.Sint16 => "sint16",
            CimBaseType.Uint32 => "uint32",
            CimBaseType.Sint32 => "sint32",
            CimBaseType.Uint64 => "uint64",
            CimBaseType.Sint64 => "sint64",
            CimBaseType.Real32 => "real32",
            CimBaseType.Real64 => "real64",
            CimBaseType.DateTime => "datetime",
            CimBaseType.Reference => "reference",
            CimBaseType.Object => "object",
            _ => throw new ArgumentOutOfRangeException(nameof(type)),
        };
        return type.IsArray ? name + "[]" : name;
    }

    /// <summary>The class named after <c>FROM</c> in a WQL query.</summary>
    public static string? WqlClass(string query)
    {
        var words = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        for (var i = 0; i < words.Length; i++)
        {
            if (AsciiCase.Equals(words[i], "from"))
            {
                return i + 1 < words.Length ? words[i + 1] : null;
            }
        }

        return null;
    }

    /// <summary>
    /// The properties that a WQL query selects; null for all of them (<c>SELECT *</c>, <c>ASSOCIATORS OF</c>).
    /// </summary>
    public static IReadOnlyList<string>? WqlProperties(string query)
    {
        ArgumentNullException.ThrowIfNull(query);
        var words = query.Split((char[]?)null, StringSplitOptions.RemoveEmptyEntries);
        if (words.Length == 0 || !AsciiCase.Equals(words[0], "select"))
        {
            return null;
        }

        var list = string.Join(' ', words.Skip(1).TakeWhile(w => !AsciiCase.Equals(w, "from")));
        var names = list.Split(',', StringSplitOptions.TrimEntries | StringSplitOptions.RemoveEmptyEntries);
        return names.Contains("*") ? null : names;
    }

    /// <summary>The class definition in the response of <see cref="WmiRequest.GetClass"/>.</summary>
    /// <exception cref="WsManException">The response is a fault, or holds no well-formed class.</exception>
    public static ClassSchema DecodeClass(string document)
    {
        static Element? Find(Element element)
        {
            // Recursion bounded by Xml.MaxDepth.
            if (element.Name == "CLASS")
            {
                return element;
            }

            foreach (var child in element.Children)
            {
                if (Find(child) is { } found)
                {
                    return found;
                }
            }

            return null;
        }

        var body = Response.Body(document);
        return ClassSchema.FromElement(Find(body) ?? throw WsManException.Protocol("no CLASS in the response"));
    }

    internal static CimBaseType? BaseType(string name) => name switch
    {
        "boolean" => CimBaseType.Boolean,
        "string" => CimBaseType.String,
        "char16" => CimBaseType.Char16,
        "uint8" => CimBaseType.Uint8,
        "sint8" => CimBaseType.Sint8,
        "uint16" => CimBaseType.Uint16,
        "sint16" => CimBaseType.Sint16,
        "uint32" => CimBaseType.Uint32,
        "sint32" => CimBaseType.Sint32,
        "uint64" => CimBaseType.Uint64,
        "sint64" => CimBaseType.Sint64,
        "real32" => CimBaseType.Real32,
        "real64" => CimBaseType.Real64,
        "datetime" => CimBaseType.DateTime,
        "reference" => CimBaseType.Reference,
        "object" => CimBaseType.Object,
        _ => null,
    };

    /// <summary>The value of the qualifier <paramref name="name"/>: <c>""</c> for a qualifier without value.</summary>
    private static string? QualifierValue(Element element, string name)
    {
        foreach (var q in element.ChildrenNamed("QUALIFIER"))
        {
            if (q.Attribute("NAME") is { } n && AsciiCase.Equals(n, name))
            {
                return q.Child("VALUE")?.Text.Trim() ?? "";
            }
        }

        return null;
    }

    internal static bool Flag(Element element, string name) =>
        QualifierValue(element, name) is { } value && !AsciiCase.Equals(value, "false");

    internal static PropertySchema? Property(Element element)
    {
        bool array;
        bool reference;
        switch (element.Name)
        {
            case "PROPERTY" or "PARAMETER":
                (array, reference) = (false, false);
                break;
            case "PROPERTY.ARRAY" or "PARAMETER.ARRAY":
                (array, reference) = (true, false);
                break;
            case "PROPERTY.REFERENCE" or "PARAMETER.REFERENCE":
                (array, reference) = (false, true);
                break;
            case "PARAMETER.REFARRAY":
                (array, reference) = (true, true);
                break;
            default:
                return null;
        }

        var name = element.Attribute("NAME") ?? throw WsManException.Protocol($"{element.Name} without NAME");
        CimBaseType type;
        if (reference)
        {
            type = CimBaseType.Reference;
        }
        else
        {
            var typeName = element.Attribute("TYPE") ?? element.Attribute("PARAMTYPE") ?? "string";
            type = BaseType(typeName) ?? throw WsManException.Protocol($"unknown CIM type {typeName}");
        }

        var embeddedInstance = QualifierValue(element, "EmbeddedInstance");
        return new PropertySchema
        {
            Name = name,
            Type = new CimType(type, array),
            Class = element.Attribute("REFERENCECLASS") ?? embeddedInstance,
            Embedded = embeddedInstance is not null || Flag(element, "EmbeddedObject"),
            Key = Flag(element, "key"),
            Input = Flag(element, "In"),
            Output = Flag(element, "Out"),
        };
    }

    internal static List<(string Name, CimValue? Value)> TypeValues(IEnumerable<PropertySchema> schema, Instance instance)
    {
        // As Instance.Get finds them: the first, whatever the case.
        var properties = new Dictionary<string, Value>(StringComparer.Ordinal);
        foreach (var (name, value) in instance.Properties)
        {
            properties.TryAdd(AsciiCase.ToLower(name), value);
        }

        var values = new List<(string Name, CimValue? Value)>();
        foreach (var p in schema)
        {
            if (!properties.TryGetValue(AsciiCase.ToLower(p.Name), out var value))
            {
                continue;
            }

            var typed = value is Value.InstanceValue || p.Embedded ? null : value.ToCim(p.Type);
            values.Add((p.Name, typed));
        }

        return values;
    }
}

/// <summary>ASCII case folding, as Rust's <c>eq_ignore_ascii_case</c> and <c>to_ascii_lowercase</c> do it.</summary>
internal static class AsciiCase
{
    public static bool Equals(string a, string b)
    {
        if (a.Length != b.Length)
        {
            return false;
        }

        for (var i = 0; i < a.Length; i++)
        {
            if (Lower(a[i]) != Lower(b[i]))
            {
                return false;
            }
        }

        return true;
    }

    public static string ToLower(string s) => string.Create(s.Length, s, static (span, source) =>
    {
        for (var i = 0; i < source.Length; i++)
        {
            span[i] = Lower(source[i]);
        }
    });

    private static char Lower(char c) => c is >= 'A' and <= 'Z' ? (char)(c + 32) : c;
}
