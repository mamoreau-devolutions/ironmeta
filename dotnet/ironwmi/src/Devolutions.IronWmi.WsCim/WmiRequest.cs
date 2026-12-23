using System.Globalization;
using System.Text;
using Devolutions.IronWmi.WsMan;

namespace Devolutions.IronWmi.WsCim;

/// <summary>What an association query returns, like WQL <c>ASSOCIATORS OF</c> and <c>REFERENCES OF</c>.</summary>
public enum AssociationKind
{
    /// <summary>The instances associated with the object (<c>wsmb:AssociatedInstances</c>).</summary>
    Associators,

    /// <summary>The association instances that refer to the object (<c>wsmb:AssociationInstances</c>).</summary>
    References,
}

/// <summary>The optional conditions of an association query (DSP0227 8.2.1): each one left null is not applied.</summary>
public sealed record AssociationFilter
{
    /// <summary>The association class through which the instances are associated (associators only; for references,
    /// use <see cref="ResultClass"/>).</summary>
    public string? AssociationClass { get; init; }

    /// <summary>The role of the object in the association.</summary>
    public string? Role { get; init; }

    /// <summary>The class of the results: the associated class, or for references the association class.</summary>
    public string? ResultClass { get; init; }

    /// <summary>The role of the results in the association (associators only).</summary>
    public string? ResultRole { get; init; }
}

/// <summary>What each item of an enumeration holds (DSP0226 8.7, <c>w:EnumerationMode</c>).</summary>
public enum EnumerationMode
{
    /// <summary>The objects.</summary>
    Objects,

    /// <summary>The objects with their endpoint references (<c>EnumerateObjectAndEPR</c>).</summary>
    ObjectsAndReferences,

    /// <summary>Only the endpoint references (<c>EnumerateEPR</c>).</summary>
    References,
}

/// <summary>The options of an <c>Enumerate</c> (<see cref="WmiRequest.EnumerateWith"/>).</summary>
public sealed record EnumerateOptions
{
    /// <summary>The most items per response.</summary>
    public uint MaxElements { get; init; } = 32;

    /// <summary>Whether the <c>EnumerateResponse</c> already holds the first items (<c>w:OptimizeEnumeration</c>), saving
    /// a round trip.</summary>
    public bool Optimize { get; init; } = true;

    /// <summary>What each item holds.</summary>
    public EnumerationMode Mode { get; init; } = EnumerationMode.Objects;

    /// <summary>A WQL filter; null enumerates the class of the resource URI.</summary>
    public string? Wql { get; init; }

    /// <summary>How long the server keeps the enumeration context between pulls (<c>n:Expires</c>), in milliseconds.
    /// WinRM refuses it (<c>w:UnsupportedFeature</c>).</summary>
    public uint? ExpiresMs { get; init; }
}

/// <summary>
/// The options that make the WMI context of a call. For a CIM/WMI resource, Windows adds the options named
/// <c>wmi:&lt;name&gt;</c> to the <c>IWbemContext</c> of the call under <c>&lt;name&gt;</c>, and groups the values of
/// the options named <c>wmiarray:&lt;name&gt;</c> into an array.
/// </summary>
public static class WmiOption
{
    /// <summary>The <c>wmi:</c> option for the WMI context property <paramref name="name"/>
    /// (<c>__ProviderArchitecture</c>, say), typed from its value.</summary>
    public static WsOption Int(string name, int value) =>
        WsOption.Typed($"wmi:{name}", value.ToString(CultureInfo.InvariantCulture), "xs:int");

    /// <summary>The <c>wmi:</c> option for a boolean WMI context property.</summary>
    public static WsOption Bool(string name, bool value) =>
        WsOption.Typed($"wmi:{name}", value ? "true" : "false", "xs:boolean");

    /// <summary>The <c>wmi:</c> option for a string WMI context property.</summary>
    public static WsOption String(string name, string value) => WsOption.Typed($"wmi:{name}", value, "xs:string");

    /// <summary>The <c>wmiarray:</c> options, one for each item, for a WMI context property that is an array of strings, such
    /// as the <c>LocalPort</c> of a new <c>MSFT_NetFirewallRule</c>.</summary>
    public static IEnumerable<WsOption> Strings(string name, IEnumerable<string> values) =>
        values.Select(value => WsOption.Typed($"wmiarray:{name}", value, "xs:string"));
}

/// <summary>The WS-Management requests on WMI classes, instances and events ([MS-WSMV] 3.1.4).</summary>
public static class WmiRequest
{
    /// <summary>The filter dialect of WQL queries ([MS-WSMV] 2.2.4.15).</summary>
    public const string WqlDialect = "http://schemas.microsoft.com/wbem/wsman/1/WQL";

    /// <summary>The resource URI prefix of WMI classes ([MS-WSMV] 2.2.4.40).</summary>
    public const string WmiResourcePrefix = "http://schemas.microsoft.com/wbem/wsman/1/wmi/";

    /// <summary>The resource URI of class definitions in CIM-XML ([MS-WSMV] 3.1.4.1.38, DSP0227 15.4).</summary>
    public const string CimXmlSchemaUri = "http://schemas.dmtf.org/wbem/cim-xml/2/cim-schema/2/*";

    /// <summary>The association query dialect of the WS-Management CIM binding (DSP0227 8.2), which WinRM supports on CIM
    /// resource URIs ([MS-WSMV] 3.1.4.1.13).</summary>
    public const string AssociationDialect = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding/associationFilter";

    /// <summary>The namespace of the WS-Management CIM binding elements (<c>wsmb</c>).</summary>
    public const string CimBinding = "http://schemas.dmtf.org/wbem/wsman/1/cimbinding.xsd";

    /// <summary>
    /// The resource URI of a WMI class: <paramref name="ns"/> with <c>\</c> or <c>/</c> separators, such as
    /// <c>root\cimv2</c>. A class of <c>*</c> addresses the whole namespace, as WQL enumerations need.
    /// </summary>
    public static string WmiResourceUri(string ns, string className) =>
        $"{WmiResourcePrefix}{ns.Replace('\\', '/').Trim('/')}/{className}";

    /// <summary>The namespace (<c>root\cimv2</c>) of the resource URI of a WMI class; null for another URI.</summary>
    public static string? NamespaceOf(string resourceUri)
    {
        ArgumentNullException.ThrowIfNull(resourceUri);
        var end = resourceUri.LastIndexOf('/');
        return resourceUri.StartsWith(WmiResourcePrefix, StringComparison.Ordinal) && end > WmiResourcePrefix.Length
            ? resourceUri[WmiResourcePrefix.Length..end].Replace('/', '\\')
            : null;
    }

    /// <summary>WS-Transfer <c>Get</c> of the definition of <paramref name="className"/> in <paramref name="ns"/>
    /// (<c>root\cimv2</c>), in CIM-XML, with its qualifiers and inherited properties.</summary>
    public static Request GetClass(string ns, string className)
    {
        var request = Request.Make(
            CimXmlSchemaUri,
            Actions.Get,
            [("__cimnamespace", ns.Replace('\\', '/').Trim('/')), ("ClassName", className)],
            "");
        request.Options =
        [
            new WsOption("IncludeQualifiers", "true"),
            new WsOption("IncludeInheritedElements", "true"),
        ];
        return request;
    }

    /// <summary>WS-Enumeration <c>Enumerate</c> of the WQL query <paramref name="query"/> in <paramref name="ns"/>, with
    /// the first <paramref name="maxElements"/> results in the response (<c>w:OptimizeEnumeration</c>).</summary>
    public static Request EnumerateWql(string ns, string query, uint maxElements) =>
        Request.Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Request.Num(maxElements)}</w:MaxElements><w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></n:Enumerate>");

    /// <summary>WS-Enumeration <c>Enumerate</c> of the instances associated with <paramref name="obj"/>, or of the
    /// associations that refer to it, in <paramref name="ns"/> (DSP0227 8.2).</summary>
    public static Request EnumerateAssociated(
        string ns,
        Reference obj,
        AssociationKind kind,
        AssociationFilter filter,
        uint maxElements)
    {
        var conditions = new StringBuilder();
        void Condition(string name, string? value)
        {
            if (value is not null)
            {
                conditions.Append("<b:").Append(name).Append('>').Append(Xml.Escape(value))
                    .Append("</b:").Append(name).Append('>');
            }
        }

        string element;
        if (kind == AssociationKind.Associators)
        {
            Condition("AssociationClassName", filter.AssociationClass);
            Condition("Role", filter.Role);
            Condition("ResultClassName", filter.ResultClass);
            Condition("ResultRole", filter.ResultRole);
            element = "AssociatedInstances";
        }
        else
        {
            Condition("ResultClassName", filter.ResultClass);
            Condition("Role", filter.Role);
            element = "AssociationInstances";
        }

        return Request.Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Request.Num(maxElements)}</w:MaxElements><w:Filter Dialect=\"{AssociationDialect}\"><b:{element} xmlns:b=\"{CimBinding}\"><b:Object>{obj.EprXml()}</b:Object>{conditions}</b:{element}></w:Filter></n:Enumerate>");
    }

    /// <summary><see cref="EnumerateWql"/> in <c>EnumerateObjectAndEPR</c> mode (DSP0226 8.7, [MS-WSMV] 3.1.4.1.17):
    /// each item also carries the endpoint reference of its instance, in <see cref="Instance.Reference"/>.</summary>
    public static Request EnumerateWqlWithReferences(string ns, string query, uint maxElements) =>
        Request.Make(
            WmiResourceUri(ns, "*"),
            Actions.Enumerate,
            null,
            $"<n:Enumerate><w:OptimizeEnumeration/><w:MaxElements>{Request.Num(maxElements)}</w:MaxElements><w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode><w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></n:Enumerate>");

    /// <summary>WS-Enumeration <c>Enumerate</c> at <paramref name="resourceUri"/> with <paramref name="options"/>; for a
    /// WQL filter, the resource URI is the all-classes one of the namespace (<c>WmiResourceUri(ns, "*")</c>).</summary>
    public static Request EnumerateWith(string resourceUri, EnumerateOptions options)
    {
        var body = new StringBuilder("<n:Enumerate>");
        if (options.ExpiresMs is { } ms)
        {
            body.Append("<n:Expires>").Append(Request.Duration(ms)).Append("</n:Expires>");
        }

        if (options.Optimize)
        {
            body.Append("<w:OptimizeEnumeration/><w:MaxElements>").Append(Request.Num(options.MaxElements))
                .Append("</w:MaxElements>");
        }

        switch (options.Mode)
        {
            case EnumerationMode.ObjectsAndReferences:
                body.Append("<w:EnumerationMode>EnumerateObjectAndEPR</w:EnumerationMode>");
                break;
            case EnumerationMode.References:
                body.Append("<w:EnumerationMode>EnumerateEPR</w:EnumerationMode>");
                break;
            default:
                break;
        }

        if (options.Wql is not null)
        {
            body.Append("<w:Filter Dialect=\"").Append(WqlDialect).Append("\">").Append(Xml.Escape(options.Wql))
                .Append("</w:Filter>");
        }

        body.Append("</n:Enumerate>");
        return Request.Make(resourceUri, Actions.Enumerate, null, body.ToString());
    }

    /// <summary>WS-Eventing <c>Subscribe</c> to the WQL event query <paramref name="query"/> in <paramref name="ns"/> (the
    /// all-classes resource URI, DSP0227 10.2.1.1), with pull delivery: read the events with <see cref="PullEvents"/>,
    /// end with <see cref="Unsubscribe"/>.</summary>
    public static Request SubscribeWql(string ns, string query) => SubscribeWqlExpiring(ns, query, null);

    /// <summary><see cref="SubscribeWql"/> for a subscription that ends after <paramref name="expiresMs"/> milliseconds
    /// unless renewed (<see cref="Renew"/>); null lets the server choose.</summary>
    public static Request SubscribeWqlExpiring(string ns, string query, uint? expiresMs)
    {
        var expires = expiresMs is { } ms ? $"<e:Expires>{Request.Duration(ms)}</e:Expires>" : "";
        return Request.Make(
            WmiResourceUri(ns, "*"),
            Actions.Subscribe,
            null,
            $"<e:Subscribe xmlns:e=\"{Ns.Eventing}\"><e:Delivery Mode=\"{Request.PullDelivery}\"></e:Delivery>{expires}<w:Filter Dialect=\"{WqlDialect}\">{Xml.Escape(query)}</w:Filter></e:Subscribe>");
    }

    /// <summary>The custom action that calls <paramref name="method"/> on the class at <paramref name="resourceUri"/> (no
    /// selectors: a static method) or on one of its instances, with the input parameters <paramref name="parameters"/>
    /// ([MS-WSMV] 3.1.4.1.32).</summary>
    public static Request Invoke(
        string resourceUri,
        IReadOnlyList<(string Name, string Value)>? selectors,
        string method,
        IReadOnlyList<(string Name, Value Value)> parameters)
    {
        var body = CimXml.PropertiesXml($"{method}_INPUT", resourceUri, parameters);
        var request = Request.Make(resourceUri, $"{resourceUri}/{method}", selectors, body);

        // Without this option (which PowerShell's CIM cmdlets send), WMI rejects embedded instances in input parameters
        // with "invalid parameter".
        request.Options = [new WsOption("msftwinrm:UsePreciseArrays", "true")];
        return request;
    }
}
