using System.Xml.Linq;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Adws;

/// <summary>
/// What a proxy between a client and a server lets through, in one session: requests and custom actions, by the rules of a
/// <see cref="Policy"/>.
/// </summary>
/// <remarks>
/// Only messages whose action is known go on. They are the ones of the client, but for the address of the server. With rules on
/// names, attributes or controls, they must also have a known shape, and name objects by their DN.
/// </remarks>
public sealed class AdwsRules
{
    private const string Management = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    private const string ManagementFaultAction = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";

    /// <summary>The namespace of the error for an action that a service does not have.</summary>
    private const string AddressingErrors = "http://schemas.xmlsoap.org/ws/2004/08/addressing";

    /// <summary>The texts of a server that can name any object.</summary>
    private static readonly string[] FaultTexts =
        ["MatchedDN", "Referral", "ExtendedErrorMessage", "Error", "ShortError"];

    private readonly Policy _policy;
    private readonly AdwsService _service;
    private readonly string _address;

    /// <summary>There are rules on what an answer may have.</summary>
    private readonly bool _filters;

    /// <summary>There are rules on what a request names, not only on what it does.</summary>
    private readonly bool _hasNames;

    /// <param name="policy">The rules.</param>
    /// <param name="service">The service that the session is with.</param>
    /// <param name="address">Its address at the server: <see cref="AdwsServices.GetAddress"/>.</param>
    public AdwsRules(Policy policy, AdwsService service, string address)
    {
        ArgumentNullException.ThrowIfNull(policy);
        ArgumentNullException.ThrowIfNull(address);
        (_policy, _service, _address) = (policy, service, address);
        _filters = policy.Subtrees.Count > 0 || policy.HiddenAttributes.Count > 0;
        _hasNames = _filters || policy.DeniedControls.Count > 0;
    }

    /// <summary>
    /// Decides on the envelope of a request, which gets the address of the server: null to send it there, or the envelope to
    /// answer the client with.
    /// </summary>
    /// <exception cref="WireFormatException">
    /// It has no single action, address or body: end the session.
    /// </exception>
    public XElement? Check(XElement envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);

        // What it says must not depend on who reads it, so there is one of each.
        var header = Single(envelope, SoapMessage.Soap + "Header");
        Single(envelope, SoapMessage.Soap + "Body");
        Single(header, SoapMessage.Addressing + "Action");
        Single(header, SoapMessage.Addressing + "To").Value = _address;
        if (header.Elements(SoapMessage.Addressing + "MessageID").Skip(1).Any())
        {
            throw new WireFormatException("the message has several identifiers");
        }

        var message = SoapMessage.FromElement(envelope);
        Refusal? refusal;
        try
        {
            if (_hasNames)
            {
                AdwsShape.Check(envelope);
                WriteFilter(envelope);
            }

            refusal = _service is AdwsService.AccountManagement or AdwsService.TopologyManagement
                ? CheckAction(message)
                : CheckRequest(message);
        }
        catch (WireFormatException e)
        {
            refusal = new(
                new("Sender", "InvalidRequest", e.Message),
                SoapMessage.ActiveDirectory,
                AdwsProtocol.DataFaultAction);
        }

        if (refusal is null)
        {
            return null;
        }

        var answer = SoapMessage.Response(refusal.Action, message.MessageId);
        answer.Body.Add(refusal.Fault.ToElement(refusal.Namespace));
        return answer.ToElement();
    }

    /// <summary>Removes what the client may not see from the envelope of an answer.</summary>
    /// <exception cref="WireFormatException">The proxy cannot read it: end the session.</exception>
    public void Clean(XElement envelope)
    {
        ArgumentNullException.ThrowIfNull(envelope);
        if (!_filters)
        {
            return;
        }

        var body = Single(envelope, SoapMessage.Soap + "Body");
        var enumeration = AdwsProtocol.Enumeration;
        var access = AdwsProtocol.DirectoryAccess;
        if (_policy.Subtrees.Count > 0)
        {
            body.Elements(SoapMessage.Soap + "Fault").Descendants()
                .Where(element => FaultTexts.Contains(element.Name.LocalName))
                .Remove();
            body.Elements().Where(element => element.Name.Namespace == AdwsContract.Namespace).Descendants()
                .Where(element => element.Element(AdwsContract.Namespace + "DistinguishedName") is { } dn
                    && !_policy.IsInSubtrees(dn.Value.Trim()))
                .Remove();
        }

        // The object of a Get is in the body itself.
        var objects = body.Elements(enumeration + "PullResponse").Elements(enumeration + "Items").Elements()
            .Concat(body.Elements())
            .Where(element => element.Name.Namespace == AdwsProtocol.Data);
        foreach (var found in objects.ToList())
        {
            if (See(new(AdwsObject.FromElement(found).Entry.ObjectName, [])) is null)
            {
                found.Remove();
            }
            else
            {
                CleanAttributes(found);
            }
        }

        foreach (var part in body.Elements(access + "BaseObjectSearchResponse").Elements(access + "PartialAttribute"))
        {
            CleanAttributes(part);
        }
    }

    private static XElement Single(XElement parent, XName name)
    {
        var found = parent.Elements(name).Take(2).ToList();
        return found.Count == 1 ? found[0] : throw new WireFormatException($"the message has not one {name.LocalName}");
    }

    /// <summary>Writes the filter of a search as the proxy has read it.</summary>
    private static void WriteFilter(XElement envelope)
    {
        var filter = envelope.Elements(SoapMessage.Soap + "Body")
            .Elements(AdwsProtocol.Enumeration + "Enumerate")
            .Elements(AdwsProtocol.Enumeration + "Filter")
            .Elements(AdwsProtocol.LdapQuery + "LdapQuery")
            .Elements(AdwsProtocol.LdapQuery + "Filter")
            .FirstOrDefault();
        if (filter is null)
        {
            return;
        }

        try
        {
            filter.Value = Filter.Parse(filter.Value.Trim()).ToString();
        }
        catch (FormatException e)
        {
            throw new WireFormatException("the filter is not valid", e);
        }
    }

    private static Refusal NoAction() => new(
        new("Sender", "ActionNotSupported", "The proxy does not know this action."),
        AddressingErrors,
        AdwsProtocol.AddressingFaultAction);

    /// <summary>Whether a name has the end of a GUID or of a SID in it, as in <c>&lt;GUID=...&gt;;CN=a</c>.</summary>
    private static bool HasGuid(string name) =>
        name.Split('>').Skip(1).Any(rest => rest.TrimStart().StartsWith(';'));

    private static SearchRequest Read(string target) =>
        new(target, SearchScope.BaseObject, new Filter.Present("objectClass"));

    /// <summary>The groups or the members of an object, with what the answer says of each.</summary>
    private static SearchRequest ReadLinks(string target, string links)
    {
        string[] names = [links, "name", "objectClass", "objectGUID", "objectSid", "sAMAccountName", "groupType"];
        return new(target, SearchScope.BaseObject, new Filter.And([.. names.Select(name => new Filter.Present(name))]));
    }

    /// <summary>
    /// What can say anything of any part of the directory: <c>anr</c> is refused as soon as an attribute is hidden.
    /// </summary>
    private static SearchRequest ReadAll() => new("", SearchScope.WholeSubtree, new Filter.Present("anr"));

    private static ModifyRequest Write(string target, string attribute) => new(target, [Change.Replace(attribute)]);

    /// <summary>
    /// What a request does, in LDAP, and its controls. A page says nothing more than the search did, but for its controls.
    /// </summary>
    private static (ProtocolOp[] Operations, IReadOnlyList<Control> Controls) ToLdap(AdwsRequest request)
    {
        switch (request)
        {
            case AdwsRequest.Get get:
                return ([Read(get.Reference)], get.Controls);
            case AdwsRequest.Put put:
                var modify = new ModifyRequest(put.Reference, put.Changes);
                if (put.NewRdn is not { } rdn)
                {
                    // One that changes nothing is still a change.
                    return ([modify], put.Controls);
                }

                var rename = new ModifyDnRequest(put.Reference, rdn, true, put.NewParent);
                return (put.Changes.Count > 0 ? [modify, rename] : [rename], put.Controls);
            case AdwsRequest.Create create:
                return ([new AddRequest($"{create.Rdn},{create.Parent}", create.Attributes)], create.Controls);
            case AdwsRequest.Delete delete:
                return ([new DelRequest(delete.Reference)], delete.Controls);
            case AdwsRequest.Enumerate search:
                return (
                    [search.ToSearch(search.Base ?? "")],
                    search.Sort is null ? [] : [Control.Create(new SortRequest(search.Sort), false)]);
            case AdwsRequest.Pull pull:
                return ([Read("")], pull.Controls);
            default:
                return ([], []);
        }
    }

    private Refusal? CheckRequest(SoapMessage message)
    {
        AdwsService? service = message.Action switch
        {
            AdwsProtocol.GetAction or AdwsProtocol.PutAction or AdwsProtocol.DeleteAction => AdwsService.Resource,
            AdwsProtocol.CreateAction => AdwsService.ResourceFactory,
            AdwsProtocol.EnumerateAction or AdwsProtocol.PullAction or AdwsProtocol.ReleaseAction =>
                AdwsService.Enumeration,
            _ => null,
        };
        if (service != _service)
        {
            return NoAction();
        }

        if (_policy.IsEmpty)
        {
            return null;
        }

        var (operations, controls) = ToLdap(AdwsRequest.Read(message)!);
        var error = operations.Select(operation => ErrorOf(operation, controls)).FirstOrDefault(e => e is not null);
        return error is null
            ? null
            : new(
                new("Sender", "AccessDenied", "The proxy refused the operation.") { Detail = error.ToDetail() },
                Management,
                ManagementFaultAction);
    }

    /// <summary>What each custom action does, in LDAP.</summary>
    private Refusal? CheckAction(SoapMessage message)
    {
        Refusal? refusal = null;
        var isKnown = Is<GroupMembersAction>(action => ReadLinks(action.Group, "member"))
            || Is<DirectGroupsAction>(action => ReadLinks(action.Principal, "memberOf"))
            || Is<AuthorizationGroupsAction>(action => ReadLinks(action.Principal, "memberOf"))
            || Is<TranslateNamesAction>(_ => ReadAll())
            || Is<DomainAction>(_ => ReadAll())
            || Is<ForestAction>(_ => ReadAll())
            || Is<DomainControllersAction>(_ => ReadAll())
            || Is<VersionAction>(_ => Read(""))
            || Is<SetPasswordAction>(action => Write(action.Account, "unicodePwd"))
            || Is<ChangePasswordAction>(action => Write(action.Account, "unicodePwd"))
            || Is<MoveOperationMasterRoleAction>(_ => Write("", "fSMORoleOwner"))
            || Is<ChangeOptionalFeatureAction>(action => Write(action.Scope, "msDS-EnabledFeature"));
        return isKnown ? refusal : NoAction();

        bool Is<T>(Func<T, ProtocolOp> toLdap)
            where T : AdwsAction, new()
        {
            var kind = new T();
            if (kind.Service != _service || message.Action != kind.Uri)
            {
                return false;
            }

            if (_policy.IsEmpty)
            {
                return true;
            }

            AdwsActionError? error;
            try
            {
                error = ErrorOf(toLdap(AdwsAction.TryRead<T>(message)!), []) is { } details
                    ? new(details.Message) { DirectoryError = details }
                    : null;
            }
            catch (WireFormatException e)
            {
                error = new(e.Message);
            }

            refusal = error is null
                ? null
                : new(kind.Refuse(error), AdwsContract.Namespace, AdwsProtocol.DataFaultAction);
            return true;
        }
    }

    /// <summary>Why the policy refuses an operation; null when it does not.</summary>
    private AdwsDirectoryError? ErrorOf(ProtocolOp operation, IReadOnlyList<Control> controls)
    {
        // An answer does not always say of which object it is: one that is read through an attribute could be anywhere. And a
        // server goes by the GUID before a name, wherever that is.
        var isElsewhere = controls.Any(control => control.ControlType == Asq.Oid)
            || operation switch
            {
                SearchRequest search => HasGuid(search.BaseObject),
                ModifyRequest modify => HasGuid(modify.Object),
                AddRequest add => HasGuid(add.Entry),
                DelRequest delete => HasGuid(delete.Entry),
                ModifyDnRequest rename => HasGuid(rename.Entry) || HasGuid(rename.NewSuperior ?? ""),
                _ => false,
            };
        var isUnclear = controls.Any(control =>
            control.ControlType.Length == 0 || !control.ControlType.All(c => char.IsAsciiDigit(c) || c == '.'));
        var verdict = (isElsewhere && _policy.Subtrees.Count > 0) || (isUnclear && _hasNames)
            ? Verdict.Drop
            : _policy.Filter(Direction.ClientToServer, new LdapMessage(1, operation, controls));
        if (verdict == Verdict.Forward)
        {
            return null;
        }

        // Also for a control that LDAP would go without.
        var result = verdict is Verdict.Deny deny
            ? deny.Result
            : new(ResultCode.InsufficientAccessRights, "the proxy does not allow this");
        return new()
        {
            ResultCode = result.ResultCode,
            Message = result.ResultCode.ToString(),
            DiagnosticMessage = result.DiagnosticMessage,
        };
    }

    private void CleanAttributes(XElement parent)
    {
        foreach (var element in parent.Elements().Where(e => e.Name.Namespace == AdwsProtocol.Data).ToList())
        {
            // Alone, to know which values are left of it.
            var seen = See(AdwsObject.FromAttributes([element]).Entry);
            if (seen is not { Attributes: [var attribute] })
            {
                element.Remove();
                continue;
            }

            element.Elements()
                .Where(value => !attribute.Values.Any(kept => kept.AsSpan().SequenceEqual(AdwsObject.Bytes(value))))
                .Remove();
        }
    }

    /// <summary>What the client may see of an entry.</summary>
    private SearchResultEntry? See(SearchResultEntry entry) =>
        _policy.Filter(Direction.ServerToClient, new LdapMessage(1, entry)) switch
        {
            Verdict.Rewrite { Message.ProtocolOp: SearchResultEntry seen } => seen,
            var verdict when verdict == Verdict.Forward => entry,
            _ => null,
        };

    /// <summary>A refusal, with the namespace of its error and the action of its message.</summary>
    private sealed record Refusal(SoapFault Fault, XNamespace Namespace, string Action);
}
