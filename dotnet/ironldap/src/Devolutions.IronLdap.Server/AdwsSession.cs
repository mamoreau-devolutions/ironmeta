using System.Globalization;
using System.Text;
using System.Xml.Linq;
using Devolutions.IronLdap.Adws;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Core;

namespace Devolutions.IronLdap.Server;

/// <summary>
/// A connection of Active Directory Web Services. Each request becomes one of LDAP, by <paramref name="connection"/>.
/// </summary>
internal sealed class AdwsSession(LdapServer server, ServerConnection connection)
{
    /// <summary>The most searches at once (<c>MaxEnumContextsPerSession</c>).</summary>
    private const int MaxSearches = 5;

    /// <summary>The most objects of an answer (<c>MaxPullCount</c>).</summary>
    private const int MaxCount = 256;

    private const int DirectoryPort = 389;
    private const string GuidAttribute = "objectGUID";
    private const string EndpointNotFound = "http://schemas.microsoft.com/ws/2006/05/framing/faults/EndpointNotFound";

    /// <summary>The namespace of the errors that have no namespace of their own.</summary>
    private const string Addressing = "http://schemas.xmlsoap.org/ws/2004/08/addressing";
    private const string TransferFaultAction = "http://schemas.xmlsoap.org/ws/2004/09/transfer/fault";
    private const string AccessFaultAction =
        "http://schemas.microsoft.com/2006/11/IdentityManagement/DirectoryAccess/fault";

    /// <summary>The namespace of WS-Management.</summary>
    private const string Management = "http://schemas.dmtf.org/wbem/wsman/1/wsman.xsd";
    private const string ManagementFaultAction = "http://schemas.dmtf.org/wbem/wsman/1/wsman/fault";
    private const string EnumerationFaultAction = "http://schemas.xmlsoap.org/ws/2004/09/enumeration/fault";

    private static readonly AdwsSelection Whole = new(
        true,
        [],
        ["objectReferenceProperty", "container-hierarchy-parent", "distinguishedName", "relativeDistinguishedName"]);

    private readonly Dictionary<string, Search> _searches = [];
    private readonly byte[] _received = new byte[0x4000];

    /// <summary>How many searches there were, for their contexts.</summary>
    private long _count;

    public async Task RunAsync(Stream stream, CancellationToken cancellationToken)
    {
        // Some streams do not cancel their reads.
        using var closing = cancellationToken.Register(stream.Dispose);
        try
        {
            using var opening = new AdwsServerOpening(
                connection.CreateAcceptor(MechanismNames.GssSpnego), server.Options.MaxReceiveBuffer);
            using var channel = await OpenAsync(stream, opening, cancellationToken).ConfigureAwait(false);
            if (channel is null)
            {
                return;
            }

            if (AdwsServices.OfAddress(opening.Via) is { } service)
            {
                await ServeAsync(stream, channel, service, cancellationToken).ConfigureAwait(false);
            }
            else
            {
                var fault = channel.Record(FramingRecordType.Fault, Encoding.UTF8.GetBytes(EndpointNotFound));
                await stream.WriteAsync(fault, cancellationToken).ConfigureAwait(false);
            }
        }
        catch (Exception e)
            when (e is IOException or ObjectDisposedException && cancellationToken.IsCancellationRequested)
        {
            throw new OperationCanceledException("the server stopped", e, cancellationToken);
        }
    }

    private async Task<AdwsChannel?> OpenAsync(
        Stream stream,
        AdwsServerOpening opening,
        CancellationToken cancellationToken)
    {
        try
        {
            while (true)
            {
                var hadClient = opening.Client is not null;
                var step = await opening.AdvanceAsync(cancellationToken).ConfigureAwait(false);
                if (!hadClient && opening.Client is { } client)
                {
                    // Before the client knows that it is in.
                    connection.Authenticate(client);
                }

                if (step.ToSend.Length > 0)
                {
                    await stream.WriteAsync(step.ToSend, cancellationToken).ConfigureAwait(false);
                }

                if (step.Channel is not null)
                {
                    return step.Channel;
                }

                if (step.NeedsMore)
                {
                    var count = await stream.ReadAsync(_received, cancellationToken).ConfigureAwait(false);
                    if (count == 0)
                    {
                        return null;
                    }

                    opening.Receive(_received.AsSpan(0, count));
                }
            }
        }
        catch (Exception e) when (AdwsServerOpening.Refusal(e) is { Length: > 0 } refusal)
        {
            await stream.WriteAsync(refusal, cancellationToken).ConfigureAwait(false);
            throw;
        }
    }

    private async Task ServeAsync(
        Stream stream,
        AdwsChannel channel,
        AdwsService service,
        CancellationToken cancellationToken)
    {
        while (true)
        {
            if (!channel.TryRead(out var incoming))
            {
                var count = await stream.ReadAsync(_received, cancellationToken).ConfigureAwait(false);
                if (count == 0)
                {
                    return;
                }

                channel.Receive(_received.AsSpan(0, count));
            }
            else if (incoming.Message is not null)
            {
                var request = SoapMessage.FromElement(incoming.Message);
                var response = Answer(request, service);
                await stream.WriteAsync(channel.Message(response.ToElement()), cancellationToken).ConfigureAwait(false);
            }
            else if (incoming.Record.Type == FramingRecordType.End)
            {
                await stream.WriteAsync(channel.Record(FramingRecordType.End), cancellationToken).ConfigureAwait(false);
                return;
            }
            else
            {
                throw new WireFormatException($"unexpected record {incoming.Record.Type}");
            }
        }
    }

    private SoapMessage Answer(SoapMessage message, AdwsService service)
    {
        try
        {
            return Run(message, service);
        }
        catch (Exception e) when (ToRefusal(e) is { } refusal)
        {
            var response = SoapMessage.Response(refusal.Action, message.MessageId);
            response.Body.Add(refusal.Fault.ToElement(refusal.Namespace));
            return response;
        }
    }

    private SoapMessage Run(SoapMessage message, AdwsService service)
    {
        if (service is AdwsService.AccountManagement or AdwsService.TopologyManagement)
        {
            return server.Access(directory => Act(message, service, new AdwsTopology(directory)))
                ?? ActChanging(message, service)
                ?? throw NoAction();
        }

        var request = AdwsRequest.Read(message);
        var asked = request switch
        {
            AdwsRequest.Get or AdwsRequest.Put or AdwsRequest.Delete => AdwsService.Resource,
            AdwsRequest.Create => AdwsService.ResourceFactory,
            _ => AdwsService.Enumeration,
        };
        if (request is null || asked != service)
        {
            throw NoAction();
        }

        if (AdwsRequest.DirectoryPort(message) != DirectoryPort)
        {
            throw DataRefusal("InvalidInstance", "The server has no such directory.");
        }

        switch (request)
        {
            case AdwsRequest.Get get:
                return Get(message, get);
            case AdwsRequest.Put put:
                return Put(message, put);
            case AdwsRequest.Create create:
                return Create(message, create);
            case AdwsRequest.Delete delete:
                Change(new DelRequest(DnOf(delete.Reference)), delete.Controls);
                return AdwsRequest.Delete.Respond(message);
            case AdwsRequest.Enumerate enumerate:
                if (_searches.Count >= MaxSearches)
                {
                    throw DataRefusal("EnumerationContextLimitExceeded", "Too many enumeration contexts open.");
                }

                var baseObject = enumerate.Base is { } reference
                    ? DnOf(reference)
                    : server.Access(directory => directory.NamingContexts.FirstOrDefault() ?? "");
                var context = string.Create(
                    CultureInfo.InvariantCulture, $"00000000-0000-0000-0000-{++_count:x12}");
                _searches.Add(context, new Search(enumerate, baseObject, []));
                return AdwsRequest.Enumerate.Respond(message, context);
            case AdwsRequest.Pull pull:
                return Pull(message, pull);
            default:
                return _searches.Remove(((AdwsRequest.Release)request).Context)
                    ? AdwsRequest.Release.Respond(message)
                    : throw NoContext();
        }
    }

    /// <summary>
    /// Runs a custom action; null when the service does not have it. The version is of the service, not of a directory.
    /// </summary>
    private static SoapMessage? Act(SoapMessage message, AdwsService service, AdwsTopology topology) =>
        service == AdwsService.AccountManagement
            ? Act<GroupMembersAction, GroupMembersResponse>(message, topology.GetGroupMembers)
                ?? Act<DirectGroupsAction, DirectGroupsResponse>(message, topology.GetDirectGroups)
                ?? Act<AuthorizationGroupsAction, AuthorizationGroupsResponse>(message, topology.GetAuthorizationGroups)
                ?? Act<TranslateNamesAction, TranslateNamesResponse>(message, topology.TranslateNames)
            : Act<DomainAction, DomainResponse>(message, _ => topology.GetDomain())
                ?? Act<ForestAction, ForestResponse>(message, _ => topology.GetForest())
                ?? Act<DomainControllersAction, DomainControllersResponse>(message, topology.GetDomainControllers)
                ?? AdwsAction.TryRead<VersionAction>(message)?.Respond(message, AdwsTopology.Version);

    /// <summary>Runs a custom action that changes something; null when the service does not have it.</summary>
    private SoapMessage? ActChanging(SoapMessage message, AdwsService service) =>
        service == AdwsService.AccountManagement
            ? Act<SetPasswordAction, ChangedResponse>(message, request =>
                {
                    CheckAccount(request.Partition, request.Account);
                    Change(ModifyRequest.ResetPassword(request.Account, request.NewPassword), []);
                    return new();
                })
                ?? Act<ChangePasswordAction, ChangedResponse>(message, request =>
                {
                    CheckAccount(request.Partition, request.Account);
                    var change = ModifyRequest.ChangePassword(request.Account, request.OldPassword, request.NewPassword);
                    Change(change, []);
                    return new();
                })
            : Act<MoveOperationMasterRoleAction, MoveOperationMasterRoleResponse>(message, MoveRole)
                ?? Act<ChangeOptionalFeatureAction, ChangedResponse>(message, ChangeFeature);

    private void CheckAccount(string partition, string account) =>
        server.Access(directory => new AdwsTopology(directory).Principal(partition, account));

    /// <summary>Gives a role to the server. Its holder gives it when the directory knows that one.</summary>
    private MoveOperationMasterRoleResponse MoveRole(MoveOperationMasterRoleAction request)
    {
        var host = server.Options.Netlogon?.DnsHostName is { Length: > 0 } name ? name : null;
        var (change, hasHolder) = server.Access(d => new AdwsTopology(d).MoveRole(request.Role, host));
        if (!hasHolder && !request.Seize)
        {
            throw new LdapResultException(
                "transfer", new(ResultCode.UnwillingToPerform, "the holder of the role cannot be reached"));
        }

        Change(change, []);
        return new() { WasSeized = !hasHolder };
    }

    private ChangedResponse ChangeFeature(ChangeOptionalFeatureAction request)
    {
        var feature = server.Access(directory => new AdwsTopology(directory).Feature(request));
        ModifyRequest Of(string target, string attribute, string value) => new(
            target,
            [new(request.Enable ? ModifyOperation.Add : ModifyOperation.Delete, new PartialAttribute(attribute, value))]);

        // The directory does not make the back link by itself. The first change fails when there is nothing to change.
        Change(Of(request.Scope, "msDS-EnabledFeature", feature), []);
        Change(Of(feature, "msDS-EnabledFeatureBL", request.Scope), []);
        return new();
    }

    /// <summary>Answers <paramref name="message"/> when it is a <typeparamref name="TAction"/>.</summary>
    private static SoapMessage? Act<TAction, TResponse>(SoapMessage message, Func<TAction, TResponse> run)
        where TAction : AdwsAction<TResponse>, new()
        where TResponse : AdwsContract, new()
    {
        AdwsActionError error;
        try
        {
            if (AdwsAction.TryRead<TAction>(message) is not { } action)
            {
                return null;
            }

            if (AdwsAction.DirectoryPort(message) != DirectoryPort)
            {
                throw new AdwsActionException(
                    new("The server has no such directory.") { ParameterName = "Server" });
            }

            return action.Respond(message, run(action));
        }
        catch (AdwsActionException e)
        {
            error = e.Error;
        }
        catch (LdapResultException e)
        {
            var details = ErrorOf(e.Result);
            error = new(details.Message) { DirectoryError = details };
        }
        catch (WireFormatException e)
        {
            error = new(e.Message);
        }

        var fault = new TAction().Refuse(error);
        throw new Refusal(AdwsContract.Namespace, AdwsProtocol.DataFaultAction, fault.Subcode, fault.Reason)
        {
            Fault = fault,
        };
    }

    private SoapMessage Get(SoapMessage message, AdwsRequest.Get request)
    {
        var selection = request.Selection ?? Whole;
        var search = new SearchRequest(
            DnOf(request.Reference), SearchScope.BaseObject, Filter.MatchAll, selection.ToAttributes());
        var (objects, controls) = Find(search, selection, request.Controls);
        var found = objects.Count > 0
            ? objects[0] with { Controls = controls }
            : throw new LdapResultException("search", new(ResultCode.NoSuchObject, "the object cannot be read"));
        return request.Respond(message, found, SyntaxOf([found]));
    }

    private SoapMessage Put(SoapMessage message, AdwsRequest.Put request)
    {
        // Two operations of LDAP, of which the second one can fail.
        if (request.NewRdn is not null && request.Changes.Count > 0)
        {
            throw DataRefusal("InvalidRequest", "A name and attributes cannot change together.");
        }

        var dn = DnOf(request.Reference);
        Change(
            request.NewRdn is { } rdn
                ? new ModifyDnRequest(dn, rdn, true, request.NewParent is { } parent ? DnOf(parent) : null)
                : new ModifyRequest(dn, request.Changes),
            request.Controls);
        return AdwsRequest.Put.Respond(message);
    }

    private SoapMessage Create(SoapMessage message, AdwsRequest.Create request)
    {
        // One name, which cannot bring a part of the parent with it.
        if (DistinguishedName.Split(request.Rdn).Count != 1)
        {
            throw DataRefusal("InvalidRequest", "The relative name of the object is not valid.");
        }

        var dn = $"{request.Rdn},{DnOf(request.Parent)}";
        Change(new AddRequest(dn, request.Attributes), request.Controls);

        // The directory makes no GUID: an object that was given none has its DN as reference.
        var guid = server.Access(directory => GuidOf(directory[dn]?.Values(GuidAttribute).FirstOrDefault()));
        return AdwsRequest.Create.Respond(message, guid ?? dn);
    }

    /// <summary>Runs an operation that changes the directory.</summary>
    private void Change(ProtocolOp operation, IReadOnlyList<Control> controls)
    {
        var result = connection.Handle(new LdapMessage(1, operation, controls))
            .Select(answer => answer.ProtocolOp switch
            {
                AddResponse added => added.Result,
                DelResponse deleted => deleted.Result,
                ModifyResponse modified => modified.Result,
                ModifyDnResponse renamed => renamed.Result,
                _ => null,
            })
            .OfType<LdapResult>()
            .FirstOrDefault() ?? throw new WireFormatException("the operation has no result");
        if (result.ResultCode != ResultCode.Success)
        {
            throw new LdapResultException("change", result);
        }
    }

    private SoapMessage Pull(SoapMessage message, AdwsRequest.Pull request)
    {
        // A search that fails is over.
        if (!_searches.Remove(request.Context, out var search))
        {
            throw NoContext();
        }

        List<Control> controls =
        [
            .. request.Controls,
            Control.Create(new PagedResults(Math.Min(request.Count, MaxCount), search.Cookie), criticality: true),
        ];
        if (search.Request.Sort is { } sort)
        {
            controls.Add(Control.Create(new SortRequest(sort), criticality: true));
        }

        var (objects, answers) = Find(search.Request.ToSearch(search.Base), search.Request.Selection, controls);
        var cookie = answers.Find<PagedResults>()?.Cookie ?? [];
        var page = new AdwsPage(objects)
        {
            Context = cookie.Length > 0 ? request.Context : null,
            IsLast = cookie.Length == 0,
            Controls = [.. answers.Where(control => !control.Is<PagedResults>())],
        };
        if (!page.IsLast)
        {
            _searches.Add(request.Context, search with { Cookie = cookie });
        }

        return AdwsRequest.Pull.Respond(message, page, SyntaxOf(objects));
    }

    /// <summary>Runs a search, with what the objects need besides <paramref name="selection"/>.</summary>
    private (List<AdwsObject> Objects, IReadOnlyList<Control> Controls) Find(
        SearchRequest search,
        AdwsSelection selection,
        IReadOnlyList<Control> controls)
    {
        string[] added = selection.IsAll
            ? []
            : [.. new[] { GuidAttribute, "objectClass" }.Except(selection.Names, StringComparer.OrdinalIgnoreCase)];
        search = search with { Attributes = [.. search.Attributes, .. added] };
        var objects = new List<AdwsObject>();
        foreach (var answer in connection.Handle(new LdapMessage(1, search, controls)))
        {
            switch (answer.ProtocolOp)
            {
                case SearchResultEntry entry:
                    objects.Add(ToObject(entry, selection, added));
                    break;
                case SearchResultDone done when done.Result.ResultCode != ResultCode.Success:
                    throw new LdapResultException("search", done.Result);
                case SearchResultDone:
                    return (objects, answer.Controls);
            }
        }

        throw new WireFormatException("the search has no result");
    }

    private AdwsObject ToObject(SearchResultEntry entry, AdwsSelection selection, string[] added)
    {
        bool Has(string name) => selection.Synthetic.Contains(name);
        var attributes = entry.Attributes.Where(a => !added.Contains(a.AttributeType, StringComparer.OrdinalIgnoreCase));
        var rdns = DistinguishedName.Split(entry.ObjectName);
        return new(new SearchResultEntry(Has("distinguishedName") ? entry.ObjectName : "", [.. attributes]))
        {
            Class = entry.Attribute("objectClass")?.StringValues.LastOrDefault() ?? "top",
            Guid = Has("objectReferenceProperty") ? GuidOf(entry.Attribute(GuidAttribute)?.FirstValue) : null,
            RelativeDn = Has("relativeDistinguishedName") && rdns.Count > 0 ? rdns[0] : null,
            ParentGuid = Has("container-hierarchy-parent") && rdns.Count > 1
                ? server.Access(directory => GuidOf(
                    directory[string.Join(',', rdns.Skip(1))]?.Values(GuidAttribute).FirstOrDefault()))
                : null,
        };
    }

    private static string? GuidOf(byte[]? value) => value is null ? null : ActiveDirectory.GuidString(value);

    /// <summary>The DN of an object given by its DN or its GUID.</summary>
    private string DnOf(string reference) =>
        reference.Length == 0 || reference.Contains('=', StringComparison.Ordinal)
            ? reference
            : server.Access(directory => directory.Subtree("")
                .Select(e => e.Value)
                .FirstOrDefault(e => string.Equals(
                    GuidOf(e.Values(GuidAttribute).FirstOrDefault()), reference, StringComparison.OrdinalIgnoreCase)))?.Dn
            ?? throw new LdapResultException("search", new(ResultCode.NoSuchObject, "no object has this GUID"));

    /// <summary>
    /// The types of the attributes of <paramref name="objects"/>. The directory has no schema: it is by the name, or by the
    /// values.
    /// </summary>
    private static Func<string, AdwsSyntax> SyntaxOf(IEnumerable<AdwsObject> objects)
    {
        var binary = objects.SelectMany(o => o.Entry.Attributes)
            .Where(a => a.Values.Any(v => !System.Text.Unicode.Utf8.IsValid(v)))
            .Select(a => a.AttributeType.Split(';')[0])
            .ToHashSet(StringComparer.OrdinalIgnoreCase);
        return name => name.ToUpperInvariant() switch
        {
            "OBJECTSID" or "SIDHISTORY" => new("SidString", true),
            "NTSECURITYDESCRIPTOR" => new("ObjectSecurityDescriptor", true),
            "OBJECTGUID" => new("OctetString", true),
            _ when binary.Contains(name) => new("OctetString", true),
            _ => new("UnicodeString", false),
        };
    }

    private static Refusal NoAction() => new(
        Addressing,
        AdwsProtocol.AddressingFaultAction,
        "ActionNotSupported",
        "The service does not have this action.");

    private static Refusal NoContext() => new(
        AdwsProtocol.Enumeration,
        EnumerationFaultAction,
        "InvalidEnumerationContext",
        "Invalid enumeration context specified in the request.");

    private static Refusal DataRefusal(string subcode, string reason) =>
        new(SoapMessage.ActiveDirectory, AdwsProtocol.DataFaultAction, subcode, reason);

    /// <summary>What tells the client of an error; null when it is not one of a request.</summary>
    private static Refusal? ToRefusal(Exception error)
    {
        if (error is not LdapResultException { Result: var result })
        {
            return error switch
            {
                Refusal refusal => refusal,
                WireFormatException => DataRefusal("InvalidPropertyFault", error.Message),
                _ => null,
            };
        }

        var (space, action, subcode) = SubcodeOf(result.ResultCode);
        var directory = new Refusal(
            space, action, subcode, "The directory refused the operation.");
        directory.Fault = directory.Fault with { Detail = ErrorOf(result).ToDetail() };
        return directory;
    }

    private static AdwsDirectoryError ErrorOf(LdapResult result) => new()
    {
        ResultCode = result.ResultCode,
        Win32Error = result.DiagnosticMessage is { Length: >= 8 } text
            && uint.TryParse(text.AsSpan(0, 8), NumberStyles.AllowHexSpecifier, CultureInfo.InvariantCulture, out var code)
                ? code
                : null,
        Message = result.ResultCode.ToString(),
        DiagnosticMessage = result.DiagnosticMessage,
        MatchedDn = result.MatchedDn,
        Referrals = result.Referral ?? [],
    };

    private static (XNamespace Namespace, string Action, string Subcode) SubcodeOf(ResultCode code)
    {
        bool Is(params ResultCode[] codes) => codes.Contains(code);
        return Is(ResultCode.InsufficientAccessRights) ? (Management, ManagementFaultAction, "AccessDenied")
            : Is(ResultCode.EntryAlreadyExists) ? (Management, ManagementFaultAction, "AlreadyExists")
            : Is(
                ResultCode.AttributeOrValueExists,
                ResultCode.ConstraintViolation,
                ResultCode.InvalidAttributeSyntax,
                ResultCode.NoSuchAttribute,
                ResultCode.ObjectClassViolation)
                ? (AdwsProtocol.Transfer, TransferFaultAction, "InvalidRepresentation")
            : Is(ResultCode.UnwillingToPerform, ResultCode.Referral, ResultCode.NotAllowedOnNonLeaf)
                ? (AdwsProtocol.DirectoryAccess, AccessFaultAction, "UnwillingToPerform")
            : (
                Addressing,
                AdwsProtocol.AddressingFaultAction,
                Is(ResultCode.NoSuchObject) ? "DestinationUnreachable" : "EndpointUnavailable");
    }

    /// <summary>A search between two requests.</summary>
    /// <param name="Request">What the client asked for.</param>
    /// <param name="Base">The DN to search from.</param>
    /// <param name="Cookie">Where the next page starts.</param>
    private sealed record Search(AdwsRequest.Enumerate Request, string Base, byte[] Cookie);

    /// <summary>A refusal, with the namespace of its error and the action of its message.</summary>
    private sealed class Refusal(XNamespace @namespace, string action, string subcode, string reason) : Exception(reason)
    {
        public XNamespace Namespace { get; } = @namespace;

        public string Action { get; } = action;

        public SoapFault Fault { get; set; } = new("Sender", subcode, reason);
    }
}
