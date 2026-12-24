using System.Buffers.Binary;
using System.Globalization;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;

namespace Devolutions.IronLdap.Server;

/// <content>Everything but binds and searches.</content>
internal sealed partial class ServerConnection
{
    /// <summary>
    /// The controls the server knows, which the rootDSE lists; another, when critical, is
    /// <c>unavailableCriticalExtension</c>.
    /// </summary>
    private static readonly IReadOnlyList<string> SupportedControls =
    [
        ControlOids.PagedResults,
        ControlOids.SortRequest,
        ControlOids.VlvRequest,
        AdControlOids.RangeOption,
        AdControlOids.DirSync,
        AdControlOids.DirSyncEx,
        AdControlOids.Asq,
        AdControlOids.ExtendedDn,
        AdControlOids.TreeDelete,
        AdControlOids.TreeDeleteEx,
        AdControlOids.SetOwner,
        AdControlOids.ShowDeleted,
        AdControlOids.ShowRecycled,
        AdControlOids.PermissiveModify,
        AdControlOids.Notification,
        AdControlOids.DomainScope,
        AdControlOids.SearchOptions,
        AdControlOids.ExpectedEntryCount,
        AdControlOids.PolicyHints,
        AdControlOids.PolicyHintsDeprecated,
        AdControlOids.SdFlags,
        AdControlOids.GetStats,
        AdControlOids.UpdateStats,
        AdControlOids.Quota,
        AdControlOids.CrossDomainMoveTarget,
        AdControlOids.VerifyName,

        // Accepted and ignored: nothing that a client of this server sees depends on them.
        AdControlOids.DnInput,
        AdControlOids.LazyCommit,
        AdControlOids.SetCorrelationId,
        AdControlOids.ForceUpdate,
        AdControlOids.BypassQuota,
        AdControlOids.SearchHints,
        AdControlOids.ShowDeactivatedLink,
        AdControlOids.RangeRetrievalNoErr,
        AdControlOids.ThreadTraceOverride,
        AdControlOids.LinkTtl,
        ControlOids.ManageDsaIt,
    ];

    private static readonly IReadOnlyList<string> SupportedExtensions =
    [
        ExtendedOids.WhoAmI,
        ExtendedOids.StartTls,
        ExtendedOids.FastBind,
        ExtendedOids.TtlRefresh,
        ExtendedOids.BatchRequest,
    ];

    private List<LdapMessage> Run(LdapMessage message)
    {
        var (id, controls) = (message.MessageId, message.Controls);
        switch (message.ProtocolOp)
        {
            case SearchRequest search:
                return Search(id, search, controls);
            case AddRequest add:
                Write(directory => directory.Add(add.Entry, WithPassword(WithOwner(add.Attributes, controls))));
                return [new LdapMessage(id, new AddResponse(LdapResult.Success))];
            case DelRequest delete:
                Delete(delete, controls);
                return [new LdapMessage(id, new DelResponse(LdapResult.Success))];
            case ModifyRequest modify:
                Modify(modify, controls);
                return [new LdapMessage(id, new ModifyResponse(LdapResult.Success))];
            case ModifyDnRequest modifyDn:
                ModifyDn(modifyDn, controls);
                return [new LdapMessage(id, new ModifyDnResponse(LdapResult.Success))];
            case CompareRequest compare:
                return [new LdapMessage(id, new CompareResponse(Compare(compare)))];
            case ExtendedRequest extended:
                return [new LdapMessage(id, Extended(extended))];
            case AbandonRequest abandon:
                // Requests are answered in order: only change notification searches last.
                _watches.RemoveAll(watch => watch.MessageId == abandon.MessageId);
                return [];
            default:
                return [];
        }
    }

    private void Write(Action<LdapDirectory> change)
    {
        if (_user is null)
        {
            throw NotBound();
        }

        _server.Access(change);
    }

    private void Delete(DelRequest request, IReadOnlyList<Control> controls)
    {
        // At most so many objects at a time, between 2 and 16384 (MS-ADTS 3.1.1.3.4.1.31).
        var limit = controls.Find<TreeDeleteEx>() is { } extended
            ? (int)Math.Clamp(extended.CountOfObjectsToDelete, 2, 16_384)
            : (int?)null;
        Write(directory =>
        {
            if (limit is { } count)
            {
                directory.DeleteTree(request.Entry, count);
            }
            else if (controls.Any(c => c.Is<TreeDelete>()))
            {
                directory.DeleteTree(request.Entry);
            }
            else
            {
                directory.Delete(request.Entry);
            }
        });
    }

    private void Modify(ModifyRequest request, IReadOnlyList<Control> controls)
    {
        Write(directory =>
        {
            if (ShowsDeleted(controls) && RestoredDn(request.Changes) is { } dn)
            {
                var others = request.Changes
                    .Where(c => !c.Modification.Is("isDeleted") && !c.Modification.Is("distinguishedName"))
                    .ToList();
                directory.Undelete(request.Object, dn, PasswordChanges(directory, request.Object, others, controls));
                return;
            }

            var changes = PasswordChanges(directory, request.Object, request.Changes, controls);
            var replaced = ReferenceEquals(changes, request.Changes) ? null : Password(directory, request.Object);
            directory.Modify(request.Object, changes, controls.Any(c => c.Is<PermissiveModify>()));
            if (replaced is not null)
            {
                directory.RememberPassword(request.Object, replaced);
            }
        });
    }

    /// <summary>
    /// The new DN in a modify that restores a deleted object (MS-ADTS 3.1.1.5.3.7): it deletes <c>isDeleted</c> and
    /// replaces <c>distinguishedName</c>. Null for others.
    /// </summary>
    private static string? RestoredDn(IReadOnlyList<Change> changes) =>
        changes.Any(c => c.Operation == ModifyOperation.Delete && c.Modification.Is("isDeleted"))
            ? changes
                .FirstOrDefault(c => c.Operation == ModifyOperation.Replace && c.Modification.Is("distinguishedName"))
                ?.Modification.StringValues.FirstOrDefault()
            : null;

    private void ModifyDn(ModifyDnRequest request, IReadOnlyList<Control> controls)
    {
        if (!controls.Any(c => c.Is<CrossDomainMoveTarget>()))
        {
            Write(d => d.ModifyDn(request.Entry, request.NewRdn, request.DeleteOldRdn, request.NewSuperior));
            return;
        }

        // A move to another domain goes through a domain controller of that domain, of which this server knows none. As
        // on a domain controller, a move within its own naming contexts is unwillingToPerform.
        var isInside = request.NewSuperior is null
            || (DistinguishedName.Normalize(request.NewSuperior) is { } superior
                && _server.Access(directory => NamingContexts(directory).Any(
                    context => DistinguishedName.IsUnder(superior, context))));
        throw isInside
            ? Failure(ResultCode.UnwillingToPerform, "a cross-domain move needs a target in another domain")
            : Failure(ResultCode.NoSuchObject, "no domain controller of the target domain");
    }

    private LdapResult Compare(CompareRequest request)
    {
        if (request.AttributeDescription.Equals(LdapServer.PasswordAttribute, StringComparison.OrdinalIgnoreCase))
        {
            throw Failure(ResultCode.NoSuchAttribute);
        }

        if (!MayRead)
        {
            throw NotBound();
        }

        var isEqual = _server.Access(
            directory => directory.Compare(request.Entry, request.AttributeDescription, request.AssertionValue));
        return new LdapResult(isEqual ? ResultCode.CompareTrue : ResultCode.CompareFalse);
    }

    private ExtendedResponse Extended(ExtendedRequest request)
    {
        switch (request.RequestName)
        {
            case ExtendedOids.StartTls:
                var refusal = Options.Certificate is null ? "TLS is not configured"
                    : _isTls ? "TLS is already in effect"
                    : _layer is not null ? "a SASL security layer is in effect"
                    : _negotiation is not null ? "a bind is in progress"
                    : _watches.Count > 0 ? "requests are in progress"
                    : null;
                if (refusal is not null)
                {
                    throw Failure(ResultCode.OperationsError, refusal);
                }

                _startTls = true;
                return new ExtendedResponse(LdapResult.Success, request.RequestName);

            case ExtendedOids.BatchRequest:
                return new ExtendedResponse(LdapResult.Success, request.RequestName, Batch(request));

            case ExtendedOids.FastBind:
                if (_user is not null)
                {
                    throw Failure(ResultCode.UnwillingToPerform, "the connection is already bound");
                }

                _isFastBind = true;
                return new ExtendedResponse(LdapResult.Success, request.RequestName);

            case ExtendedOids.TtlRefresh:
                var (dn, ttl) = request.DecodeTtlRefresh();
                Write(directory => ttl = directory.RefreshTimeToLive(dn, ttl));
                return new ExtendedResponse(
                    LdapResult.Success,
                    request.RequestName,
                    new TtlRefreshResponse(ttl).EncodeValue());

            case ExtendedOids.WhoAmI:
                return new ExtendedResponse(LdapResult.Success, null, _user is null ? [] : Utf8($"dn:{_user}"));

            default:
                throw Failure(ResultCode.ProtocolError, $"unsupported extended operation {request.RequestName}");
        }
    }

    /// <summary>
    /// A batch (MS-ADTS 3.1.1.3.4.2.5): searches, modifies, adds and deletes, in order until one fails, which undoes
    /// the changes. The value holds every message the requests produced, the failure included; the batch itself
    /// succeeds.
    /// </summary>
    private byte[] Batch(ExtendedRequest request)
    {
        var requests = request.DecodeBatch();
        if (requests.Any(m => m.ProtocolOp is not (SearchRequest or ModifyRequest or AddRequest or DelRequest)))
        {
            throw Failure(
                ResultCode.UnwillingToPerform,
                "The requested batch operation has unsupported operations.");
        }

        return _server.Access(directory =>
        {
            // On a copy, which replaces the directory if every request succeeds; the other connections wait meanwhile.
            var copy = directory.Clone();
            var server = new LdapServer(copy, Options with { OnConnectionFailed = null });
            var batch = new ServerConnection(server) { _isTls = IsEncrypted, _user = _user };
            var messages = new List<LdapMessage>();
            var succeeded = true;
            foreach (var next in requests)
            {
                var responses = batch.Handle(next);
                messages.AddRange(responses);
                if (messages.Count > Options.MaxBatchReturnMessages)
                {
                    throw Failure(
                        ResultCode.SizeLimitExceeded,
                        "00002023: LdapErr: DSID-0C091C5D, comment: The requested batch operation has exceeded "
                            + "the allowed size limit., data 0, v65f4");
                }

                if (responses is [.., { ProtocolOp: ResultResponse { Result.IsSuccess: false } }])
                {
                    succeeded = false;
                    break;
                }
            }

            if (succeeded)
            {
                directory.Replace(copy);
            }

            return new BatchResponse(messages).EncodeValue();
        });
    }

    /// <summary>
    /// Turns the <c>unicodePwd</c> changes of a modify into one of <see cref="LdapServer.PasswordAttribute"/> (MS-ADTS
    /// 3.1.1.3.1.5.1): a delete of the old password then an add of the new one changes it, a replace resets it. The
    /// connection must be encrypted. Other changes stay as they are.
    /// </summary>
    private IReadOnlyList<Change> PasswordChanges(
        LdapDirectory directory,
        string dn,
        IReadOnlyList<Change> changes,
        IReadOnlyList<Control> controls)
    {
        var passwords = changes.Where(c => c.Modification.Is(ActiveDirectory.UnicodePwd)).ToList();
        if (passwords.Count == 0)
        {
            return changes;
        }

        CheckEncrypted();
        string password;
        switch (passwords)
        {
            case [{ Operation: ModifyOperation.Delete } delete, { Operation: ModifyOperation.Add } add]:
                var old = Utf8(DecodePassword(delete.Modification));
                if (Password(directory, dn) is not { } current || !current.AsSpan().SequenceEqual(old))
                {
                    // ERROR_INVALID_PASSWORD, as a domain controller answers.
                    throw Failure(
                        ResultCode.ConstraintViolation,
                        "00000056: AtrErr: DSID-03190F80, #1: the old password does not match");
                }

                password = DecodePassword(add.Modification);
                if (directory.IsInPasswordHistory(dn, Utf8(password), Options.PasswordHistory))
                {
                    throw Failure(
                        ResultCode.ConstraintViolation,
                        "0000052D: Constr: DSID-03191083, problem 1005 (CONSTRAINT_ATT_TYPE): "
                            + "the password is in the history");
                }

                break;
            case [{ Operation: ModifyOperation.Replace } replace]:
                password = DecodePassword(replace.Modification);

                // An administrator's reset ignores the history, unless the policy hints ask for it.
                var hints = FindOrNull<PolicyHints>(controls)?.Flags
                    ?? FindOrNull<PolicyHintsDeprecated>(controls)?.Flags;
                if ((hints & PolicyHints.Enforce) == PolicyHints.Enforce
                    && directory.IsInPasswordHistory(dn, Utf8(password), Options.PasswordHistory))
                {
                    throw Failure(
                        ResultCode.UnwillingToPerform,
                        "0000052D: SvcErr: DSID-031A126C, problem 5003 (WILL_NOT_PERFORM): "
                            + "the password is in the history");
                }

                break;
            default:
                throw Failure(
                    ResultCode.UnwillingToPerform,
                    "unicodePwd is changed by a delete and an add, or reset by a replace");
        }

        return
        [
            .. changes.Where(c => !c.Modification.Is(ActiveDirectory.UnicodePwd)),
            Change.Replace(LdapServer.PasswordAttribute, password),
        ];
    }

    /// <summary>
    /// Turns the <c>unicodePwd</c> of an add into <see cref="LdapServer.PasswordAttribute"/>; that also needs
    /// encryption.
    /// </summary>
    private List<PartialAttribute> WithPassword(IReadOnlyList<PartialAttribute> attributes)
    {
        return attributes.Select(Convert).ToList();

        PartialAttribute Convert(PartialAttribute attribute)
        {
            if (!attribute.Is(ActiveDirectory.UnicodePwd))
            {
                return attribute;
            }

            CheckEncrypted();
            return new PartialAttribute(LdapServer.PasswordAttribute, DecodePassword(attribute));
        }
    }

    private void CheckEncrypted()
    {
        if (!IsEncrypted)
        {
            throw Failure(
                ResultCode.UnwillingToPerform,
                "0000001F: SvcErr: DSID-031A126C, problem 5003 (WILL_NOT_PERFORM): "
                    + "unicodePwd needs an encrypted connection");
        }
    }

    private static byte[]? Password(LdapDirectory directory, string dn) =>
        directory[dn]?.Attribute(LdapServer.PasswordAttribute)?.FirstValue;

    private static string DecodePassword(PartialAttribute attribute) => attribute.Values is [var value]
        ? ActiveDirectory.DecodeUnicodePwd(value)
            ?? throw Failure(ResultCode.ConstraintViolation, "the password is not in quotes")
        : throw Failure(ResultCode.ConstraintViolation, "one password value is needed");

    /// <summary>
    /// Applies <c>LDAP_SERVER_SET_OWNER_OID</c> (MS-ADTS 3.1.1.3.4.1.34) to an add: the owner of the new object's
    /// <c>nTSecurityDescriptor</c>, whose other parts stay.
    /// </summary>
    private static IReadOnlyList<PartialAttribute> WithOwner(
        IReadOnlyList<PartialAttribute> attributes,
        IReadOnlyList<Control> controls)
    {
        const string DescriptorAttribute = "nTSecurityDescriptor";
        if (controls.Find<SetOwner>() is not { } owner)
        {
            return attributes;
        }

        var sid = ActiveDirectory.SidFromString(owner.Sid)
            ?? throw Failure(ResultCode.UnwillingToPerform, $"\"{owner.Sid}\" is not a SID");
        var given = attributes.FirstOrDefault(a => a.Is(DescriptorAttribute))?.FirstValue;
        var descriptor = ActiveDirectory.SecurityDescriptorWithOwner(given, sid)
            ?? throw Failure(ResultCode.UnwillingToPerform, "malformed nTSecurityDescriptor");
        return
        [
            .. attributes.Where(a => !a.Is(DescriptorAttribute)),
            new PartialAttribute(DescriptorAttribute, [descriptor]),
        ];
    }

    private static bool ShowsDeleted(IReadOnlyList<Control> controls) =>
        controls.Any(c => c.Is<ShowDeleted>() || c.Is<ShowRecycled>());

    /// <summary>A control whose value may be malformed: it is then ignored.</summary>
    private static T? FindOrNull<T>(IReadOnlyList<Control> controls)
        where T : class, IControlValue<T>
    {
        try
        {
            return controls.Find<T>();
        }
        catch (LdapFormatException)
        {
            return null;
        }
    }

    private static IEnumerable<string> NamingContexts(LdapDirectory directory) =>
        directory.NamingContexts.Select(DistinguishedName.Normalize).OfType<string>();

    /// <summary>
    /// <c>tokenGroups</c> of the rootDSE (MS-ADTS 3.1.1.3.2.41): the <c>objectSid</c> of the bound user, then those of its
    /// primary group and of the groups that have it as a member, directly or not. Null for a user without <c>objectSid</c>.
    /// </summary>
    private PartialAttribute? TokenGroups(LdapDirectory directory)
    {
        if (_user is null)
        {
            return new PartialAttribute("tokenGroups", [ActiveDirectory.SidFromString("S-1-5-7")!]);
        }

        if (directory[_user] is not { } user || user.Values("objectSid") is not [var userSid, ..])
        {
            return null;
        }

        List<byte[]> sids = [userSid];
        if (user.Values("primaryGroupID") is [var group, ..]
            && uint.TryParse(group, NumberStyles.None, CultureInfo.InvariantCulture, out var id))
        {
            var primary = userSid.ToArray();
            BinaryPrimitives.WriteUInt32LittleEndian(primary.AsSpan(^4), id);
            sids.Add(primary);
        }

        List<string> members = [DistinguishedName.Normalize(user.Dn)!];
        for (var next = 0; next < members.Count; next++)
        {
            foreach (var (key, entry) in directory.Subtree(""))
            {
                if (!members.Contains(key)
                    && entry.Values("member").Any(
                        dn => DistinguishedName.Normalize(Encoding.UTF8.GetString(dn)) == members[next]))
                {
                    members.Add(key);
                    sids.AddRange(entry.Values("objectSid").Take(1));
                }
            }
        }

        return new PartialAttribute("tokenGroups", sids);
    }

    private LdapEntry RootDse(LdapDirectory directory)
    {
        var hasContexts = Options.SecurityContextFactory is not null;
        string[] mechanisms =
        [
            .. hasContexts && Options.KerberosKey is not null ? [MechanismNames.Gssapi] : Array.Empty<string>(),
            .. hasContexts ? [MechanismNames.GssSpnego] : Array.Empty<string>(),
            MechanismNames.External,
        ];
        List<PartialAttribute> attributes =
        [
            new("objectClass", "top"),
            new("supportedLDAPVersion", "3"),
            new("supportedControl", [.. SupportedControls]),
            new("highestCommittedUSN", $"{directory.HighestUsn}"),
            new("supportedExtension", [.. SupportedExtensions]),
            new("supportedSASLMechanisms", mechanisms),
            new("vendorName", "IronLDAP test server"),
        ];
        if (directory.NamingContexts is [var first, ..] contexts)
        {
            attributes.Add(new PartialAttribute("namingContexts", [.. contexts]));
            attributes.Add(new PartialAttribute("defaultNamingContext", first));

            // The configuration of a forest, when the directory has one.
            if (contexts.FirstOrDefault(context => DistinguishedName.Split(context) is [var rdn, ..]
                && rdn.Equals("CN=Configuration", StringComparison.OrdinalIgnoreCase)) is { } configuration)
            {
                attributes.Add(new PartialAttribute("configurationNamingContext", configuration));
            }
        }

        if (Options.Netlogon is { DnsHostName: { Length: > 0 } name })
        {
            attributes.Add(new PartialAttribute("dnsHostName", name));
        }

        return new LdapEntry("", attributes);
    }
}
