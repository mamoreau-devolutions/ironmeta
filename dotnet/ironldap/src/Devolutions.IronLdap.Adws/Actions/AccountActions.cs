namespace Devolutions.IronLdap.Adws;

/// <summary>Where a group can be used, and what can be in it.</summary>
public enum AdwsGroupScope
{
    Unknown,
    DomainLocal,
    Global,
    Universal,
}

/// <summary>Whether a group gives rights.</summary>
public enum AdwsGroupKind
{
    Unknown,

    /// <summary>It is for mail only.</summary>
    Distribution,
    Security,
}

/// <summary>A form of a name.</summary>
public enum AdwsNameFormat
{
    /// <summary><c>CN=Alice,OU=Paris,DC=example,DC=com</c>.</summary>
    DistinguishedName,

    /// <summary><c>example.com/Paris/Alice</c>.</summary>
    CanonicalName,
}

/// <summary>What the custom actions say of any object.</summary>
public abstract class AdwsDirectoryObject : AdwsContract
{
    private protected AdwsDirectoryObject()
    {
    }

    public string DistinguishedName { get; set; } = "";

    public string Name { get; set; } = "";

    /// <summary>The most specific class.</summary>
    public string Class { get; set; } = "";

    /// <summary><c>objectGUID</c>, as text.</summary>
    public string Guid { get; set; } = "";

    /// <summary>All its classes.</summary>
    public IReadOnlyList<string> Classes { get; set; } = [];

    /// <summary>Its domain, in DNS.</summary>
    public string? ReferenceServer { get; set; }

    internal override void Exchange(AdwsFields fields)
    {
        DistinguishedName = fields.Text("DistinguishedName", DistinguishedName);
        Name = fields.Text("Name", Name);
        Class = fields.Text("ObjectClass", Class);
        Guid = fields.Text("ObjectGuid", Guid);
        Classes = fields.Texts("ObjectTypes", Classes);
        ReferenceServer = fields.Text("ReferenceServer", ReferenceServer);
    }
}

/// <summary>A user, a computer or a group.</summary>
public class AdwsPrincipal : AdwsDirectoryObject
{
    /// <summary><c>objectSid</c>, which <see cref="Pdu.ActiveDirectory.SidString"/> gives as text.</summary>
    public byte[]? Sid { get; set; }

    /// <summary><c>sAMAccountName</c>.</summary>
    public string? AccountName { get; set; }

    internal override string ElementName => "ActiveDirectoryPrincipal";

    internal override void Exchange(AdwsFields fields)
    {
        base.Exchange(fields);
        Sid = fields.Bytes("SID", Sid);
        AccountName = fields.Text("SamAccountName", AccountName);
    }
}

/// <summary>A group.</summary>
public sealed class AdwsGroup : AdwsPrincipal
{
    private static readonly string[] Scopes = ["Unknown", "DomainLocal", "Global", "Universal"];
    private static readonly string[] Kinds = ["Unknown", "Distribution", "Security"];

    public AdwsGroupScope Scope { get; set; }

    public AdwsGroupKind Kind { get; set; }

    internal override string ElementName => "ActiveDirectoryGroup";

    internal override void Exchange(AdwsFields fields)
    {
        base.Exchange(fields);
        Scope = (AdwsGroupScope)fields.Choice("GroupScope", (int)Scope, Scopes);
        Kind = (AdwsGroupKind)fields.Choice("GroupType", (int)Kind, Kinds);
    }
}

/// <summary>Asks for the members of a group.</summary>
public sealed class GroupMembersAction : AdwsAction<GroupMembersResponse>
{
    /// <summary>The DN of the group.</summary>
    public string Group { get; set; } = "";

    /// <summary>The DN of the naming context that it is in.</summary>
    public string Partition { get; set; } = "";

    /// <summary>Those of the groups in it too, instead of these groups.</summary>
    public bool IsRecursive { get; set; }

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "GetADGroupMember";

    internal override string ElementName => "GetADGroupMemberRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Group = fields.Text("GroupDN", Group);
        Partition = fields.Text("PartitionDN", Partition);
        IsRecursive = fields.Flag("Recursive", IsRecursive);
    }
}

/// <summary>The answer to a <see cref="GroupMembersAction"/>.</summary>
public sealed class GroupMembersResponse : AdwsContract
{
    public IReadOnlyList<AdwsPrincipal> Members { get; set; } = [];

    internal override string ElementName => "GetADGroupMemberResponse";

    internal override void Exchange(AdwsFields fields) => Members = fields.List("Members", Members);
}

/// <summary>
/// Asks for the groups that an account is a direct member of, with its primary group, whether they give rights or not.
/// </summary>
public sealed class DirectGroupsAction : AdwsAction<DirectGroupsResponse>
{
    /// <summary>The DN of the naming context that the account is in.</summary>
    public string Partition { get; set; } = "";

    /// <summary>The DN of the account.</summary>
    public string Principal { get; set; } = "";

    /// <summary>
    /// With <see cref="ResourceServer"/>: the DN of another naming context, whose groups are given instead.
    /// </summary>
    public string? ResourcePartition { get; set; }

    /// <summary>The domain controller that has it.</summary>
    public string? ResourceServer { get; set; }

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "GetADPrincipalGroupMembership";

    internal override string ElementName => "GetADPrincipalGroupMembershipRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Partition = fields.Text("PartitionDN", Partition);
        Principal = fields.Text("PrincipalDN", Principal);
        ResourcePartition = fields.Text("ResourceContextPartition", ResourcePartition);
        ResourceServer = fields.Text("ResourceContextServer", ResourceServer);
    }
}

/// <summary>The answer to a <see cref="DirectGroupsAction"/>.</summary>
public sealed class DirectGroupsResponse : AdwsContract
{
    public IReadOnlyList<AdwsGroup> Groups { get; set; } = [];

    internal override string ElementName => "GetADPrincipalGroupMembershipResponse";

    internal override void Exchange(AdwsFields fields) => Groups = fields.List("MemberOf", Groups);
}

/// <summary>Asks for the security groups that an account is a member of, directly or through others.</summary>
public sealed class AuthorizationGroupsAction : AdwsAction<AuthorizationGroupsResponse>
{
    /// <summary>The DN of the naming context that the account is in.</summary>
    public string Partition { get; set; } = "";

    /// <summary>The DN of the account.</summary>
    public string Principal { get; set; } = "";

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "GetADPrincipalAuthorizationGroup";

    internal override string ElementName => "GetADPrincipalAuthorizationGroupRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Partition = fields.Text("PartitionDN", Partition);
        Principal = fields.Text("PrincipalDN", Principal);
    }
}

/// <summary>The answer to an <see cref="AuthorizationGroupsAction"/>.</summary>
public sealed class AuthorizationGroupsResponse : AdwsContract
{
    public IReadOnlyList<AdwsGroup> Groups { get; set; } = [];

    internal override string ElementName => "GetADPrincipalAuthorizationGroupResponse";

    internal override void Exchange(AdwsFields fields) => Groups = fields.List("MemberOf", Groups);
}

/// <summary>Asks for names in another form.</summary>
public sealed class TranslateNamesAction : AdwsAction<TranslateNamesResponse>
{
    private static readonly string[] Formats = ["DistinguishedName", "CanonicalName"];

    public AdwsNameFormat Desired { get; set; }

    /// <summary>The form of <see cref="Names"/>.</summary>
    public AdwsNameFormat Offered { get; set; }

    public IReadOnlyList<string> Names { get; set; } = [];

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "TranslateName";

    internal override string ElementName => "TranslateNameRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Desired = (AdwsNameFormat)fields.Choice("FormatDesired", (int)Desired, Formats, isRequired: true);
        Offered = (AdwsNameFormat)fields.Choice("FormatOffered", (int)Offered, Formats, isRequired: true);
        Names = fields.Texts("Names", Names);
    }
}

/// <summary>The answer to a <see cref="TranslateNamesAction"/>.</summary>
public sealed class TranslateNamesResponse : AdwsContract
{
    /// <summary>One for each name, in the same order.</summary>
    public IReadOnlyList<AdwsTranslatedName> Results { get; set; } = [];

    internal override string ElementName => "TranslateNameResponse";

    internal override void Exchange(AdwsFields fields) => Results = fields.List("NameTranslateResult", Results);
}

/// <summary>A name in the form that was asked for.</summary>
public sealed class AdwsTranslatedName : AdwsContract
{
    /// <summary>Null when it was not found.</summary>
    public string? Name { get; set; }

    /// <summary>
    /// Why there is no name (<c>DS_NAME_ERROR</c>, MS-DRSR 4.1.4.1.8): 0 when there is one, 2 when it was not found.
    /// </summary>
    public int Result { get; set; }

    internal override string ElementName => "ActiveDirectoryNameTranslateResult";

    internal override void Exchange(AdwsFields fields)
    {
        Name = fields.Text("Name", Name);
        Result = fields.Number("Result", Result);
    }
}
