namespace Devolutions.IronLdap.Adws;

/// <summary>The answer to a custom action that changes something, and has no more to say.</summary>
public sealed class ChangedResponse : AdwsContract
{
    internal override string ElementName => "";

    internal override void Exchange(AdwsFields fields)
    {
    }
}

/// <summary>Gives an account another password, without the old one.</summary>
public sealed class SetPasswordAction : AdwsAction<ChangedResponse>
{
    /// <summary>The DN of the account.</summary>
    public string Account { get; set; } = "";

    public string NewPassword { get; set; } = "";

    /// <summary>The DN of the naming context that the account is in.</summary>
    public string Partition { get; set; } = "";

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "SetPassword";

    internal override string ElementName => "SetPasswordRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Account = fields.Text("AccountDN", Account);
        NewPassword = fields.Text("NewPassword", NewPassword);
        Partition = fields.Text("PartitionDN", Partition);
    }
}

/// <summary>Changes the password of an account, with the old one.</summary>
public sealed class ChangePasswordAction : AdwsAction<ChangedResponse>
{
    /// <summary>The DN of the account.</summary>
    public string Account { get; set; } = "";

    public string NewPassword { get; set; } = "";

    public string OldPassword { get; set; } = "";

    /// <summary>The DN of the naming context that the account is in.</summary>
    public string Partition { get; set; } = "";

    public override AdwsService Service => AdwsService.AccountManagement;

    internal override string Name => "ChangePassword";

    internal override string ElementName => "ChangePasswordRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Account = fields.Text("AccountDN", Account);
        NewPassword = fields.Text("NewPassword", NewPassword);
        OldPassword = fields.Text("OldPassword", OldPassword);
        Partition = fields.Text("PartitionDN", Partition);
    }
}

/// <summary>
/// Moves a role to the domain controller that gets the request. It cannot be taken back lightly.
/// </summary>
public sealed class MoveOperationMasterRoleAction : AdwsAction<MoveOperationMasterRoleResponse>
{
    public OperationMasterRole Role { get; set; }

    /// <summary>
    /// Take the role when its holder does not give it. That one must never come back: there would be two.
    /// </summary>
    public bool Seize { get; set; }

    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "MoveADOperationMasterRole";

    internal override string ElementName => "MoveADOperationMasterRoleRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Role = (OperationMasterRole)fields.Choice("OperationMasterRole", (int)Role, AdwsDomainController.RoleNames);
        Seize = fields.Flag("Seize", Seize);
    }
}

/// <summary>The answer to a <see cref="MoveOperationMasterRoleAction"/>.</summary>
public sealed class MoveOperationMasterRoleResponse : AdwsContract
{
    /// <summary>The holder did not give the role.</summary>
    public bool WasSeized { get; set; }

    internal override string ElementName => "MoveADOperationMasterRoleResponse";

    internal override void Exchange(AdwsFields fields) => WasSeized = fields.Flag("WasSeized", WasSeized);
}

/// <summary>Enables an optional feature, or disables it. Most cannot be disabled again.</summary>
public sealed class ChangeOptionalFeatureAction : AdwsAction<ChangedResponse>
{
    /// <summary>The DN of what it is for: <c>CN=Partitions</c> of the configuration for a forest.</summary>
    public string Scope { get; set; } = "";

    public bool Enable { get; set; }

    /// <summary>Its GUID, as text.</summary>
    public string Feature { get; set; } = "";

    public override AdwsService Service => AdwsService.TopologyManagement;

    internal override string Name => "ChangeOptionalFeature";

    internal override string ElementName => "ChangeOptionalFeatureRequest";

    internal override void Exchange(AdwsFields fields)
    {
        Scope = fields.Text("DistinguishedName", Scope);
        Enable = fields.Flag("Enable", Enable);
        Feature = fields.Text("FeatureId", Feature);
    }
}
