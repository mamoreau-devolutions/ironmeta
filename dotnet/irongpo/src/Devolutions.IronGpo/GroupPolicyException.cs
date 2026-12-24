namespace Devolutions.IronGpo;

public enum GroupPolicyError
{
    /// <summary>The directory has no such object, or does not show it to this account.</summary>
    NotFound,

    /// <summary>The domain controller cannot be used: what it says about itself is not enough, or it has no SYSVOL.</summary>
    Controller,

    /// <summary>The files of the policy cannot be read.</summary>
    NoFiles,

    /// <summary>A policy or a backup has more files, or larger ones, than are read.</summary>
    TooLarge,
}

/// <summary>
/// What is wrong with the policies themselves. Errors of the two connections are those of the LDAP and the SMB client, and what
/// cannot be understood is a <see cref="IronMeta.Core.WireFormatException"/>.
/// </summary>
public sealed class GroupPolicyException(GroupPolicyError error, string message) : IOException(message)
{
    public GroupPolicyError Error { get; } = error;
}
