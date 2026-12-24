namespace Devolutions.IronGpo.Pdu;

/// <summary>
/// What a computer does with the policies of the users who log on to it: <c>UserPolicyMode</c>, in
/// <see cref="RegistryPolicy.Loopback"/>.
/// </summary>
public enum LoopbackMode
{
    /// <summary>Users get the policies of the place where they are.</summary>
    Off,

    /// <summary>They get those too, and those of the place where the computer is are stronger.</summary>
    Merge,

    /// <summary>They get those of the place where the computer is, and no others.</summary>
    Replace,
}
