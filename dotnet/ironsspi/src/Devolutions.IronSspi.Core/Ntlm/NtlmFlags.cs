namespace Devolutions.IronSspi.Ntlm;

/// <summary><c>NEGOTIATE</c> flags (MS-NLMP 2.2.2.5), those that this library sets or reads.</summary>
[Flags]
internal enum NtlmFlags : uint
{
    None = 0,
    Unicode = 0x0000_0001,
    Oem = 0x0000_0002,
    RequestTarget = 0x0000_0004,
    Sign = 0x0000_0010,
    Seal = 0x0000_0020,
    LmKey = 0x0000_0080,
    Ntlm = 0x0000_0200,
    DomainSupplied = 0x0000_1000,
    WorkstationSupplied = 0x0000_2000,
    AlwaysSign = 0x0000_8000,
    ExtendedSessionSecurity = 0x0008_0000,
    TargetInfo = 0x0080_0000,
    Version = 0x0200_0000,
    Key128 = 0x2000_0000,
    KeyExchange = 0x4000_0000,
    Key56 = 0x8000_0000,
}
