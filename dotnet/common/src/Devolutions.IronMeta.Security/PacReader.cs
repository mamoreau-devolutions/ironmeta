using System.Buffers.Binary;
using System.Globalization;
using System.Text;

namespace Devolutions.IronMeta.Security;

/// <summary>
/// Reads the PAC of a ticket (MS-PAC). The native library has checked its signature, its name and its time already, and gives it
/// only if they are right.
/// </summary>
internal static class PacReader
{
    private const uint LogonInfo = 1;
    private const uint ClientInfo = 10;
    private const uint UpnDnsInfo = 12;

    /// <summary>The size of a <c>PAC_INFO_BUFFER</c> (MS-PAC 2.4).</summary>
    private const int InfoBufferLength = 16;

    /// <summary>The most sub-authorities of a SID (MS-DTYP 2.4.2.2).</summary>
    private const int MaxSubAuthorities = 15;

    // UserFlags (MS-PAC 2.5).
    private const uint HasExtraSids = 0x20;
    private const uint HasResourceGroups = 0x200;

    /// <summary><c>SE_GROUP_ENABLED</c> (MS-PAC 2.2.1).</summary>
    private const uint GroupEnabled = 4;

    // Flags of UPN_DNS_INFO (MS-PAC 2.10).
    private const uint NoUpnAttribute = 1;
    private const uint HasSamNameAndSid = 2;

    /// <summary>
    /// The version of the encoding, little-endian integers, and the size of this header (MS-RPCE 2.2.6: type serialization
    /// version 1).
    /// </summary>
    private const uint EncodingHeader = 0x00081001;

    private static readonly UnicodeEncoding s_utf16 = new(bigEndian: false, byteOrderMark: false, throwOnInvalidBytes: true);

    /// <exception cref="SecurityContextException">The PAC is malformed, or has two different accounts.</exception>
    internal static KerberosIdentity Read(ReadOnlySpan<byte> pac)
    {
        var logon = ReadLogon(Find(pac, LogonInfo, out var found));
        if (!found)
        {
            throw Invalid("it has no logon information");
        }

        var (user, groups, disabledGroups) = logon.GetSids();
        string? upn = null, dnsDomain = null;
        var isConstructed = false;
        var names = Find(pac, UpnDnsInfo, out found);
        if (found)
        {
            var reader = new Reader(names);
            upn = ReadName(names, ref reader);
            dnsDomain = ReadName(names, ref reader);
            var flags = reader.UInt32();
            isConstructed = (flags & NoUpnAttribute) != 0;
            if ((flags & HasSamNameAndSid) != 0)
            {
                var account = Utf16(ReadField(names, ref reader));
                var sid = new Reader(ReadField(names, ref reader));
                if (account != logon.AccountName || ReadSid(ref sid).ToString() != user)
                {
                    throw Invalid("it has two different accounts");
                }
            }
        }

        var client = new Reader(Find(pac, ClientInfo, out _));

        // The time of the logon, then the name of the ticket (MS-PAC 2.7).
        client.Skip(sizeof(ulong));
        var ticketName = Utf16(client.Bytes(client.UInt16()));
        return new KerberosIdentity
        {
            UserSid = user,
            GroupSids = groups,
            DisabledGroupSids = disabledGroups,
            TicketName = GetKind(ticketName, logon, upn, dnsDomain),
            AccountName = logon.AccountName,
            DomainName = logon.DomainName,
            UserPrincipalName = upn,
            IsUserPrincipalNameConstructed = isConstructed,
            DnsDomainName = dnsDomain,
        };
    }

    /// <summary>How the name of the ticket, its components with <c>/</c> between them, relates to the account.</summary>
    private static TicketNameKind GetKind(string name, Logon logon, string? upn, string? dnsDomain)
    {
        var at = name.LastIndexOf('@');
        var user = at < 0 ? name : name[..at];
        if (user.Length != 0 && IsSameName(user, logon.AccountName) && (at < 0 || IsDomain(name[(at + 1)..])))
        {
            return TicketNameKind.Account;
        }

        var isUpn = false;
        if (upn is not null)
        {
            // A sAMAccountName has no '/', so a name with one and without a domain is the name of no other account.
            var suffix = upn.LastIndexOf('@');
            isUpn = at >= 0
                ? IsSameName(name, upn)
                : name.Contains('/') && suffix >= 0 && IsSameName(name, upn[..suffix]) && IsDomain(upn[(suffix + 1)..]);
        }

        return isUpn ? TicketNameKind.UserPrincipalName : TicketNameKind.Other;

        bool IsDomain(string domain) =>
            IsSameName(domain, logon.DomainName) || (dnsDomain is not null && IsSameName(domain, dnsDomain));
    }

    /// <summary>Ordinal, so that a character of ASCII is never the same as one outside of it.</summary>
    private static bool IsSameName(string a, string b) => a.Equals(b, StringComparison.OrdinalIgnoreCase);

    /// <summary>
    /// The first buffer of the type: the others must be ignored, as must unknown types (MS-PAC 2.4).
    /// </summary>
    private static ReadOnlySpan<byte> Find(ReadOnlySpan<byte> pac, uint type, out bool found)
    {
        var reader = new Reader(pac);
        var count = reader.UInt32();
        if (reader.UInt32() != 0)
        {
            throw Invalid("its version is unknown");
        }

        if (count > reader.Remaining / InfoBufferLength)
        {
            throw Invalid("it has too many buffers");
        }

        for (var i = 0; i < count; i++)
        {
            var bufferType = reader.UInt32();
            var length = reader.UInt32();
            var offset = reader.UInt64();
            if (offset > (uint)pac.Length || length > (uint)pac.Length - offset)
            {
                throw Invalid("a buffer is out of range");
            }

            if (bufferType == type)
            {
                found = true;
                return pac.Slice((int)offset, (int)length);
            }
        }

        found = false;
        return default;
    }

    /// <summary>Reads the NDR encoding of a pointer to a <c>KERB_VALIDATION_INFO</c> (MS-PAC 2.5).</summary>
    private static Logon ReadLogon(ReadOnlySpan<byte> data)
    {
        if (data.IsEmpty)
        {
            throw Invalid("it has no logon information");
        }

        var header = new Reader(data);
        if (header.UInt32() != EncodingHeader)
        {
            throw Invalid("the encoding of the logon information is unknown");
        }

        header.Skip(4);
        var length = header.UInt32();
        header.Skip(4);
        if (length > (uint)header.Remaining)
        {
            throw Invalid("it is too short");
        }

        var reader = new Reader(header.Bytes((int)length));
        if (reader.UInt32() == 0)
        {
            throw Invalid("it has no logon information");
        }

        // Six times, from LogonTime to PasswordMustChange, then from EffectiveName to HomeDirectoryDrive.
        reader.Skip(6 * 8);
        var names = new UnicodeString[6];
        for (var i = 0; i < names.Length; i++)
        {
            names[i] = UnicodeString.Read(ref reader);
        }

        // LogonCount and BadPasswordCount.
        reader.Skip(4);
        var userId = reader.UInt32();
        var primaryGroupId = reader.UInt32();
        var groupCount = reader.UInt32();
        var groups = reader.UInt32();
        var userFlags = reader.UInt32();

        // UserSessionKey.
        reader.Skip(16);
        var logonServer = UnicodeString.Read(ref reader);
        var domainName = UnicodeString.Read(ref reader);
        var domainSid = reader.UInt32();

        // Reserved1, UserAccountControl, SubAuthStatus, two times, FailedILogonCount and Reserved3.
        reader.Skip(8 + 4 + 4 + (2 * 8) + 4 + 4);
        var extraSidCount = reader.UInt32();
        var extraSids = reader.UInt32();
        var resourceDomainSid = reader.UInt32();
        var resourceGroupCount = reader.UInt32();
        var resourceGroups = reader.UInt32();

        // What the pointers of the structure refer to follows it, in the same order.
        var accountName = names[0].ReadValue(ref reader);
        foreach (var name in names.AsSpan(1))
        {
            _ = name.ReadValue(ref reader);
        }

        var groupList = ReadGroups(ref reader, groups, groupCount);
        _ = logonServer.ReadValue(ref reader);
        var domain = domainName.ReadValue(ref reader);
        var domainSidValue = ReadSid(ref reader, domainSid);
        var extraSidList = ReadExtraSids(ref reader, extraSids, extraSidCount);
        var resourceDomainSidValue = ReadSid(ref reader, resourceDomainSid);
        var resourceGroupList = ReadGroups(ref reader, resourceGroups, resourceGroupCount);

        // The last lists have a meaning only with their flag.
        return new Logon(
            accountName,
            domain,
            domainSidValue,
            userId,
            primaryGroupId,
            groupList,
            (userFlags & HasExtraSids) != 0 ? extraSidList : [],
            resourceDomainSidValue,
            (userFlags & HasResourceGroups) != 0 ? resourceGroupList : []);
    }

    /// <summary>
    /// The number of elements of an array that <paramref name="pointer"/> refers to. The rest of the data has room for them.
    /// </summary>
    private static int ReadCount(ref Reader reader, uint pointer, uint count, int elementLength)
    {
        if (pointer == 0)
        {
            return count == 0 ? 0 : throw Invalid("a list has a length and no elements");
        }

        reader.Align();
        if (reader.UInt32() != count)
        {
            throw Invalid("the lengths of a list do not agree");
        }

        return count <= reader.Remaining / elementLength ? (int)count : throw Invalid("a list is too long");
    }

    /// <summary>An array of <c>GROUP_MEMBERSHIP</c> (MS-PAC 2.2.2), or the fixed part of one of <c>KERB_SID_AND_ATTRIBUTES</c>.</summary>
    private static (uint Value, uint Attributes)[] ReadGroups(ref Reader reader, uint pointer, uint count)
    {
        var groups = new (uint, uint)[ReadCount(ref reader, pointer, count, 8)];
        for (var i = 0; i < groups.Length; i++)
        {
            groups[i] = (reader.UInt32(), reader.UInt32());
        }

        return groups;
    }

    private static (Sid Sid, uint Attributes)[] ReadExtraSids(ref Reader reader, uint pointer, uint count)
    {
        var entries = ReadGroups(ref reader, pointer, count);
        var sids = new (Sid, uint)[entries.Length];
        for (var i = 0; i < sids.Length; i++)
        {
            sids[i] = (ReadSid(ref reader, entries[i].Value) ?? throw Invalid("a SID is null"), entries[i].Attributes);
        }

        return sids;
    }

    /// <summary>The <c>RPC_SID</c> that <paramref name="pointer"/> refers to, or null for a null pointer.</summary>
    private static Sid? ReadSid(ref Reader reader, uint pointer)
    {
        if (pointer == 0)
        {
            return null;
        }

        reader.Align();
        var count = reader.UInt32();
        var sid = ReadSid(ref reader);
        return sid.SubAuthorities.Length == count ? sid : throw Invalid("the lengths of a SID do not agree");
    }

    private static Sid ReadSid(ref Reader reader)
    {
        var header = reader.Bytes(8);
        if (header[0] != 1 || header[1] > MaxSubAuthorities)
        {
            throw Invalid("a SID is malformed");
        }

        // The authority has the last six bytes.
        var authority = BinaryPrimitives.ReadUInt64BigEndian(header) & 0xFFFFFFFFFFFF;
        var subAuthorities = new uint[header[1]];
        foreach (ref var value in subAuthorities.AsSpan())
        {
            value = reader.UInt32();
        }

        return new Sid(authority, subAuthorities);
    }

    /// <summary>A name of <c>UPN_DNS_INFO</c>, or null if it is empty.</summary>
    private static string? ReadName(ReadOnlySpan<byte> data, ref Reader reader) =>
        Utf16(ReadField(data, ref reader)) is { Length: > 0 } name ? name : null;

    private static ReadOnlySpan<byte> ReadField(ReadOnlySpan<byte> data, ref Reader reader)
    {
        var length = reader.UInt16();
        var offset = reader.UInt16();
        return offset + length <= data.Length ? data.Slice(offset, length) : throw Invalid("a name is out of range");
    }

    private static string Utf16(ReadOnlySpan<byte> value)
    {
        try
        {
            return s_utf16.GetString(value);
        }
        catch (DecoderFallbackException e)
        {
            throw Invalid("a name is not valid UTF-16", e);
        }
    }

    private static SecurityContextException Invalid(string reason, Exception? innerException = null) =>
        new(SecurityError.InvalidToken, $"the PAC of the client's ticket is not valid: {reason}", innerException: innerException);

    private readonly record struct Sid(ulong Authority, uint[] SubAuthorities)
    {
        /// <summary>The SID of an account or a group of the domain with this SID.</summary>
        internal Sid Account(uint id) => SubAuthorities.Length < MaxSubAuthorities
            ? new Sid(Authority, [.. SubAuthorities, id])
            : throw Invalid("the SID of the domain is too long");

        /// <summary>As in MS-DTYP 2.4.2.1: an authority of 2^32 and more is in hexadecimal.</summary>
        public override string ToString()
        {
            var text = new StringBuilder("S-1-");
            _ = Authority <= uint.MaxValue
                ? text.Append(Authority)
                : text.Append(CultureInfo.InvariantCulture, $"0x{Authority:x12}");
            foreach (var value in SubAuthorities)
            {
                _ = text.Append('-').Append(value);
            }

            return text.ToString();
        }
    }

    /// <summary>The members of <c>KERB_VALIDATION_INFO</c> that an identity takes.</summary>
    /// <param name="Groups">Relative to the SID of the domain, with their attributes.</param>
    private sealed record Logon(
        string AccountName,
        string DomainName,
        Sid? DomainSid,
        uint UserId,
        uint PrimaryGroupId,
        (uint Id, uint Attributes)[] Groups,
        (Sid Sid, uint Attributes)[] ExtraSids,
        Sid? ResourceDomainSid,
        (uint Id, uint Attributes)[] ResourceGroups)
    {
        /// <summary>The SID of the account, and those of its groups, each one once.</summary>
        internal (string User, IReadOnlyList<string> Groups, IReadOnlyList<string> DisabledGroups) GetSids()
        {
            var domain = DomainSid ?? throw Invalid("it has no SID of the domain of the account");
            var extraSids = ExtraSids.AsSpan();
            Sid user;
            if (UserId != 0)
            {
                user = domain.Account(UserId);
            }
            else if (!extraSids.IsEmpty)
            {
                // MS-PAC 2.5: the first one is then the SID of the account.
                user = extraSids[0].Sid;
                extraSids = extraSids[1..];
            }
            else
            {
                throw Invalid("it has no SID of the account");
            }

            var enabled = new List<string>();
            var disabled = new List<string>();
            if (PrimaryGroupId != 0)
            {
                Add(domain.Account(PrimaryGroupId), GroupEnabled);
            }

            foreach (var (id, attributes) in Groups)
            {
                Add(domain.Account(id), attributes);
            }

            foreach (var (sid, attributes) in extraSids)
            {
                Add(sid, attributes);
            }

            foreach (var (id, attributes) in ResourceGroups)
            {
                var resourceDomain = ResourceDomainSid ?? throw Invalid("it has no SID of the domain of the resource groups");
                Add(resourceDomain.Account(id), attributes);
            }

            // A group that is in two lists is enabled if one of them says so.
            var seen = new HashSet<string>(StringComparer.Ordinal);
            return (
                user.ToString(),
                enabled.Where(seen.Add).ToList().AsReadOnly(),
                disabled.Where(seen.Add).ToList().AsReadOnly());

            void Add(Sid sid, uint attributes) =>
                ((attributes & GroupEnabled) != 0 ? enabled : disabled).Add(sid.ToString());
        }
    }

    /// <summary>The fixed part of an <c>RPC_UNICODE_STRING</c>. The lengths are in bytes.</summary>
    private readonly record struct UnicodeString(ushort Length, ushort MaxLength, uint Pointer)
    {
        internal static UnicodeString Read(ref Reader reader) => new(reader.UInt16(), reader.UInt16(), reader.UInt32());

        internal string ReadValue(ref Reader reader)
        {
            if (Pointer == 0)
            {
                return Length == 0 ? string.Empty : throw Invalid("a string has a length and no characters");
            }

            reader.Align();
            var maxCount = reader.UInt32();
            var offset = reader.UInt32();
            var count = reader.UInt32();
            return Length % 2 == 0 && maxCount == MaxLength / 2 && offset == 0 && count == Length / 2
                ? Utf16(reader.Bytes(Length))
                : throw Invalid("the lengths of a string do not agree");
        }
    }

    /// <summary>Reads little-endian values, and never past the end.</summary>
    private ref struct Reader(ReadOnlySpan<byte> data)
    {
        private readonly ReadOnlySpan<byte> _data = data;
        private int _position;

        internal readonly int Remaining => _data.Length - _position;

        internal ReadOnlySpan<byte> Bytes(int length)
        {
            if (length > Remaining)
            {
                throw Invalid("it is too short");
            }

            var bytes = _data.Slice(_position, length);
            _position += length;
            return bytes;
        }

        internal void Skip(int length) => _ = Bytes(length);

        internal ushort UInt16() => BinaryPrimitives.ReadUInt16LittleEndian(Bytes(sizeof(ushort)));

        internal uint UInt32() => BinaryPrimitives.ReadUInt32LittleEndian(Bytes(sizeof(uint)));

        internal ulong UInt64() => BinaryPrimitives.ReadUInt64LittleEndian(Bytes(sizeof(ulong)));

        /// <summary>Skips to a multiple of four, where NDR puts what a pointer refers to.</summary>
        internal void Align() => Skip(-_position & 3);
    }
}
