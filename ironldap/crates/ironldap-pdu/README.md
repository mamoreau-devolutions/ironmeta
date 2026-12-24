# ironldap-pdu

LDAPv3 messages ([RFC 4511]) and the Active Directory controls of [MS-ADTS], encoded and decoded with the
BER primitives of `ironldap-core`.

- `LdapMessage` and `ProtocolOp`: every operation of RFC 4511 (bind, unbind, search and its results,
  modify, add, delete, modify DN, compare, abandon, extended and intermediate responses), with
  `LdapResult` and `ResultCode`. Bind requests also carry the Sicily choices Active Directory uses for NTLM.
- `message_len`: the size of the next message from its header, for stream readers.
- `Filter`: search filters, on the wire and in their string form ([RFC 4515]) with `Filter::parse` and
  `Display`; `Filter::parse_lenient` for filters that users type.
- `controls`: `Control`, the `ControlValue` trait that types the value of a control, and paged results
  ([RFC 2696]), server-side sorting ([RFC 2891]), virtual list views, ManageDsaIT, proxied authorization
  and assertion.
- `ad`: the `LDAP_SERVER_*` controls of [MS-ADTS] 3.1.1.3.4.1 (SD flags, show deleted and recycled,
  DirSync, extended DN, search options, tree delete, ASQ, quota, policy hints, search hints, …);
  the values of its attributes: `userAccountControl`, FILETIME and generalized time dates, the Win32 error of a
  diagnostic message; managed passwords: Windows LAPS (in clear, and the encrypted form, whose blob the caller decrypts
  with DPAPI-NG; tested with values made by hand, not with one that Windows LAPS stored) and group managed service accounts; `NetlogonResponse`, the
  answer to an LDAP ping; and `Principal`, the search for the users, computers and groups that a typed name may mean;
  `ForestDomain`, `DomainTrust` and `AccountName`: the domains that a user may belong to, and the forms of a name.
  `SiteTopology`, `Site`, `SiteSubnet` and `SiteLink`: the sites of a forest, and the requests that change them.
- `dns`: the DNS messages of a query for SRV records ([RFC 2782]).
- `sddl`: the SDDL text of security descriptors and SIDs ([MS-DTYP] 2.5.1), the same as Windows writes, for
  reading `nTSecurityDescriptor`.
- `extended`: StartTLS, "Who am I?", fast bind, TTL refresh, batched requests, password modify, cancel,
  and the Notice of Disconnection.
- `ValueRange`: ranged retrieval of attribute values ([MS-ADTS] 3.1.1.3.1.3.3), `member;range=0-1499`, and
  `SearchResultEntry::ranged_attribute`.
- `LdapUrl`: LDAP URLs ([RFC 4516]), the form of referrals and continuation references, and
  `LdapUrl::continue_search` for the search to send where one points.

This crate performs no I/O.

[RFC 4511]: https://www.rfc-editor.org/rfc/rfc4511
[RFC 4515]: https://www.rfc-editor.org/rfc/rfc4515
[RFC 2696]: https://www.rfc-editor.org/rfc/rfc2696
[RFC 2782]: https://www.rfc-editor.org/rfc/rfc2782
[RFC 2891]: https://www.rfc-editor.org/rfc/rfc2891
[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[MS-DTYP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-dtyp/
[RFC 4516]: https://www.rfc-editor.org/rfc/rfc4516
