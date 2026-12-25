# ironldap-adws

Active Directory Web Services (TCP port 9389), without I/O. The client is `ironldap_tokio::adws`.

- `framing`: the records of the .NET message framing protocol ([MC-NMF]), those of a duplex session.
- `negotiate`: the frames of the .NET NegotiateStream protocol ([MS-NNS]), which carry the authentication tokens, then
  the protected data. The caller makes the tokens and protects the data.
- `xml`: an XML document as a tree, whose values keep their types (`Element`, `Text`).
- `binary`: that tree in the .NET binary format ([MC-NBFX]) with the strings of SOAP ([MC-NBFS]), and with the strings
  that the two sides exchange during a session ([MC-NBFSE]).

- `session`: a session from its opening to its end, for a client (`ClientSession`) and for a server (`ServerSession`).
- `soap`: SOAP 1.2 messages with WS-Addressing, and their faults.
- `operations`: Get, Put, Create, Delete, Enumerate, Pull and Release, with the requests and the entries of LDAP ([MS-ADDM], [MS-WSDS],
  [MS-WSPELD], [MS-WSTIM]).
- `actions`: the custom actions ([MS-ADCAP]): members of a group, groups of an account, names in another form,
  the domain, the forest, domain controllers, passwords, operation master roles, optional features. `Action` is for a client, and for a server too.
- `proxy`: `Rules`, what a proxy lets through by the rules of a `Policy`: reading only, denied operations,
  names, attributes and controls.
- `requests`: Get, Put and the others for a server or a proxy: what a request asks for, and the answers.

What comes from the network is bounded: the size of a message, the depth and the number of nodes of a document, the
text that references expand to, and the strings that a session keeps (`Limits`, `ReceivedStrings::new`, `SessionLimits`).

Not supported: unsized envelopes (a duplex session has none). Comments are skipped.

[MS-ADDM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-addm/
[MS-WSDS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wsds/
[MS-WSPELD]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wspeld/
[MS-WSTIM]: https://learn.microsoft.com/openspecs/windows_protocols/ms-wstim/
[MS-ADCAP]: https://learn.microsoft.com/openspecs/windows_protocols/ms-adcap/
[MC-NMF]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nmf/
[MS-NNS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-nns/
[MC-NBFX]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfx/
[MC-NBFS]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfs/
[MC-NBFSE]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfse/
