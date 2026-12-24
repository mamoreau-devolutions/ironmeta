# ironldap-adws

The lower layers of Active Directory Web Services (TCP port 9389), without I/O. The SOAP operations and a client are not
here yet.

- `framing`: the records of the .NET message framing protocol ([MC-NMF]), those of a duplex session.
- `negotiate`: the frames of the .NET NegotiateStream protocol ([MS-NNS]), which carry the authentication tokens, then
  the protected data. The caller makes the tokens and protects the data.
- `xml`: an XML document as a tree, whose values keep their types (`Element`, `Text`).
- `binary`: that tree in the .NET binary format ([MC-NBFX]) with the strings of SOAP ([MC-NBFS]), and with the strings
  that the two sides exchange during a session ([MC-NBFSE]).

What comes from the network is bounded: the size of a message, the depth and the number of nodes of a document, the
text that references expand to, and the strings that a session keeps (`Limits`, `ReceivedStrings::new`).

Not supported: unsized envelopes (a duplex session has none). Comments are skipped.

[MC-NMF]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nmf/
[MS-NNS]: https://learn.microsoft.com/openspecs/windows_protocols/ms-nns/
[MC-NBFX]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfx/
[MC-NBFS]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfs/
[MC-NBFSE]: https://learn.microsoft.com/openspecs/windows_protocols/mc-nbfse/
