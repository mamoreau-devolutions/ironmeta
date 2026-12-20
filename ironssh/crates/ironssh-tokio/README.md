# ironssh-tokio

The Tokio client of IronSSH, on top of `ironssh-connector`. A background task owns the TCP stream and the
connector; `Client` and `Channel` are handles that talk to it.

- `Client::connect` (or `connect_stream` over any `AsyncRead + AsyncWrite`) runs the key exchange and
  authenticates (`password`, `keyboard-interactive`).
- `Client::exec` runs a command and collects standard output, standard error and the exit status.
- `Client::open_session` gives a `Channel`: channel requests (`exec`, or any `ChannelRequestKind` such as a
  pseudo-terminal, shell or subsystem), `write` with flow control, `eof`, `close`, and the events in order
  from `next_event`. Any number of channels share one connection, and `Client` clones freely.
- `Client::rekey` and `Client::disconnect`. The connection closes when the last handle goes away.

Planned: public key and Kerberos authentication, port forwarding, `AsyncRead` / `AsyncWrite` channel
adapters.
