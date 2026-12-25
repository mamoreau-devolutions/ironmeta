# ironldap-tokio

The Tokio LDAP client on top of `ironldap-connector`:

- Transports: LDAP over TCP, StartTLS, LDAPS; TLS with rustls and the aws-lc-rs provider, the system's trusted
  roots plus an optional private CA (or no verification, for test labs)
- Binds: anonymous, simple (refused without TLS unless allowed), SASL `GSS-SPNEGO` with NTLM, Kerberos or Negotiate,
  or `GSSAPI` (Kerberos); Sicily NTLM (`Auth::Sicily`); SASL `EXTERNAL` with a TLS client certificate
  (`Auth::External`, `TlsOptions::client_certificate`). `TlsOptions::certificate_check` lets the application decide
  on the server's certificate, such as one it trusts by thumbprint. Without TLS the bind negotiates a sealing SASL security
  layer; with TLS it sends the `tls-server-end-point` channel binding, hashed as RFC 5929 says. The SPN defaults to
  `ldap/<dnsHostName>` from the rootDSE; without a verified TLS certificate, anyone could forge that name, so it only
  completes a short host name or replaces an address.
- Kerberos reaches the KDC over TCP or UDP (`tcp://`, `udp://`), or through a KDC proxy ([MS-KKDCP]) for
  `https://` and `http://` KDC URLs: the client posts the messages itself on the runtime, trusting the system's
  roots plus an optional CA (or that CA alone, `exclude_system_roots`), with a timeout and a cap on the response
  size (`ClientConfig::kdc_proxy`).
- `Client`: a cloneable handle on one connection. Each request gets the next message id; an I/O task writes the
  requests and routes the responses to their request, so requests from several tasks run concurrently.
- Searches stream their entries (`Search::next`), are abandoned when dropped, and `search_paged` runs a paged
  search (RFC 2696) page after page.
- Add, modify, delete, modify DN, compare, extended operations, "Who am I?", TTL refresh of dynamic objects
  (`Client::ttl_refresh`), Active Directory batches (`Client::batch`: searches and writes run in order, and
  undone together when one fails), rootDSE, abandon, unbind (`Client::closed` waits until the server has the last requests).
- A Notice of Disconnection, or any loss of the connection, fails the requests in progress with
  `Error::Closed`.
- `Client::read_all_values` reads every value of a large attribute, such as a group's `member`, range after
  range.
- `Client::rebind` binds again on the open connection, replacing the SASL security layer. After
  `Client::fast_bind`, Active Directory's fast concurrent bind mode, simple rebinds only check credentials.
- Active Directory: `Client::dirsync` runs a DirSync search in as many rounds as the server needs and returns
  the changes with the next cookie; `change_password` and `reset_password` write `unicodePwd`. A search with
  the change notification control stays open and yields the entries as they change.
- `Client::ping`: what a domain controller is (an LDAP ping, [MS-ADTS] 6.3.3), without a bind: the names of its
  domain, its site and the client's.
- `DomainControllerLocator`: finds the domain controllers of a domain in DNS and connects to the first that works, in
  the client's site when it can. It goes on to the next one only when a controller cannot be reached or does not
  serve: a refused password or certificate ends the search. DNS proves nothing, so it uses only names in the domain.
  `connect_to` takes a list of servers instead. `locate` finds the same controller without a bind, as `DsGetDcName`
  does; nothing is cached, so each call looks again. `DnsResolver` asks the DNS servers of the system (Windows, or
  `/etc/resolv.conf`) or given ones; `SrvResolver` is the trait for another resolver.
  The domain may also be given by its short name (NetBIOS), one without a dot: `find_domain` finds its DNS name, and
  `connect` and `locate` use it. Windows knows the domains of the computer's forest and those it trusts
  (`DsGetDcName`). Elsewhere, or on a computer outside of the domain, give `known_domains`: their controllers know their
  own short name, and, for an account that may read it, the domains of their forest and those they trust.
  `ShortNameResolver` is the trait for another source.
- `Client::logon_identity`: the SID of the account that the connection is bound as and those of all its groups, nested
  ones too, as Active Directory itself sees them. After a connection with a name and a password over TLS, that is the
  login check of an application; `Error::logon_error` tells why one was refused, such as an expired password. The local
  groups of a computer are not among them, nor are its local accounts.
- `Client::find_principals_by_name`: the account of an exact name, `DOMAIN\user`, `user@domain` or `user`;
  `Client::forest_domains`: the domains of the forest with both of their names; `Client::domain_trusts`: the trusts of a
  domain, inside the forest and outside. `ForestDomain::of_entry` tells the domain of an account found on a global
  catalog, whose own port does not list the domains: ask the LDAP port. They were tried on a forest of one domain without a trust: several domains and
  trusts are tested with the test server only.
- `Client::site_topology`: the sites of the forest, their controllers, subnets and links, and the site of an address
  (`SiteTopology::site_of`). `Client::create_site` and `remove_site` change several entries; the types themselves make the
  requests for subnets and links, and for what a changed copy has different (`changes_to`). Changes were tried on the test
  server only.
- `Client::read_laps_password`: the password that Windows LAPS manages for a computer, from its attribute to the clear
  text. The application decrypts the blob of an encrypted one (DPAPI-NG): this crate has no function for it. No value
  that Windows LAPS stored has been read.
- `ManagedAccount`: logs in as a group managed service account, with the password that `Client::read_managed_password` reads
  over an encrypted connection. It keeps the password until Active Directory says to read it again, and wipes it. When a
  login is refused, it tries the password before, then reads again: see [below](#group-managed-service-accounts).
- `Client::find_principals`: the users, computers and groups that a typed name may mean, for a window to select one, in
  a domain or, on a global catalog, in the forest. Accounts local to a computer are not in the directory.
- `ClientConfig::connector` opens the connections in place of TCP, for tunnels and gateways that must open several:
  failover, referrals, proxies.
- Referrals are never followed on their own: searches yield `SearchItem::Reference`s and `Error::referrals`
  gives the URLs of a `referral` result. `ReferralFollower` is the opt-in: it runs a search and the searches
  its references and referrals point to, with a hop limit, on connections opened from a template
  configuration (an `ldap` URL never drops a TLS template's protection), an optional address map, `with_configure`
  to give each server its own credentials or refuse it, as the URLs come from a server, and an
  optional locator for URLs that name a domain, as those of Active Directory do. On Windows, a connection is reused
  within one logon session only, as threads can impersonate several users.
- The bind of `Credentials::current_user` is for the Windows user of the thread that starts the call, although the task may
  go on with another one. `ClientConfig::keep_current_user` notes the user earlier, before a task is spawned.
- `proxy`: an LDAP proxy for one client connection at a time (`proxy::relay`, `proxy::relay_ldaps`). It
  connects to the server (`ProxyConfig::upstream`: plain, StartTLS or LDAPS) and runs the connector's `Relay`
  between the two, so a `MessageFilter` sees each message and forwards, rewrites, denies or drops it. TLS ends
  at the proxy, which offers LDAPS and StartTLS with its own certificate (`server_tls_config`); a SASL
  security layer runs end to end, so after such a bind the proxy passes the traffic through unseen, or closes
  it (`ProxyConfig::allow_sasl_layer`). `proxy::terminate` injects credentials instead: the client binds to
  the proxy (a simple bind an `Authenticator` checks or, with `ProxyConfig::client_sasl`, a `GSS-SPNEGO`,
  `GSSAPI` or Sicily bind with a proxy credential: NTLM, or Kerberos for a service key, sealed as the client
  asks), and the proxy sends its requests on a `Client` bound with credentials of its own (`upstream.auth`, or
  per client `Authenticator::upstream_auth` from the verified `ClientIdentity`; on TLS, the client's NTLM or
  Kerberos channel binding is checked against the proxy's certificate, `ProxyConfig::client_channel_binding`
  and `with_tls_certificate` (or `client_transport_is_tls` for a client whose TLS the caller ended); a client
  may also bind with SASL `EXTERNAL` and a TLS client certificate, which the proxy asks for with
  `server_tls_config_with_client_ca` and `Authenticator::authenticate_certificate` names; opened at
  the client's bind, or
  anonymously for a rootDSE read before it), under the client's message ids, so the filter sees everything. Windows' own SSPI binds to it with NTLM, `GSS-SPNEGO` and Sicily. The client stream
  can be anything (a gateway's WebSocket); `proxy::relay_streams` and `proxy::terminate_streams` also take the
  server stream from the caller (a gateway's outbound connection), so nothing is dialed: the proxy runs StartTLS
  or the LDAPS handshake over it as configured, and `Client::connect_over` does the same for a client.
- `adws_proxy::serve`: a proxy for one connection of Active Directory Web Services. The client logs on to the proxy (NTLM, or
  Kerberos for a service key), which has a session and credentials of its own at the server. Envelopes go on as they are, but
  for the address of the server; a `Policy` applies as to LDAP (reading only, names,
  attributes, controls), and an unknown action is always refused.
- `adws::AdwsClient`: Active Directory Web Services (port 9389), for a network that lets only that port through. It reads
  objects and searches with the same filters and entries as LDAP, with NTLM or Kerberos, and it
  creates, changes, renames and deletes objects with the requests of LDAP. Changes were tried on the test server only.
  It also gives what takes many searches in LDAP: the nested members of a group, the groups of an account, names in another
  form, the domain, the forest and its domain controllers (`group_members`, `domain`, ...). It sets and changes passwords, and moves operation master roles
  and enables optional features: the names of those that cannot be taken back lightly end with `_for_good`.
- `Client::send`: any request, with its responses as they come (`Exchange`), for proxies and operations
  without a method of their own.

```rust,ignore
use ironldap_tokio::{Auth, Client, ClientConfig, connector::Credentials};

let config = ClientConfig::new("dc.example.com")
    .with_auth(Auth::Sasl(Credentials::new("EXAMPLE\\alice", "password")));
let client = Client::connect(&config).await?;
println!("{}", client.who_am_i().await?);
```

## Group managed service accounts

`ManagedAccount` gives the password to any client that logs in with Kerberos. Here, to SQL Server with `ironsql`:

```rust,ignore
use ironldap_tokio::connector::Credentials;
use ironldap_tokio::pdu::ad::AccountPassword;
use ironldap_tokio::{Auth, Client, ClientConfig, ManagedAccount};
use ironsql_tokio::{connector, Config};

// An account that may read the password; `Seal`, the default, encrypts what follows the bind.
let reader = ClientConfig::new("dc.example.com").with_auth(Auth::Sasl(Credentials::new("EXAMPLE\\reader", password)));
let account = ManagedAccount::new("CN=app,CN=Managed Service Accounts,DC=example,DC=com", async || {
    Client::connect(&reader).await
});

let log_on = async |password: &AccountPassword| {
    let credentials = connector::SspiCredentials {
        package: connector::SspiPackage::Kerberos,
        username: String::from("app$@EXAMPLE.COM"),
        password: password.to_text().to_string(),
        kdc_url: Some(String::from("tcp://dc.example.com:88")),
        ..Default::default()
    };
    let credentials = connector::Credentials::Sspi(credentials);
    ironsql_tokio::Client::connect(Config { credentials, ..config.clone() }).await
};
// A KDC refuses a wrong password this way.
let is_refused = |error: &ironsql_tokio::Error| {
    matches!(error, ironsql_tokio::Error::Connector(connector::ConnectorError::Sspi(e))
        if e.error_type == sspi::ErrorKind::KdcInvalidRequest)
};
let client = account.log_on(log_on, is_refused).await?;
```

The password is random UTF-16, nearly never valid text. `AccountPassword::to_text` is right for Kerberos only, whose keys
Windows makes from that text; NTLM hashes `AccountPassword::as_bytes`. Tested with a KDC and a server in the tests, whose
passwords are invented, not with an account of Active Directory.

[MS-ADTS]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-adts/
[MS-KKDCP]: https://learn.microsoft.com/en-us/openspecs/windows_protocols/ms-kkdcp/
