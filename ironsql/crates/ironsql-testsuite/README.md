# ironsql-testsuite

- `tests/self_test.rs`: the client against the in-process [`ironsql-server`](../ironsql-server), always run.
  Each test gives the server a handler that answers its queries, and checks what the server received
  (parameters, transaction descriptors, prepared handles, bulk rows, table-valued parameters, login fields).
  Certificates are generated with picky for each run. Windows authentication runs against an NTLM acceptor built
  on sspi-rs (raw NTLM and SPNEGO), and MARS against the server's SMP sessions.
- `tests/main.rs`: integration tests against a real SQL Server. They are skipped unless `IRONSQL_TEST_SERVER`
  is set.

From the `ironsql/` directory:

```sh
./testsuite/gen-cert.sh
docker compose -f testsuite/docker-compose.yml up -d --wait
IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite
```

Environment variables:

- `IRONSQL_TEST_SERVER`: `host,port` of the server (required)
- `IRONSQL_TEST_USERNAME`: login (default: `sa`); `DOMAIN\user` or `user@REALM` for Windows authentication
- `IRONSQL_TEST_PASSWORD`: password (default: the `sa` password in `testsuite/docker-compose.yml`)
- `IRONSQL_TEST_AUTH`: `sql` (default), `ntlm`, `kerberos` or `negotiate`
- `IRONSQL_TEST_SPN`: service principal name for Kerberos (default: `MSSQLSvc/<canonical host name>:port`)
- `IRONSQL_TEST_SSPI_LIBRARY`: `auto` (default), `sspi-rs` or `system` (Windows SSPI); the
  `integrated_authentication` test runs both libraries regardless
- `IRONSQL_TEST_KDC`: KDC URL such as `tcp://dc.example.com:88` or a KDC proxy (default: discovered through
  DNS)
- `IRONSQL_TEST_KDC_CA`: extra trusted certificate of an `https://` KDC proxy
- `IRONSQL_TEST_KDC_FORWARD`: where the `kerberos_through_kdc_proxy` test's local KDC proxy forwards to
  (default: `<realm of IRONSQL_TEST_USERNAME>:88`); that test runs with `IRONSQL_TEST_AUTH=kerberos`
- `IRONSQL_TEST_STRICT`: run the TDS 8.0 strict encryption test (SQL Server 2022 Linux containers do not
  support it; the 2025 image and SQL Server 2022 on Windows do)
- `IRONSQL_TEST_CA`: CA certificate of the server (default: `testsuite/certs/ca.crt`), or `none`;
  certificate validation tests are skipped without one

## Windows authentication against a domain-joined server

```powershell
$env:IRONSQL_TEST_SERVER = 'sql.example.com,1433'
$env:IRONSQL_TEST_USERNAME = 'user@example.com'
$env:IRONSQL_TEST_PASSWORD = '...'
$env:IRONSQL_TEST_AUTH = 'kerberos'   # or ntlm, negotiate
$env:IRONSQL_TEST_STRICT = '1'
$env:IRONSQL_TEST_CA = 'none'
cargo test -p ironsql-testsuite
```

When SQL Server runs as a virtual or machine account and no `MSSQLSvc` SPN is registered, Kerberos works with
`IRONSQL_TEST_SPN=HOST/sql.example.com`; Negotiate falls back to NTLM without one.

`mars_sessions` covers MARS with full, login-only and (with `IRONSQL_TEST_STRICT`) strict encryption (the
self-test of the same name runs it against `ironsql-server` in all three modes, without a SQL Server). SQL Server
2022 RTM rejects RPC requests over TDS 8.0, so in strict mode that test uses batches only.

## Lab tests (`tests/lab.rs`)

NTLM and Kerberos logins with the portable security library and, on Windows, with the system's (with the account, and as
the current user, in a process that has the account for the network only), including Kerberos through a KDC proxy (MS-KKDCP)
trusted through its CA only (`KDC Proxy Exclude System Roots`), and refused without it; a query notification
delivered through Service Broker; and Always Encrypted (a throwaway database with a column master key the test
generates, encrypted inserts of several types, decryption, a lookup on deterministic columns). The account needs
`CREATE DATABASE`. Skipped unless the server and a domain account are given:

```powershell
$env:IRONSQL_LAB_SERVER = 'sql.example.com'           # fully qualified, `host` or `host,port`
$env:RDP_USERNAME = 'EXAMPLE\user'                    # with $env:RDP_PASSWORD
$env:IRONSQL_LAB_KDC_PROXY = 'https://dc.example.com/KdcProxy'
$env:IRONSQL_LAB_KDC_PROXY_CA = 'C:\path\to\root-ca.pem'
cargo test -p ironsql-testsuite --test lab
```

The Kerberos realm defaults to the server's DNS domain (`IRONSQL_LAB_REALM` overrides it). Kerberos needs the
`MSSQLSvc/<fqdn>:<port>` SPN on the service account (the computer account for a virtual account).

## Fuzzing corpus

`tests/record_corpus.rs` records the seed corpus of the fuzzing targets (`fuzz/corpus`) from a server, through
a local proxy and without encryption:

```sh
IRONSQL_TEST_SERVER=localhost,14330 cargo test -p ironsql-testsuite --test record_corpus -- --ignored
```
