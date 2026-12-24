# ironssh for .NET

The C# implementation of [ironssh](../../ironssh/README.md): SSH 2 (RFC 4250 to 4254) with OpenSSH's extensions. It follows
the Rust crates layer by layer; see [the porting rules](../PORTING.md) and the Rust
[architecture](../../ironssh/ARCHITECTURE.md), which describes both.

| Project | Rust | State |
| --- | --- | --- |
| `Devolutions.IronSsh.Pdu` | `ironssh-core`, `ironssh-pdu` | done: identification, packets, every message |
| `Devolutions.IronSsh.Crypto` | `ironssh-crypto` | done with what .NET has: key exchange, keys, certificates, packet protection |
| `Devolutions.IronSsh.Native` | `ironssh-crypto` | done: Ed25519, X25519, PuTTY keys and passphrases, from native libraries |
| `Devolutions.IronSsh.Connector` | `ironssh-connector` | done: both sides' state machines, without I/O; known hosts, certificates, `ssh_config` |
| `Devolutions.IronSsh.Sftp` | `ironssh-sftp` | done: SFTP 3 messages, and a server over any file system |
| `Devolutions.IronSsh` | `ironssh-async`, `ironssh-tokio` | done: the client over any `Stream`, SFTP, forwardings, agents |
| `Devolutions.IronSsh.Server` | the test server | done: for tests, with commands of its own and no real shell |
| `Devolutions.IronSsh.Proxy` | `ironssh-tokio::proxy` | done: logins of its own, filters, policies, recordings |
| `Devolutions.IronSsh.Cli` | the `exec` and `proxy` examples | done: the `ironssh` tool |
| `Devolutions.IronSsh.Tests` | the tests of every crate | follows |

```csharp
var options = new SshClientOptions(
    new ClientCredentials("user") { Password = password }, new HostKeyPolicy.Ask(knownHosts, "host", 22))
{
    HostKeyCallback = (question, token) => AskTheUserAsync(question, token),
};
await using var client = await SshClient.ConnectAsync("host", 22, options);
var result = await client.ExecuteAsync("uname -a");
using var channel = await client.StartAsync("tar x"); // StandardInput, StandardOutput, StandardError
await using var sftp = await client.OpenSftpAsync();
await client.UploadWithScpAsync("folder", "/srv", new ScpOptions { Recursive = true, Preserve = true });
```

`KnownAlgorithm.List` gives every algorithm, with those of a default connection marked, and `SshAlgorithms.WithSmallestGroup` sets the
smallest Diffie-Hellman group. `DirectConnector`, as the `StreamConnector` of the options, tries IPv4 or IPv6 first and turns on the
keepalive of TCP. `HostKey.Export` writes public keys as OpenSSH, RFC 4716 or PEM.

`SshAgent.ConnectAsync` finds OpenSSH's agent, and `SshAgent.ConnectPageantAsync` PuTTY's on Windows, by its pipe or its window.
`X509KeyAgent` logs in with the RSA and ECDSA keys of certificates, such as those of the user's store, where Windows puts those of a
smart card, and `Pkcs11Agent` with those of a token, through the PKCS#11 library of its maker. The server gets the plain public key,
not the certificate. Unlike in Rust, these two cannot be forwarded.

SCP is for servers without SFTP. It uses the server's `scp`, and copies files and directory trees both ways, or one by one from
and to any stream (`ScpSender`, `ScpReceiver`). .NET cannot tell a pipe from a file: a tree to upload must not have any.

Names of files are strings, also those that are not UTF-8, as Unix allows: such a byte is kept as a lone surrogate, so a name
from a listing opens, renames or deletes that very file. `SftpName.DisplayName` and `SftpPath.ToDisplay` give the text to show
(`caf\xE9`), in which no two names are alike.

PowerShell remoting runs over the subsystem's channel, as one stream; [ironposh](../ironposh/README.md) takes it as is:

```csharp
var channel = await client.StartSubsystemAsync("powershell");
await using var pool = await RunspacePool.OpenAsync(new OutOfProcessTransport(channel.AsStream()));
```

`KnownHosts.Remember` gives the text of a `known_hosts` file with a key that the user accepted, in place of an older one.

PowerShell can load it by path, from a folder that `dotnet publish -r <rid>` filled for `Devolutions.IronSsh` and
`Devolutions.IronSsh.Native`. It sees only the types of the assemblies that `Add-Type` names:

```powershell
Add-Type -Path "$folder\Devolutions.IronSsh.Connector.dll", "$folder\Devolutions.IronSsh.dll", "$folder\Devolutions.IronSsh.Native.dll"
$client = [Devolutions.IronSsh.SshClient]::ConnectAsync($name, 22, $options, $none).GetAwaiter().GetResult()
```

```sh
dotnet test ironssh/Devolutions.IronSsh.slnx --artifacts-path ../target/dotnet/ironssh
```

Some tests need a program or a server, named by an environment variable, and are skipped without it:

| Variable | Test |
| --- | --- |
| `IRONSSH_TEST_SSH_KEYGEN` | keys and certificates against `ssh-keygen` |
| `IRONSSH_TEST_OPENSSH` | OpenSSH's programs (`ssh`, with `sftp`, `scp` and `ssh-agent` next to it) with this server and proxy, with each algorithm; random `ssh_config` files against `ssh -G` (`IRONSSH_SSH_CONFIGS` of them, from `IRONSSH_SSH_CONFIG_SEED`) |
| `IRONSSH_TEST_SSHD` | the absolute path of OpenSSH's `sshd` on Linux, with `IRONSSH_TEST_SSH_KEYGEN` in the folder of `ssh`, `sftp`, `ssh-agent` and `ssh-add`: the client and the proxy with that server, which the tests start as the current user on a port of 127.0.0.1, with a temporary configuration and keys |
| `IRONSSH_TEST_SOFTOKN` | the absolute path of NSS's `libsoftokn3.so` on Linux: logins with the keys of a PKCS#11 token, made in a temporary folder |
| `IRONSSH_TEST_RUST_EXAMPLES` | the Rust client and proxy with this server, proxy and client: the directory of `cargo build -p ironssh-tokio --examples` |
| `IRONSSH_TEST_SERVER` | a real server, `host` or `host:port`, with the account of `RDP_USERNAME` and `RDP_PASSWORD`; the server is Windows |
| `IRONSSH_TEST_USER_CA` | with it: a private key of a certificate authority that the server trusts |
| `IRONSSH_TEST_KEYS` | with it: files of private keys that the server accepts, separated as in `PATH` |
| `IRONSSH_TEST_KEY_PASSPHRASE` | with it: their passphrase |
| `IRONSSH_TEST_KERBEROS_HOST`, `IRONSSH_TEST_KERBEROS_REALM` | with it: Kerberos, with the KDC of `IRONSSH_TEST_KDC` or the KDC proxy of `IRONSSH_TEST_KDC_PROXY`, whose authority may be in the file `IRONSSH_TEST_KDC_PROXY_CA` |
| `IRONSSH_TEST_SERVICE`, `IRONSSH_TEST_SERVICE_USER`, `IRONSSH_TEST_SERVICE_PASSWORD` | with `IRONSSH_TEST_KDC` and the realm: Kerberos logins to this server and proxy; the principal name of their service (`host/NAME`) and its account, which must allow AES |
| `IRONSSH_TEST_CURRENT_USER` | with those: the tests run in a session of `runas /netonly` with the account; an elevated process needs no such session |
| `IRONSSH_TEST_OLD_SERVER` | with a server: it has only `ssh-rsa`, `aes128-cbc`, `hmac-sha1` and the key exchanges with SHA-1, for `LegacyAlgorithms` alone |

## Algorithms

`SshAlgorithms.Default` holds what .NET and the system provide, post-quantum key exchanges first:

| | Algorithms |
| --- | --- |
| Key exchange | `mlkem768x25519-sha256`, `mlkem768nistp256-sha256`, `mlkem1024nistp384-sha384`, `curve25519-sha256`, `ecdh-sha2-nistp256`, `-nistp384`, `-nistp521` |
| Keys | `ecdsa-sha2-nistp256`, `-nistp384`, `-nistp521`, `ssh-rsa` with `rsa-sha2-256` and `rsa-sha2-512`, and their certificates |
| Ciphers | `aes256-gcm@openssh.com`, `aes128-gcm@openssh.com`, `aes256-ctr`, `aes128-ctr` |
| MACs | `hmac-sha2-256` and `hmac-sha2-512`, with and without `-etm@openssh.com` |

- ML-KEM needs .NET 10, and Windows 11 24H2 or OpenSSL 3.5.
- X25519 comes from Windows; through OpenSSL, .NET does not offer it.

`NativeAlgorithms.Default`, in `Devolutions.IronSsh.Native`, adds what .NET lacks, from `Devolutions.Crypto.Core` and
`Devolutions.Picky`:

- `ssh-ed25519`, first in the list: many servers have no other host key, so applications should use this set.
- X25519 where the system has none.
- OpenSSH private keys with a passphrase (`aes256-ctr` or `aes256-cbc`, `ssh-keygen`'s default), PuTTY keys of versions 2 and
  3, and Ed25519 keys in PKCS#8. These need .NET 10, the only version Picky supports.

Private key files, without and with a passphrase (`UserKey.Parse`):

| Form | RSA, ECDSA | Ed25519 |
| --- | --- | --- |
| OpenSSH | yes; with a passphrase, `Native` | `Native` |
| PEM: PKCS#8 | yes | `Native` |
| PEM: PKCS#1, SEC1, and their old encrypted form (`Proc-Type: 4,ENCRYPTED`) | yes | does not exist |
| PuTTY, versions 2 and 3 | `Native` | `Native` |

`UserKey.Export` writes them:

| Form | Passphrase | Rounds | Needs |
| --- | --- | --- | --- |
| OpenSSH | bcrypt, AES-256-CTR | always 16 | with a passphrase, `Native` |
| PEM: PKCS#8 | PBKDF2 with SHA-256, AES-256-CBC | 600,000, or as given | |
| PEM: PKCS#1, SEC1 (not Ed25519) | MD5, AES-256-CBC | 1 | |
| PuTTY, version 2 | SHA-1, AES-256-CBC | 1 | |
| PuTTY, version 3 (only with a passphrase) | Argon2, AES-256-CBC | Picky's default | `Native` |

Reading version 3 refuses an Argon2 that takes more than 256 MiB of memory, 8 GiB over all passes, or 64 lanes.

`UserKey.GenerateRsa` takes the size of a new RSA key.

Other ciphers than `aes256-ctr` and `aes256-cbc` in OpenSSH files, which `ssh-keygen` only uses when asked to, are refused by
name.

This project is apart because of its native code: the others depend only on .NET. An algorithm that neither has plugs in
the same way: derive from `KeyAgreement`, `KeyEncapsulation`, `KeyType` or `CipherAlgorithm`, and list the result in an
`SshAlgorithms`.

`WithLegacy()`, on either set, adds what only old servers and devices need: `aes256-cbc`, `aes192-cbc`, `aes128-cbc`,
`3des-cbc`, `hmac-sha1` with and without `-etm@openssh.com`, `ssh-rsa` signatures with SHA-1, `aes192-ctr`, and Diffie-Hellman
over finite fields: `diffie-hellman-group14-sha256`, `-group16-sha512`, `-group18-sha512`, `-group-exchange-sha256`,
`-group-exchange-sha1`, `-group14-sha1` and `-group1-sha1`. Nothing uses it unless a connection asks for it (`--legacy` with the
tool), and even then the others are preferred. Certificates signed with SHA-1 stay refused.

.NET has only `BigInteger` for Diffie-Hellman over finite fields. It does not run in constant time, and its values cannot be
cleared, which is why even the groups that OpenSSH still offers are in the old set. Each key serves for one exchange.

## Logins

The account may come with the connection instead (`ConnectedStream.Credential`), as Devolutions Gateway gives it: it then
replaces the client's own password, keys, agent and prompts, for that connection only, and `ConnectedStream.KdcUrl` its KDC.

Proxies on the way to the server are connectors too, for `SshClientOptions.StreamConnector`: `ProxyConnector` for SOCKS 4, 4a
and 5, HTTP `CONNECT` and Telnet, with and without a login, and `CommandConnector` for a program of this machine. The proxy
resolves the name of the server unless `ResolvesLocally` is set. A refusal is an `SshException` with the answer of the proxy.
HTTP proxies get a `Basic` login only.

```csharp
options = options with
{
    StreamConnector = new ProxyConnector(ProxyKind.Socks5, "proxy.example.com", 1080) { Credential = account },
};
```

A connection over TLS is best given as the `TlsStream` of `Devolutions.IronMeta.Core`, to the client as well as to the proxy: it
can end its writing while it is read, so the peer learns at once that nothing more comes. A mere `SslStream` works too, but is
only closed, once the peer closes or a few seconds later.

`gssapi-with-mic` uses the account of `SshKerberosOptions`, or the current Windows user with `UseCurrentUser`
(`--current-user` with the tool): the one of the thread that calls `ConnectAsync`, impersonated or not. A KDC proxy whose
certificate comes from a private authority needs that one in `KdcCertificateAuthorities` (`--kdc-ca`).

`SshKerberosOptions.Backend` chooses the security library at run time (`--sspi`): `Portable` (`sspi-rs`), `System` (`system`, the
SSPI of Windows, for the current user or an account with its password), or `Auto` (`auto`, the default), which is Windows for the
current user and sspi-rs for an account. Windows finds the KDC itself, so `System` with a `KdcUrl` is an error, as is what else a
library cannot do. An account or a KDC that comes with the connection is for sspi-rs. A proxy chooses the same way for its login
to the server, with `ProxyUpstream.Kerberos = options.CreateContext`. With `Delegate` (`--delegate`), Windows lets the server act as
the user, if the domain trusts it for that and the machine has no Credential Guard; sspi-rs cannot, which is an error.
The login succeeds without it: `SshClient.IsDelegated` and `ProxyFilter.OnUpstreamLoggedIn` tell, and so does the tool. See
[Portable or Windows SSPI](../README.md#portable-or-windows-sspi).

Windows refuses elliptic curve keys, even temporary ones, to a thread that impersonates a user it may only identify (in a process
without the privilege to impersonate) or the anonymous one. They are used as the process, so the caller may impersonate anyone
to log in with a password or a key. The login of `UseCurrentUser` is that user's, and needs more than an identification.
.NET opens the libraries of the application as the user of the thread as well: load them before, as with a first connection.

## Limits against hostile clients

The server and the proxy have the [limits of the Rust ones](../../ironssh/README.md#limits-against-hostile-peers), under the same
names: `ServerConfig.LoginSlots`, `MaxAuthTries`, `MaxChannels` and `MaxForwards`. `with` copies of a `ServerConfig` share its
`LoginSlots`; give configurations that are made one by one the same object. The time to log in is `LoginGraceTime` of
`SshServer` and `SshProxy`. The test server keeps little of what clients send: 4096 characters of variables for each
session, lines of 64 KiB, and 1 MiB of output that a client does not take.

The [speed](../../ironssh/README.md#speed) of both languages is measured there too.

## Proxy

`SshProxy.ServeAsync(stream, filter)` serves one client. The filter judges its login and answers with the server and the
credentials to use there, which the client never learns; it then sees each channel, request, SFTP operation and piece of data,
and may refuse. `PolicyFilter` puts a `ProxyPolicy` in front of a filter: commands, subsystems, forwardings, SFTP paths.
`AsciicastRecorder` records sessions.

A server or proxy accepts Kerberos logins with the `ISecurityContext` that its `KerberosAcceptor` creates, from
`Devolutions.IronMeta.Security` and one key for all the connections:

```csharp
var key = new KerberosServiceKey
{
    ServicePrincipalName = "host/proxy.example.com", // the name that clients connect to, not that of the target
    Realm = "EXAMPLE.COM",
    Account = new NetworkCredential("svc-ssh", password),
};
var proxy = new SshProxy(config with { AcceptGssapi = true })
{
    KerberosAcceptor = () => SecurityContext.CreateServer(
        new ServerSecurityOptions { Package = SecurityPackage.Kerberos, Accounts = [], KerberosKey = key }),
};
```

Any valid ticket for the service passes that step, also that of a user of another realm that the KDC trusts. Who may log in is
for `ServerConfig.KerberosPrincipals` to say, or for the filter of the proxy. Both get the principal (`user@REALM`), whose
realm counts as much as its name: an `alice` of another realm is someone else.

```csharp
public override async ValueTask<ProxyUpstream?> AuthenticateAsync(
    string userName, AuthAttempt attempt, CancellationToken cancellationToken) =>
    attempt is AuthAttempt.GssapiWithMic { Principal: var principal }
        && principal.Equals($"{userName}@EXAMPLE.COM", StringComparison.OrdinalIgnoreCase)
        ? await ConnectToServerAsync(userName, cancellationToken)
        : null;
```

## Command-line tool

`ironssh` runs commands and shells, copies files, keeps forwardings open, prints host keys and runs a proxy; `ironssh --help`
lists the options. Passwords come from the environment or the terminal, never from the command line.

```sh
ironssh exec -i id_ed25519 user@host uname -a
ironssh sftp user@host get /var/log/syslog
ironssh forward user@host -L 8080:intranet:80 -D 1080
ironssh proxy user@host --listen 0.0.0.0:2222 --record sessions --read-only
```

## Differences from Rust

- Private key files: version 3 of PuTTY's with a passphrase, and PEM files encrypted with 3DES, are only read here. The rounds
  of bcrypt in OpenSSH files that are written can only be set in Rust.
- `diffie-hellman-group14-sha256`, `-group16-sha512` and `-group18-sha512` are off by default (see [Algorithms](#algorithms)).
- The rest of `WithLegacy()` has no counterpart: Rust has no CBC, no SHA-1 and no Diffie-Hellman group exchange.
- `sntrup761x25519-sha512` and `chacha20-poly1305@openssh.com` are left out: neither .NET nor the libraries above have them.
- RSA keys above 16384 bits are refused, as by OpenSSH; Rust accepts any size.
- The server connector takes nothing more from the client while the application verifies a Kerberos token: a client sends its
  last token and its signature together.
- `HostConfig.Apply` returns a new `ClientConfig`. Algorithm lists of an `ssh_config` choose among the algorithms of the
  configuration, or of a set given to it.
- The errors of the client derive from `SshException`, an `IOException`; `Error` says which kind it is.
- The file systems of an SFTP server fail with exceptions, and their open files are objects. `LocalFileSystem` has no hard
  links, cannot change the owner of a file, and does not serve files with names that are not UTF-8, which .NET cannot open.
- SFTP paths are strings with lone surrogates for the bytes that are not UTF-8 (`SftpPath`), where Rust has a type of its own.
- The time to log in is a property of `SshProxy` and `SshServer`, not of `ServerConfig`; when it runs out, the proxy fails with a
  `TimeoutException`. The Rust test server is only code of the tests, and has none.
- `AsciicastRecorder` writes to a `Stream`, where Rust returns the writer.
