using System.Globalization;
using System.Net;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
using System.Text;
using Devolutions.IronLdap.Connector;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronMeta.Security;
using SortKey = Devolutions.IronLdap.Pdu.SortKey;

namespace Devolutions.IronLdap.Cli;

/// <summary>The command line is wrong; without a message, the user asked for help.</summary>
internal sealed class UsageException(string message = "") : Exception(message);

/// <summary>The parsed command line.</summary>
internal sealed class Arguments
{
    public const string Usage = """
        Usage: ironldap <command> <ldap-url> [attribute | file] [options]

        The URL names the server and, for search, the base, attributes, scope and filter (RFC 4516):
          ldaps://dc.example.com/DC=example,DC=com?cn,mail?sub?(objectClass=user)

        Commands:
          rootdse              print the rootDSE
          whoami               bind and print the identity the server sees
          search               search, printing LDIF (scope base when the URL has none)
          values <attribute>   print every value of an attribute of the URL's entry, in ranges if needed
          modify <file>        apply the change records of an LDIF file (add, delete, modify, modrdn), in order,
                               stopping at the first failure (with --atomic, all or nothing); `-` reads standard
                               input
          passwd               set the Active Directory password of the URL's entry to $IRONLDAP_NEW_PASSWORD: a
                               change from the bind password (your own), or with --reset a reset (needs the right);
                               the connection must be encrypted (TLS, or the default sealing layer)
          proxy                an LDAP proxy in front of the URL's server (see --listen, --read-only, --inject);
                               -v logs each message. With rules, the proxy closes connections whose bind set up a SASL
                               security layer, which would hide the messages from the rules: clients use TLS (LDAPS or
                               StartTLS to the proxy) or --plain
          adws-proxy           a proxy for Active Directory Web Services in front of the URL's server (port 9389 unless
                               the URL has one), with --listen (127.0.0.1:9389 by default) and the rules of proxy.
                               Clients log on with NTLM as PROXY\proxy, whose password is $IRONLDAP_PROXY_TOKEN, and the
                               proxy logs on to the server as -u
          check                check the password of --user with a simple bind in Active Directory's fast bind mode,
                               which logs nothing in; prints valid or invalid (and fails)
          refresh <seconds>    refresh the time to live of the URL's dynamic object (RFC 2589) and print the
                               time to live the server granted

        Options:
          -u, --user <user>        user name: a DN for simple binds, DOMAIN\user or user@REALM otherwise
          -p, --password <pass>    password (default: $IRONLDAP_PASSWORD)
              --current-user       bind as the current Windows user, with negotiate, ntlm, kerberos, gssapi or sicily
              --auth <method>      anonymous, simple, negotiate, ntlm, kerberos, gssapi, sicily or external
                                   (default: negotiate with --user or --current-user, anonymous without)
              --sspi <library>     the security library: auto (default), sspi-rs or system (Windows', also for --user)
              --starttls           run StartTLS on an ldap:// URL
              --insecure           accept any server certificate
              --ca <file>          trust this CA certificate (PEM or DER)
              --cert <file>        client certificate (PEM or DER), for --auth external
              --key <file>         its private key (PEM or PKCS#8 DER)
              --kdc <url>          KDC URL, such as tcp://dc.example.com:88 or a KDC proxy
                                   (https://gateway.example.com/KdcProxy)
              --kdc-ca <file>      trust this CA certificate (PEM or DER) for an https:// KDC proxy
              --page <size>        page the search with this page size
              --sort <keys>        sort on the server (RFC 2891): attributes separated by commas, `-` before one to
                                   reverse its order, as in `--sort sn,-whenCreated`
              --dirsync <file>     a DirSync search (Active Directory's change tracking; the URL's DN must be a naming
                                   context): only what changed since the cookie in <file> (everything when it does not
                                   exist yet), then the new cookie goes back to <file>
              --vlv <b>,<a>,<target>
                                   a virtual list view of the sorted results (needs --sort): <b> entries before the
                                   target and <a> after it; the target is a 1-based position, or `=value` for the
                                   first entry whose first sort key is at least the value
              --asq <attribute>    an attribute scoped query (Active Directory): search the entries that a DN-valued
                                   attribute of the URL's DN names, such as the members of a group (scope base)
              --notify             keep the search open and print the entries of its scope as they change (Active
                                   Directory's change notifications; the filter must be (objectClass=*))
              --show-deleted       search deleted objects too (Active Directory: under CN=Deleted Objects)
              --domain-scope       no continuation references to other naming contexts (Active Directory)
              --sd-flags <parts>   the parts of nTSecurityDescriptor to read: owner, group, dacl, sacl, comma-separated
                                   (Active Directory; reading the SACL needs the security privilege)
              --decode             write SIDs (objectSid, tokenGroups, ...) as S-1-... strings, GUIDs (objectGUID,
                                   schemaIDGUID, ...) as dashed strings and security descriptors (nTSecurityDescriptor,
                                   ...) in SDDL, instead of base64 (the output is then no longer LDIF for those)
              --phantom-root       from the empty base, search every naming context (Active Directory; on port 389
                                   that base holds nothing below it otherwise)
              --extended-dn        DNs as <GUID=…>;<SID=…>;dn (Active Directory's extended DN control)
              --stats              print, as comments after the entries, how the server ran the search: the time, the
                                   entries visited, the filter and the indexes it used (Active Directory)
              --follow             follow referrals and continuation references, with the same credentials, and print
                                   the entries of every server (not with --page, --vlv or --dirsync)
              --reset              passwd: reset the password instead of changing it
              --policy-hints       passwd --reset: enforce the password history and age (Active Directory)
              --tree-delete        modify: a delete removes the entry's whole subtree (Active Directory)
              --permissive         modify: adding a value an attribute has, or deleting one it lacks, is no error
                                   (Active Directory)
              --atomic             modify: all or nothing; the adds, modifies and deletes go as one batch, which Active
                                   Directory undoes when one fails (no modrdn)
              --plain              no SASL security layer on a connection without TLS
              --listen <address>   proxy: the address to listen on (127.0.0.1:3890 by default)
              --read-only          proxy: refuse adds, modifies, deletes, renames and extended operations (but StartTLS
                                   and who am I)
              --subtree <dn>       proxy: allow only this entry and its subtree (repeatable); entries, references and
                                   DNs in errors elsewhere are removed from responses
              --hide <attribute>   proxy: hide this attribute (repeatable), and those holding the same links (memberOf
                                   and tokenGroups with member, directReports with manager): removed from entries,
                                   refused in filters, compares, writes, sort keys and --asq; with it, attributes
                                   named by OID and anr filters are refused too
              --deny-control <oid> proxy: refuse this control when critical, remove it otherwise (repeatable)
              --inject             proxy: credential injection; clients bind to the proxy with a simple bind whose
                                   password is $IRONLDAP_PROXY_TOKEN, and the proxy binds to the server as -u
              --proxy-cert <file>  proxy: its certificate (PEM, or one DER certificate), for StartTLS from clients
              --proxy-key <file>   proxy: the certificate's key (PEM or PKCS#8 DER)
          -v, --verbose            proxy: log each message

        """;

    private readonly List<string> _positional = [];
    private readonly List<string> _subtrees = [];
    private readonly List<string> _hiddenAttributes = [];
    private readonly List<string> _deniedControls = [];
    private string? _authentication;
    private bool _startTls;
    private bool _isCurrentUser;
    private SecurityBackend _backend;
    private bool _isInsecure;
    private bool _isPlain;
    private bool _isReadOnly;
    private string? _authorities;
    private string? _certificate;
    private string? _key;
    private string? _proxyCertificate;
    private string? _proxyKey;
    private Uri? _kdc;
    private string? _kdcAuthorities;

    private Arguments()
    {
    }

    public string Command { get; private set; } = "";

    public LdapUrl Url { get; private set; } = new();

    /// <summary>The argument after the URL: an attribute, a file, a number of seconds.</summary>
    public string? Operand { get; private set; }

    public LdapClientOptions Client { get; set; } = new() { ServerName = "" };

    /// <summary>The user name, for <c>check</c>.</summary>
    public string? User { get; private set; }

    /// <summary>The bind password: the old password for <c>passwd</c>.</summary>
    public string Password { get; private set; } = "";

    public int? Page { get; private set; }

    public List<SortKey> Sort { get; } = [];

    public VlvRequest? Vlv { get; private set; }

    public string? DirSync { get; private set; }

    public string? Asq { get; private set; }

    public bool Notify { get; private set; }

    public bool ShowDeleted { get; private set; }

    public SearchOptionsFlags SearchOptions { get; private set; }

    public SecurityInformation? SdFlags { get; private set; }

    public bool Decode { get; private set; }

    public bool ExtendedDn { get; private set; }

    public bool Stats { get; private set; }

    public bool Follow { get; private set; }

    public bool Reset { get; private set; }

    public bool PolicyHints { get; private set; }

    public bool TreeDelete { get; private set; }

    public bool Permissive { get; private set; }

    public bool Atomic { get; private set; }

    /// <summary>Null for the default of the command.</summary>
    public string? Listen { get; private set; }

    public Policy Policy { get; private set; } = new();

    public bool Inject { get; private set; }

    /// <summary>Those for NTLM or Kerberos; null with another authentication.</summary>
    public LdapCredentials? SaslCredentials { get; private set; }

    /// <summary>The certificate of the proxy, then those of its issuers.</summary>
    public X509Certificate2Collection? ProxyCertificate { get; private set; }

    public bool IsVerbose { get; private set; }

    /// <summary>What to tell the user before going on.</summary>
    public string? Warning { get; private set; }

    /// <summary>Parses the command line, and reads the certificate files it names.</summary>
    public static Arguments Parse(IReadOnlyList<string> args, Func<string, string?> variable)
    {
        var parsed = new Arguments { Password = variable("IRONLDAP_PASSWORD") ?? "" };
        for (var i = 0; i < args.Count; i++)
        {
            var name = args[i];
            parsed.Read(name, () => ++i < args.Count ? args[i] : throw new UsageException($"{name} needs a value"));
        }

        parsed.Complete();
        return parsed;
    }

    /// <summary>
    /// An unknown option as an error shows it: without a value that was put to it, as in <c>--password=secret</c> or
    /// <c>-psecret</c>.
    /// </summary>
    private static string NameOf(string option)
    {
        var end = option.StartsWith("--", StringComparison.Ordinal) ? option.IndexOf('=', StringComparison.Ordinal) : 2;
        return end >= 0 && end < option.Length ? $"{option[..end]}..." : option;
    }

    private static int Number(string text, string what) =>
        int.TryParse(text.Trim(), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            ? number
            : throw new UsageException($"{what}: invalid number \"{text}\"");

    /// <summary>Parses <c>before,after,target</c>: the target is a 1-based position, or <c>=value</c>.</summary>
    private static VlvRequest ParseVlv(string text)
    {
        if (text.Split(',', 3) is not [var before, var after, var target])
        {
            throw new UsageException("--vlv needs <before>,<after>,<target>");
        }

        return new VlvRequest(
            Number(before, "--vlv, the count before"),
            Number(after, "--vlv, the count after"),
            target.StartsWith('=')
                ? new VlvTarget.GreaterThanOrEqual(Encoding.UTF8.GetBytes(target[1..]))
                : new VlvTarget.ByOffset(Number(target, "--vlv, the target"), 0));
    }

    private static SecurityInformation ParseSdFlags(string text)
    {
        var flags = SecurityInformation.None;
        foreach (var part in text.Split(','))
        {
            flags |= part.Trim().ToUpperInvariant() switch
            {
                "OWNER" => SecurityInformation.Owner,
                "GROUP" => SecurityInformation.Group,
                "DACL" => SecurityInformation.Dacl,
                "SACL" => SecurityInformation.Sacl,
                _ => throw new UsageException($"--sd-flags: unknown part \"{part.Trim()}\""),
            };
        }

        return flags;
    }

    /// <summary>The certificates of a file: PEM, or one in DER.</summary>
    private static X509Certificate2Collection LoadCertificates(string path)
    {
        var bytes = File.ReadAllBytes(path);
        var certificates = new X509Certificate2Collection();
        try
        {
            if (bytes.AsSpan().StartsWith("0"u8))
            {
                certificates.Add(X509CertificateLoader.LoadCertificate(bytes));
            }
            else
            {
                certificates.ImportFromPem(Encoding.UTF8.GetString(bytes));
            }
        }
        catch (CryptographicException e)
        {
            throw new UsageException($"{path}: {e.Message}");
        }

        return certificates.Count > 0 ? certificates : throw new UsageException($"{path}: no certificate");
    }

    /// <summary>The certificates of a file, the first with its private key from another file.</summary>
    private static X509Certificate2Collection LoadCertificates(string path, string keyPath)
    {
        var certificates = LoadCertificates(path);
        var key = File.ReadAllBytes(keyPath);
        var pem = key.AsSpan().StartsWith("0"u8)
            ? PemEncoding.WriteString("PRIVATE KEY", key)
            : Encoding.UTF8.GetString(key);
        try
        {
            using var withKey = X509Certificate2.CreateFromPem(certificates[0].ExportCertificatePem(), pem);

            // The TLS of Windows needs a key that is not ephemeral.
            certificates[0] = X509CertificateLoader.LoadPkcs12(withKey.Export(X509ContentType.Pfx), null);
        }
        catch (Exception e) when (e is CryptographicException or ArgumentException)
        {
            throw new UsageException($"{keyPath}: {e.Message}");
        }

        return certificates;
    }

    private void Read(string name, Func<string> value)
    {
        switch (name)
        {
            case "-u" or "--user":
                User = value();
                break;
            case "-p" or "--password":
                Password = value();
                break;
            case "--current-user":
                _isCurrentUser = true;
                break;
            case "--sspi":
                _backend = ParseBackend(name, value());
                break;
            case "--auth":
                _authentication = value();
                break;
            case "--starttls":
                _startTls = true;
                break;
            case "--insecure":
                _isInsecure = true;
                break;
            case "--ca":
                _authorities = value();
                break;
            case "--cert":
                _certificate = value();
                break;
            case "--key":
                _key = value();
                break;
            case "--kdc":
                var url = value();
                _kdc = Uri.TryCreate(url, UriKind.Absolute, out var uri)
                    ? uri
                    : throw new UsageException($"--kdc: \"{url}\" is not a URL");
                break;
            case "--kdc-ca":
                _kdcAuthorities = value();
                break;
            case "--plain":
                _isPlain = true;
                break;
            case "--page":
                Page = Number(value(), name) is > 0 and var page
                    ? page
                    : throw new UsageException("--page: at least 1");
                break;
            case "--sort":
                Sort.AddRange(value().Split(',', StringSplitOptions.RemoveEmptyEntries)
                    .Select(key => new SortKey(key.TrimStart('-'), null, key.StartsWith('-'))));
                break;
            case "--vlv":
                Vlv = ParseVlv(value());
                break;
            case "--dirsync":
                DirSync = value();
                break;
            case "--asq":
                Asq = value();
                break;
            case "--notify":
                Notify = true;
                break;
            case "--show-deleted":
                ShowDeleted = true;
                break;
            case "--domain-scope":
                SearchOptions |= SearchOptionsFlags.DomainScope;
                break;
            case "--phantom-root":
                SearchOptions |= SearchOptionsFlags.PhantomRoot;
                break;
            case "--sd-flags":
                SdFlags = ParseSdFlags(value());
                break;
            case "--decode":
                Decode = true;
                break;
            case "--extended-dn":
                ExtendedDn = true;
                break;
            case "--stats":
                Stats = true;
                break;
            case "--follow":
                Follow = true;
                break;
            case "--reset":
                Reset = true;
                break;
            case "--policy-hints":
                PolicyHints = true;
                break;
            case "--tree-delete":
                TreeDelete = true;
                break;
            case "--permissive":
                Permissive = true;
                break;
            case "--atomic":
                Atomic = true;
                break;
            case "--listen":
                Listen = value();
                break;
            case "--read-only":
                _isReadOnly = true;
                break;
            case "--subtree":
                _subtrees.Add(value());
                break;
            case "--hide":
                _hiddenAttributes.Add(value());
                break;
            case "--deny-control":
                _deniedControls.Add(value());
                break;
            case "--inject":
                Inject = true;
                break;
            case "--proxy-cert":
                _proxyCertificate = value();
                break;
            case "--proxy-key":
                _proxyKey = value();
                break;
            case "-v" or "--verbose":
                IsVerbose = true;
                break;
            case "-h" or "--help":
                throw new UsageException();
            case ['-', _, ..]:
                throw new UsageException($"unknown option {NameOf(name)}");
            default:
                _positional.Add(name);
                break;
        }
    }

    private void Complete()
    {
        switch (_positional)
        {
            case []:
                throw new UsageException();
            case [_]:
                throw new UsageException("missing the LDAP URL");
            case [_, _, _, _, ..]:
                // An argument out of place may be a part of a password: neither this error nor the next ones show it.
                throw new UsageException("one argument too many");
        }

        Command = _positional[0];
        Operand = _positional.Count > 2 ? _positional[2] : null;
        try
        {
            Url = LdapUrl.Parse(_positional[1]);
        }
        catch (LdapUrlException e)
        {
            throw new UsageException(e.Message);
        }

        if (Url.CriticalExtension is { } extension)
        {
            throw new UsageException($"the URL has an unknown critical extension, {extension.Name}");
        }

        Policy = new Policy
        {
            ReadOnly = _isReadOnly,
            Subtrees = _subtrees,
            HiddenAttributes = _hiddenAttributes,
            DeniedControls = _deniedControls,
        };
        if ((_proxyCertificate is null) != (_proxyKey is null))
        {
            throw new UsageException("--proxy-cert and --proxy-key go together");
        }

        if (_proxyCertificate is not null)
        {
            ProxyCertificate = LoadCertificates(_proxyCertificate, _proxyKey!);
        }

        Client = new LdapClientOptions
        {
            ServerName = Url.Host ?? throw new UsageException("the URL names no server"),
            Port = Url.PortOrDefault,
            Tls = Url.IsSecure ? LdapTlsMode.Ldaps : _startTls ? LdapTlsMode.StartTls : LdapTlsMode.None,
            TlsOptions = new LdapTlsOptions
            {
                TrustServerCertificate = _isInsecure,
                CertificateAuthorities = _authorities is null ? null : LoadCertificates(_authorities),
            },
            SecurityLayer = _isPlain ? SecurityLayer.None : SecurityLayer.Seal,
        };
        SetAuthentication();
    }

    private void SetAuthentication()
    {
        if (_isCurrentUser && (User is not null || _kdc is not null))
        {
            throw new UsageException("--current-user excludes --user and --kdc");
        }

        var method = _authentication?.ToUpperInvariant()
            ?? (User is null && !_isCurrentUser ? "ANONYMOUS" : "NEGOTIATE");
        Client = method switch
        {
            "ANONYMOUS" => Client with { Authentication = LdapAuthentication.Anonymous },
            "SIMPLE" => WithPassword(Client with
            {
                Authentication = LdapAuthentication.Simple(
                    User ?? throw new UsageException("--auth simple needs --user"),
                    Password),
            }),
            "NEGOTIATE" => Client with { Authentication = Sasl(SecurityPackage.Negotiate) },
            "NTLM" => Client with { Authentication = Sasl(SecurityPackage.Ntlm) },
            "KERBEROS" => Client with { Authentication = Sasl(SecurityPackage.Kerberos) },
            "GSSAPI" => Client with
            {
                Authentication = Sasl(SecurityPackage.Kerberos),
                SaslMechanism = SaslMechanism.Gssapi,
            },
            "SICILY" => Client with { Authentication = LdapAuthentication.Sicily(Credentials(SecurityPackage.Ntlm)) },
            "EXTERNAL" when _certificate is null || _key is null =>
                throw new UsageException("--auth external needs --cert and --key"),
            "EXTERNAL" => Client with
            {
                Authentication = LdapAuthentication.External(),
                TlsOptions = Client.TlsOptions with { ClientCertificate = LoadCertificates(_certificate, _key)[0] },
            },
            _ => throw new UsageException($"unknown authentication method {_authentication}"),
        };
        if (Command == "check")
        {
            Client = WithPassword(Client with { Authentication = null });
        }

        LdapAuthentication Sasl(SecurityPackage package) =>
            LdapAuthentication.Sasl(SaslCredentials = Credentials(package));
    }

    /// <summary>Allows a simple bind, whose password goes in clear without TLS: the user asked for it.</summary>
    private LdapClientOptions WithPassword(LdapClientOptions options)
    {
        if (options.Tls != LdapTlsMode.None)
        {
            return options;
        }

        Warning = "a simple bind without TLS sends the password in clear";
        return options with { AllowCleartextPassword = true };
    }

    /// <summary>The names of the Rust tool.</summary>
    private static SecurityBackend ParseBackend(string option, string value) => value.ToLowerInvariant() switch
    {
        "auto" => SecurityBackend.Auto,
        "sspi-rs" => SecurityBackend.Portable,
        "system" => SecurityBackend.System,
        _ => throw new UsageException($"{option} is one of auto, sspi-rs, system, not {value}"),
    };

    private LdapCredentials Credentials(SecurityPackage package)
    {
        if (_isCurrentUser)
        {
            return new LdapCredentials
            {
                Package = package,
                Backend = _backend,
                Credential = null,
                UseCurrentUser = true,
            };
        }

        var user = User ?? throw new UsageException($"--auth {_authentication} needs --user or --current-user");
        return new LdapCredentials
        {
            Package = package,
            Backend = _backend,
            Credential = user.Split('\\', 2) is [var domain, var name]
                ? new NetworkCredential(name, Password, domain)
                : new NetworkCredential(user, Password),
            KdcUrl = _kdc,
            KdcCertificateAuthorities = _kdcAuthorities is null ? null : LoadCertificates(_kdcAuthorities),
        };
    }
}
