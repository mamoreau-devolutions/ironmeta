using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using Xunit;

namespace Devolutions.IronLdap.Tests.Client;

/// <summary>The LDAP client of Windows (wldap32), as its own tools use it. Its calls block.</summary>
[SupportedOSPlatform("windows")]
internal sealed class WindowsLdap : IDisposable
{
    private const uint Negotiate = 0x0486;
    private const int OptionReferrals = 0x08;
    private const int OptionSsl = 0x0A;
    private const int OptionVersion = 0x11;
    private const int OptionServerCertificate = 0x81;
    private const int OptionAutoReconnect = 0x91;
    private const int OptionSign = 0x95;
    private const int OptionEncrypt = 0x96;
    private const int NoResultsReturned = 0x5E;
    private const int Entry = 0x64;
    private const int Subtree = 2;

    /// <summary>Kept for as long as Windows may call it.</summary>
    private static readonly Verify AcceptAny = (_, _) => 1;

    private readonly nint _ldap;
    private bool _isDisposed;

    public WindowsLdap(int port, LdapTlsMode tls)
    {
        _ldap = ldap_initW("127.0.0.1", (uint)port);
        Assert.NotEqual(0, _ldap);
        Set(OptionVersion, 3);
        Set(OptionReferrals, 0);
        Set(OptionAutoReconnect, 0);
        Check(ldap_set_optionW(
            _ldap, OptionServerCertificate, Marshal.GetFunctionPointerForDelegate(AcceptAny)));
        if (tls == LdapTlsMode.Ldaps)
        {
            Set(OptionSsl, 1);
        }

        var patience = new TimeValue { Seconds = 60 };
        Check(ldap_connect(_ldap, ref patience));
        if (tls == LdapTlsMode.StartTls)
        {
            Check(ldap_start_tls_sW(_ldap, out _, out _, 0, 0));
        }
    }

    [UnmanagedFunctionPointer(CallingConvention.Cdecl)]
    private delegate byte Verify(nint connection, nint certificate);

    public void BindSimple(string name, string password) => Check(ldap_simple_bind_sW(_ldap, name, password));

    /// <summary>Binds with the package that Windows picks, and seals the connection unless it has TLS.</summary>
    public void BindNegotiate(string domain, string user, string password, bool seals)
    {
        if (seals)
        {
            Set(OptionSign, 1);
            Set(OptionEncrypt, 1);
        }

        var identity = new Identity
        {
            User = user,
            UserLength = user.Length,
            Domain = domain,
            DomainLength = domain.Length,
            Password = password,
            PasswordLength = password.Length,
            Flags = 2,
        };
        Check(ldap_bind_sW(_ldap, null, ref identity, Negotiate));
    }

    /// <summary>How many entries a paged search of a subtree finds.</summary>
    public int CountPaged(string dn, string filter, uint page)
    {
        var search = ldap_search_init_pageW(_ldap, dn, Subtree, filter, 0, 0, 0, 0, 0, 0, 0);
        Assert.NotEqual(0, search);
        var count = 0;
        while (true)
        {
            var result = ldap_get_next_page_s(_ldap, search, 0, page, out _, out var message);
            if (result == 0 || message != 0)
            {
                count += ldap_count_entries(_ldap, message);
                _ = ldap_msgfree(message);
            }

            if (result == NoResultsReturned)
            {
                Check(ldap_search_abandon_page(_ldap, search));
                return count;
            }

            Check(result);
        }
    }

    /// <summary>
    /// Starts a search of a subtree, and takes so many entries of it. False when it ends before, or its connection does.
    /// </summary>
    public bool Take(string dn, string filter, int count, out int taken)
    {
        var id = ldap_searchW(_ldap, dn, Subtree, filter, 0, 0);
        Assert.NotEqual(-1, id);
        for (taken = 0; taken < count; taken++)
        {
            var patience = new TimeValue { Seconds = 60 };
            var type = ldap_result(_ldap, id, 0, ref patience, out var message);
            Assert.True(type != 0, "no answer in a minute");
            if (message != 0)
            {
                _ = ldap_msgfree(message);
            }

            if (type != Entry)
            {
                return false;
            }
        }

        return true;
    }

    public void Dispose()
    {
        if (!_isDisposed)
        {
            _isDisposed = true;
            _ = ldap_unbind(_ldap);
        }
    }

    private static void Check(int result) => Assert.True(result == 0, $"Windows' LDAP client: 0x{result:x}");

    private void Set(int option, int value) => Check(ldap_set_optionW(_ldap, option, ref value));

    [DllImport("wldap32.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint ldap_initW(string host, uint port);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_set_optionW(nint ldap, int option, ref int value);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_set_optionW(nint ldap, int option, nint value);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_connect(nint ldap, ref TimeValue timeout);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_start_tls_sW(
        nint ldap, out uint serverResult, out nint message, nint serverControls, nint clientControls);

    [DllImport("wldap32.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_simple_bind_sW(nint ldap, string name, string password);

    [DllImport("wldap32.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_bind_sW(nint ldap, string? name, ref Identity identity, uint method);

    [DllImport("wldap32.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_searchW(
        nint ldap, string dn, int scope, string filter, nint attributes, int typesOnly);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_result(nint ldap, int id, int all, ref TimeValue timeout, out nint message);

    [DllImport("wldap32.dll", CharSet = CharSet.Unicode, CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint ldap_search_init_pageW(
        nint ldap,
        string dn,
        int scope,
        string filter,
        nint attributes,
        int typesOnly,
        nint serverControls,
        nint clientControls,
        uint timeLimit,
        uint sizeLimit,
        nint sortKeys);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_get_next_page_s(
        nint ldap, nint search, nint timeout, uint page, out uint total, out nint message);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_search_abandon_page(nint ldap, nint search);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_count_entries(nint ldap, nint message);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_msgfree(nint message);

    [DllImport("wldap32.dll", CallingConvention = CallingConvention.Cdecl)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern int ldap_unbind(nint ldap);

    [StructLayout(LayoutKind.Sequential)]
    private struct TimeValue
    {
        public int Seconds;
        public int Microseconds;
    }

    /// <summary>SEC_WINNT_AUTH_IDENTITY_W.</summary>
    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Unicode)]
    private struct Identity
    {
        public string User;
        public int UserLength;
        public string Domain;
        public int DomainLength;
        public string Password;
        public int PasswordLength;
        public int Flags;
    }
}
