using System.Diagnostics;
using Devolutions.IronLdap.Cli;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Client;
using Devolutions.IronLdap.Tests.Server;
using Devolutions.IronMeta.Security;
using Xunit;
using static Devolutions.IronLdap.Tests.Cli.Commands;

namespace Devolutions.IronLdap.Tests.Cli;

/// <summary>The commands of <c>ironldap</c> against the test server.</summary>
public class CommandTests
{
    [Fact]
    public async Task Reading()
    {
        await using var server = Start();
        Assert.Contains(
            $"defaultNamingContext: {Base}\n",
            (await RunAsync(["rootdse", server.Url()])).Succeeded(),
            StringComparison.Ordinal);
        Assert.Equal("anonymous\n", (await RunAsync(["whoami", server.Url()])).Succeeded());
        foreach (var method in new[] { "ntlm", "sicily" })
        {
            var identity = await RunAsync(["whoami", server.Url(), "-u", @"EXAMPLE\admin", "--auth", method]);
            Assert.Equal($"dn:{Admin}\n", identity.Succeeded());
        }

        var found = await RunAsync(["search", server.Url($"{Base}?objectGUID?sub?(sAMAccountName=admin)")]);
        Assert.Equal($"dn: {Admin}\nobjectGUID:: 3T71AA==\n\n", found.Succeeded());
        var users = server.Url($"{Base}?sAMAccountName?sub?(objectClass=user)");
        found = await RunAsync(["search", users, "--page", "2"]);
        Assert.Equal(6, Names(found).Length);
        Assert.Equal("6 entries\n", found.Error.ReplaceLineEndings("\n"));

        // Sorted on the server: the entries without the key are "larger", so reversed they come first.
        found = await RunAsync(["search", users, "--sort", "-sAMAccountName", "--page", "4"]);
        Assert.Equal(6, Names(found).Length);
        Assert.Equal(Admin, Names(found)[^1]);

        // One entry of the view: the first by sAMAccountName, which only the administrator has.
        found = await RunAsync(["search", users, "--sort", "sAMAccountName", "--vlv", "0,0,1"]);
        Assert.Equal($"dn: {Admin}\nsAMAccountName: admin\n\n# view: entry 1 of 6\n", found.Succeeded());

        var values = await RunAsync(["values", server.Url(Group), "member"]);
        Assert.Equal(5, values.Succeeded().Split('\n', StringSplitOptions.RemoveEmptyEntries).Length);
        (await RunAsync(["whoami", server.Url(), .. Ntlm, "-p", "wrong"])).Failed("invalidCredentials");
    }

    [Theory]
    [InlineData("missing the LDAP URL", "whoami")]
    [InlineData("unknown command", "frobnicate", "ldap://localhost")]
    [InlineData("the URL names no server", "whoami", "ldap:///")]
    [InlineData("unknown option --frobnicate", "whoami", "ldap://localhost", "--frobnicate")]
    [InlineData("--user needs a value", "whoami", "ldap://localhost", "--user")]
    [InlineData("--auth simple needs --user", "whoami", "ldap://localhost", "--auth", "simple")]
    [InlineData("--auth ntlm needs --user", "whoami", "ldap://localhost", "--auth", "ntlm")]
    [InlineData("--auth external needs --cert and --key", "whoami", "ldap://localhost", "--auth", "external")]
    [InlineData("--proxy-cert and --proxy-key", "proxy", "ldap://localhost", "--proxy-cert", "x")]
    [InlineData("--inject needs the proxy's own", "proxy", "ldap://localhost", "--inject")]
    [InlineData("adws-proxy needs the proxy's own", "adws-proxy", "ldap://localhost")]
    [InlineData("auto, sspi-rs, system", "whoami", "ldap://localhost", "--sspi", "windows")]
    [InlineData("--vlv, the target", "search", "ldap://localhost", "--vlv", "0,0,x")]
    [InlineData("--page: at least 1", "search", "ldap://localhost", "--page", "0")]
    [InlineData("unknown part \"bogus\"", "search", "ldap://localhost", "--sd-flags", "owner,bogus")]
    [InlineData("critical extension, x", "search", "ldap://localhost/????!x")]
    public async Task WrongCommandLines(string error, params string[] args) =>
        (await RunAsync(args)).Failed(error, 2);

    /// <summary>What may be a password stays out of the error, which a script may log.</summary>
    [Theory]
    [InlineData("unknown option --password...", "whoami", "ldap://h", "--password=secret")]
    [InlineData("unknown option -p...", "whoami", "ldap://h", "-psecret")]
    [InlineData("unknown option -p...", "whoami", "ldap://h", "-p=secret")]
    [InlineData("one argument too many", "values", "ldap://h", "member", "-p", "my", "secret")]
    [InlineData("invalid LDAP URL", "whoami", "-p", "my", "secret", "ldap://h")]
    [InlineData("unknown command", "-p", "my", "secret", "ldap://h")]
    [InlineData("invalid LDAP URL", "whoami", "ldap://me:secret@h")]
    public async Task ErrorsDoNotShowWhatMayBeAPassword(string error, params string[] args)
    {
        var outcome = await RunAsync(args);
        outcome.Failed(error, 2);
        Assert.DoesNotContain("secret", outcome.Error.Split('\n')[0], StringComparison.Ordinal);
    }

    [Fact]
    public async Task Modify()
    {
        await using var server = Start();
        var ldif = $"""
            version: 1

            dn: OU=Staff,{Base}
            objectClass: organizationalUnit

            dn: CN=Bob,OU=Staff,{Base}
            objectClass: user
            description:: aGk=

            dn: CN=Bob,OU=Staff,{Base}
            changetype: modify
            add: mail
            mail: bob@example.com
            -

            dn: CN=Bob,OU=Staff,{Base}
            changetype: modrdn
            newrdn: CN=Robert
            deleteoldrdn: 1

            dn: CN=Robert,OU=Staff,{Base}
            changetype: delete

            dn: CN=Nobody,{Base}
            changetype: delete
            """;
        var modified = await RunAsync(["modify", server.Url(), "-", .. Ntlm], ldif);
        modified.Failed($"CN=Nobody,{Base}: delete failed: noSuchObject");
        Assert.Equal(
            $"added OU=Staff,{Base}\nadded CN=Bob,OU=Staff,{Base}\nmodified CN=Bob,OU=Staff,{Base}\n"
                + $"renamed CN=Bob,OU=Staff,{Base}\ndeleted CN=Robert,OU=Staff,{Base}\n",
            modified.Output);
    }

    /// <summary>
    /// A reader that closes the pipe early, such as <c>| head -1</c>: a search stops quietly, and an LDIF file still
    /// applies to its end.
    /// </summary>
    [Fact]
    public async Task ClosedOutput()
    {
        await using var server = Start();
        await RunClosedAsync("search", server.Url($"{Base}??sub"));

        // One that would never end by itself, once a change comes.
        var watching = RunClosedAsync("search", server.Url($"{Base}?description?one"), "--notify");
        for (var round = 0; !watching.IsCompleted; round++)
        {
            server.Server.Access(directory =>
                directory.Modify($"CN=User4,{Base}", [Change.Replace("description", $"round {round}")]));
            await Task.WhenAny(watching, Task.Delay(100));
        }

        await watching;
        var file = Path.GetTempFileName();
        try
        {
            await File.WriteAllTextAsync(
                file,
                $"dn: CN=User0,{Base}\nchangetype: delete\n\ndn: CN=User1,{Base}\nchangetype: delete\n");
            await RunClosedAsync("modify", server.Url(), file);
        }
        finally
        {
            File.Delete(file);
        }

        Assert.Null(server.Entry($"CN=User0,{Base}"));
        Assert.Null(server.Entry($"CN=User1,{Base}"));

        static async Task RunClosedAsync(params string[] args)
        {
            using var process = Process.Start(new ProcessStartInfo(
                "dotnet",
                [Path.Combine(AppContext.BaseDirectory, "ironldap.dll"), .. args, .. Ntlm])
            {
                Environment = { ["IRONLDAP_PASSWORD"] = Password },
                RedirectStandardOutput = true,
                RedirectStandardError = true,
            })!;
            try
            {
                process.StandardOutput.Close();
                var error = await process.StandardError.ReadToEndAsync().WaitAsync(ScriptedServer.Patience);
                await process.WaitForExitAsync().WaitAsync(ScriptedServer.Patience);
                Assert.True(process.ExitCode == 0, error);
                Assert.DoesNotContain("xception", error, StringComparison.Ordinal);
            }
            finally
            {
                process.Kill();
            }
        }
    }

    [Fact]
    public async Task ChangePassword()
    {
        await using var server = Start();
        string[] command = ["passwd", server.Url(Admin), .. Ntlm];

        // Without the sealing layer the password does not leave.
        (await RunAsync([.. command, "--plain"], newPassword: "N3w-pass!")).Failed("new password in clear");

        // Nor after a simple bind in clear, which the user asked for.
        string[] simple = ["passwd", server.Url(Admin), "-u", Admin, "--auth", "simple"];
        (await RunAsync(simple, newPassword: "N3w-pass!")).Failed("new password in clear");
        (await RunAsync(command)).Failed("$IRONLDAP_NEW_PASSWORD");
        var changed = await RunAsync(command, newPassword: "N3w-pass!");
        Assert.Equal($"changed the password of {Admin}\n", changed.Succeeded());

        // The old password no longer binds; the new one resets it back.
        (await RunAsync(command, newPassword: "x")).Failed("invalidCredentials");
        var reset = await RunAsync(
            [.. command, "--reset", "--policy-hints"],
            password: "N3w-pass!",
            newPassword: Password);
        Assert.Equal($"reset the password of {Admin}\n", reset.Succeeded());
        (await RunAsync(["whoami", server.Url(), .. Ntlm])).Succeeded();
    }

    [Fact]
    public async Task DirSync()
    {
        await using var server = Start();
        var cookie = Path.Combine(Path.GetTempPath(), Path.GetRandomFileName());
        string[] command =
            ["search", server.Url($"{Base}??sub?(objectClass=user)"), "--dirsync", cookie, .. Ntlm];
        try
        {
            Assert.Equal(6, Names(await RunAsync(command)).Length);
            Assert.Equal("", (await RunAsync(command)).Succeeded());
            server.Server.Access(directory => directory.Modify(Admin, [Change.Replace("description", "changed")]));
            Assert.Equal(
                $"dn: {Admin}\nobjectGUID:: 3T71AA==\ndescription: changed\n\n",
                (await RunAsync(command)).Succeeded());
        }
        finally
        {
            File.Delete(cookie);
        }
    }

    [Fact]
    public async Task FollowReferrals()
    {
        // A second server holds OU=Remote; the first has a referral object for it.
        const string Remote = $"OU=Remote,{Base}";
        await using var far = TestServer.Start(null, WithAdmin(new LdapDirectory()
            .PutNamingContext(Remote, new PartialAttribute("objectClass", "organizationalUnit"))
            .Put($"CN=Far,{Remote}", new PartialAttribute("objectClass", "user"))));
        var referral = far.Url(Remote);
        await using var server = TestServer.Start(null, WithAdmin(new LdapDirectory()
            .PutNamingContext(Base, new PartialAttribute("objectClass", "domain"))
            .Put(Remote, new("objectClass", "referral"), new("ref", referral))));
        string[] command = ["search", server.Url($"{Base}?1.1?sub?(objectClass=user)"), .. Ntlm];
        Assert.Equal($"dn: {Admin}\n\n# reference: {referral}??sub\n", (await RunAsync(command)).Succeeded());
        Assert.Equal(
            $"dn: {Admin}\n\ndn: CN=Far,{Remote}\n\n# followed: {referral}??sub\n",
            (await RunAsync([.. command, "--follow"])).Succeeded());
    }

    [Fact]
    public async Task SearchControls()
    {
        await using var server = Start();
        var scoped = await RunAsync(["search", server.Url($"{Group}?1.1?base"), "--asq", "member", .. Ntlm]);
        Assert.Equal(Enumerable.Range(0, 5).Select(i => $"CN=User{i},{Base}"), Names(scoped));

        // The objectGUID is too short for a GUID: the DN stays as it is.
        var extended = await RunAsync(["search", server.Url($"{Admin}?1.1?base"), "--extended-dn", .. Ntlm]);
        Assert.Equal($"dn: {Admin}\n\n", extended.Succeeded());

        // The empty base holds nothing below it, unless every naming context is asked for.
        string[] all = ["search", server.Url("?1.1?sub?(objectClass=*)"), .. Ntlm];
        (await RunAsync(all)).Failed("noSuchObject");
        Assert.Contains(
            $"CN=User1,{Base}",
            Names(await RunAsync([.. all, "--phantom-root", "--domain-scope"])));
        string[] descriptor = ["search", server.Url($"{Base}?nTSecurityDescriptor?base"), .. Ntlm];
        (await RunAsync([.. descriptor, "--sd-flags", "owner,group,dacl"])).Succeeded();
        var stats = await RunAsync(["search", server.Url($"{Base}?1.1?one?(cn=Third)"), "--stats", .. Ntlm]);
        Assert.Contains("# stats: Entries Returned: 0\n", stats.Succeeded(), StringComparison.Ordinal);
        Assert.Contains("# stats: Used Filter: (cn=Third)\n", stats.Output, StringComparison.Ordinal);
    }

    [Fact]
    public async Task TreeDeleteShowDeletedPermissive()
    {
        await using var server = Start();
        const string Unit = $"OU=Unit,{Base}";
        (await ModifyAsync(
            $"dn: {Unit}\nobjectClass: organizationalUnit\n\ndn: CN=Child,{Unit}\nobjectClass: user\n")).Succeeded();

        // Adding a value the entry has: an error, unless permissive.
        const string Again =
            $"dn: {Unit}\nchangetype: modify\nadd: objectClass\nobjectClass: organizationalUnit\n-\n";
        (await ModifyAsync(Again)).Failed("attributeOrValueExists");
        (await ModifyAsync(Again, "--permissive")).Succeeded();

        // A unit with a child: deleted only as a tree.
        const string Delete = $"dn: {Unit}\nchangetype: delete\n";
        (await ModifyAsync(Delete)).Failed("notAllowedOnNonLeaf");
        (await ModifyAsync(Delete, "--tree-delete")).Succeeded();
        string[] search = ["search", server.Url($"{Base}?1.1?sub?(|(ou=Unit)(cn=Child))"), .. Ntlm];
        Assert.Equal("", (await RunAsync(search)).Succeeded());
        var deleted = Names(await RunAsync([.. search, "--show-deleted"]));
        Assert.Equal(2, deleted.Length);
        Assert.All(deleted, name => Assert.Matches($@"\\0ADEL:.*,CN=Deleted Objects,{Base}$", name));

        Task<Outcome> ModifyAsync(string ldif, params string[] flags) =>
            RunAsync(["modify", server.Url(), "-", .. Ntlm, .. flags], ldif);
    }

    [Fact]
    public async Task Refresh()
    {
        await using var server = Start();
        const string Dynamic = $"CN=Dynamic,{Base}";
        var added = await RunAsync(
            ["modify", server.Url(), "-", .. Ntlm],
            $"dn: {Dynamic}\nobjectClass: contact\nobjectClass: dynamicObject\nentryTTL: 1000\n");
        added.Succeeded();
        Assert.Equal("5000\n", (await RunAsync(["refresh", server.Url(Dynamic), "5000", .. Ntlm])).Succeeded());
        Assert.Equal("900\n", (await RunAsync(["refresh", server.Url(Dynamic), "1", .. Ntlm])).Succeeded());
        (await RunAsync(["refresh", server.Url(Group), "1000", .. Ntlm])).Failed("objectClassViolation");
    }

    [Fact]
    public async Task Check()
    {
        await using var server = Start();
        string[] command = ["check", server.Url(), "-u", Admin];
        var valid = await RunAsync(command);
        Assert.Equal("valid\n", valid.Succeeded());
        Assert.StartsWith("warning: ", valid.Error, StringComparison.Ordinal);
        var invalid = await RunAsync(command, password: "wrong");
        invalid.Failed("invalid credentials");
        Assert.Equal("invalid\n", invalid.Output);
    }

    /// <summary>The records go as one batch: a failure leaves nothing changed.</summary>
    [Fact]
    public async Task AtomicModify()
    {
        await using var server = Start();
        var added = await ModifyAsync(Add("First") + Add("Second"));
        Assert.Equal($"added CN=First,{Base}\nadded CN=Second,{Base}\n", added.Succeeded());

        // The third add works, the fourth fails: the third is undone.
        var failed = await ModifyAsync(Add("Third") + Add("First"));
        failed.Failed("nothing was changed");
        Assert.StartsWith($"error: CN=First,{Base}: ", failed.Error, StringComparison.Ordinal);
        Assert.Equal("", failed.Output);
        Assert.Null(server.Entry($"CN=Third,{Base}"));
        (await ModifyAsync($"dn: CN=First,{Base}\nchangetype: modrdn\nnewrdn: CN=Other\ndeleteoldrdn: 1\n"))
            .Failed("--atomic cannot rename");

        static string Add(string name) => $"dn: CN={name},{Base}\nchangetype: add\nobjectClass: contact\n\n";

        Task<Outcome> ModifyAsync(string ldif) =>
            RunAsync(["modify", server.Url(), "-", "--atomic", .. Ntlm], ldif);
    }

    private static string[] Names(Outcome found) =>
    [
        .. found.Succeeded().Split('\n')
            .Where(line => line.StartsWith("dn: ", StringComparison.Ordinal))
            .Select(line => line[4..]),
    ];

    [Theory]
    [InlineData(null, SecurityBackend.Auto)]
    [InlineData("auto", SecurityBackend.Auto)]
    [InlineData("sspi-rs", SecurityBackend.Portable)]
    [InlineData("SYSTEM", SecurityBackend.System)]
    public void TheSecurityLibrary(string? name, SecurityBackend expected)
    {
        string[] option = name is null ? [] : ["--sspi", name];
        foreach (var user in new[] { new[] { "-u", "alice" }, ["--current-user"] })
        {
            var arguments = Arguments.Parse(["whoami", "ldap://localhost", .. user, .. option], _ => "password");
            var bind = Assert.IsType<LdapAuthentication.SaslBind>(arguments.Client.Authentication);
            Assert.Equal(expected, bind.Credentials.Backend);
        }
    }

    [SkippableFact]
    public async Task BindsWithTheLibraryOfWindows()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has its library");
        await using var server = Start();
        foreach (var method in new[] { "ntlm", "negotiate", "sicily" })
        {
            var identity = await RunAsync(
                ["whoami", server.Url(), "-u", @"EXAMPLE\admin", "--auth", method, "--sspi", "system"]);
            Assert.Equal($"dn:{Admin}\n", identity.Succeeded());
        }
    }

    /// <summary>The current user is never what a missing user name means, and has no other settings.</summary>
    [Theory]
    [InlineData("--auth", "ntlm")]
    [InlineData("--auth", "simple", "--current-user")]
    [InlineData("--current-user", "--user", "alice")]
    [InlineData("--current-user", "--kdc", "tcp://kdc.example.com")]
    public async Task CurrentUserIsExplicit(params string[] options) =>
        Assert.Equal(2, (await RunAsync(["whoami", "ldap://dc.example.com", .. options])).Code);
}
