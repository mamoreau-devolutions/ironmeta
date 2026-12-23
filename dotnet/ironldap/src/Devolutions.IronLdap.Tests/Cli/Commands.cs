using System.Text;
using Devolutions.IronLdap.Cli;
using Devolutions.IronLdap.Pdu;
using Devolutions.IronLdap.Server;
using Devolutions.IronLdap.Tests.Server;
using Xunit;

namespace Devolutions.IronLdap.Tests.Cli;

/// <summary>What a command did.</summary>
internal sealed record Outcome(int Code, string Output, string Error)
{
    /// <summary>The output of a command that succeeded.</summary>
    public string Succeeded()
    {
        Assert.True(Code == 0, Error);
        return Output;
    }

    public void Failed(string error, int code = 1)
    {
        Assert.Contains(error, Error, StringComparison.Ordinal);
        Assert.Equal(code, Code);
    }
}

/// <summary>Runs commands of <c>ironldap</c> in this process.</summary>
internal static class Commands
{
    public const string Base = TestServer.Base;
    public const string Password = TestServer.Password;
    public const string Admin = $"CN=Admin,{Base}";
    public const string Group = $"CN=Group,{Base}";

    /// <summary>Binds as the administrator, with NTLM.</summary>
    public static string[] Ntlm { get; } = ["-u", @"EXAMPLE\admin", "--auth", "ntlm"];

    /// <summary>A server that returns the values of an attribute two by two.</summary>
    public static TestServer Start()
    {
        var members = Enumerable.Range(0, 5).Select(i => $"CN=User{i},{Base}").ToArray();
        var directory = WithAdmin(
            new LdapDirectory().PutNamingContext(Base, new PartialAttribute("objectClass", "domain")),
            new PartialAttribute("objectGUID", [[0xDD, 0x3E, 0xF5, 0x00]]))
            .Put(Group, new("objectClass", "group"), new("member", members));
        foreach (var member in members)
        {
            directory.Put(member, new PartialAttribute("objectClass", "user"));
        }

        return TestServer.Start(new LdapServerOptions { MaxValueRange = 2 }, directory);
    }

    public static LdapDirectory WithAdmin(LdapDirectory directory, params PartialAttribute[] more) => directory.Put(
        Admin,
        [
            new("objectClass", "user"),
            new("sAMAccountName", "admin"),
            new("userPassword", Password),
            .. more,
        ]);

    public static string Url(this TestServer server, string path = "") => $"ldap://127.0.0.1:{server.Port}/{path}";

    public static async Task<Outcome> RunAsync(
        string[] args,
        string input = "",
        string password = Password,
        string? newPassword = null,
        TextWriter? output = null)
    {
        var written = new StringWriter();
        var error = new StringWriter();
        var tool = new Tool
        {
            Input = new MemoryStream(Encoding.UTF8.GetBytes(input)),
            Output = output ?? written,
            Error = error,
            Connector = TestListener.Connector,
            Variable = name => name switch
            {
                "IRONLDAP_PASSWORD" => password,
                "IRONLDAP_NEW_PASSWORD" => newPassword,
                "IRONLDAP_PROXY_TOKEN" => "token",
                _ => null,
            },
        };
        var code = await tool.RunAsync(args).WaitAsync(TimeSpan.FromSeconds(60));
        return new Outcome(code, written.ToString(), error.ToString());
    }
}
