using System.ComponentModel;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSsh.Connector;
using Microsoft.Win32.SafeHandles;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The Windows user of <see cref="SshKerberosOptions.UseCurrentUser"/>.</summary>
public class CurrentUserTests
{
    /// <summary>
    /// A thread that impersonates a user by itself, unlike <c>WindowsIdentity.RunImpersonated</c>, does not pass that on to the
    /// threads of the login: the context was one of the process's user.
    /// </summary>
    [SkippableTheory]
    [InlineData(false)]
    [InlineData(true)]
    public async Task IsThatOfTheThreadThatConnects(bool withStream)
    {
        if (!OperatingSystem.IsWindows())
        {
            throw new SkipException("only Windows has a current user");
        }

        var factory = new RecordingFactory();
        var options = ClientFixture.Options() with
        {
            StreamConnector = new Connector(),
            Kerberos = new SshKerberosOptions(null, "server.example.com") { UseCurrentUser = true, ContextFactory = factory },
        };
        options = options with { Config = options.Config with { AuthMethods = [AuthMethodKind.GssapiWithMic] } };
        Task<SshClient> ConnectAsync() =>
            withStream ? SshClient.ConnectAsync(Serve(), options) : SshClient.ConnectAsync("server", 22, options);

        // First as the process's user. This also loads what the thread needs: without the privilege to impersonate, Windows
        // lets it open no file.
        using var process = CapturedUser.Capture();
        await Assert.ThrowsAsync<SshException>(() => ConnectAsync().WaitAsync(ClientFixture.Limit));
        Assert.Equal(process, factory.User);

        CapturedUser? expected = null;
        Task<SshClient>? connecting = null;
        Exception? error = null;
        var thread = new Thread(() =>
        {
            try
            {
                Impersonate();
                expected = CapturedUser.Capture();
                connecting = ConnectAsync();
            }
            catch (Exception e)
            {
                error = e;
            }
        });

        // The thread ends with its impersonation.
        thread.Start();
        thread.Join();
        Assert.Null(error);
        await Assert.ThrowsAsync<SshException>(() => connecting!.WaitAsync(ClientFixture.Limit));
        using (expected)
        {
            Assert.NotEqual(process, expected);
            Assert.Equal(expected, factory.User);
        }
    }

    private static Stream Serve() => ClientFixture.Serve(ClientFixture.ServerConfig() with { AcceptGssapi = true });

    /// <summary>A new logon session of the process's user, with other credentials for the network.</summary>
    private static void Impersonate()
    {
        const int newCredentials = 9;
        const int winNt50 = 3;
        if (!LogonUserW("alice", "EXAMPLE", "password", newCredentials, winNt50, out var token))
        {
            throw new Win32Exception();
        }

        using (token)
        {
            if (!ImpersonateLoggedOnUser(token))
            {
                throw new Win32Exception();
            }
        }
    }

    [DllImport("advapi32.dll", CharSet = CharSet.Unicode, SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool LogonUserW(
        string user, string domain, string password, int type, int provider, out SafeAccessTokenHandle token);

    [DllImport("advapi32.dll", SetLastError = true, ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateLoggedOnUser(SafeAccessTokenHandle token);

    private sealed class Connector : IStreamConnector
    {
        public async ValueTask<ConnectedStream> ConnectAsync(
            string host, int port, CancellationToken cancellationToken = default)
        {
            await Task.Yield();
            return new ConnectedStream(Serve());
        }
    }

    /// <summary>Keeps who it was called as, and creates nothing.</summary>
    private sealed class RecordingFactory : ISecurityContextFactory
    {
        public CapturedUser? User { get; private set; }

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            // Compared only, which a disposed one can be.
            User = CapturedUser.Capture();
            User.Dispose();
            throw new NotSupportedException("only the user matters");
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }
}
