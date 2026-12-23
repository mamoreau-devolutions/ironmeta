using System.Reflection;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.Principal;
using Devolutions.IronMeta.Common.Tests;
using Devolutions.IronMeta.Core;
using Devolutions.IronMeta.Security;
using Devolutions.IronSmb.Connector;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSmb.Tests.Client;

/// <summary>
/// Sessions of the current Windows user, in an application that impersonates one user after another. The other one here
/// is the anonymous user, whom any process may impersonate. As the test server does not know them, they authenticate as
/// one it does; what counts is who asks for it.
/// </summary>
[SupportedOSPlatform("windows")]
public class CurrentUserTests
{
    static CurrentUserTests() => LoadAssemblies();

    /// <summary>
    /// Loads all assemblies first. The runtime loads them when code first needs them, as the user of the thread: the
    /// anonymous user may not read them, and the runtime keeps that failure for the rest of the process.
    /// </summary>
    internal static void LoadAssemblies()
    {
        var names = new HashSet<string>();
        var assemblies = new Stack<Assembly>([typeof(CurrentUserTests).Assembly]);
        while (assemblies.TryPop(out var assembly))
        {
            foreach (var name in assembly.GetReferencedAssemblies())
            {
                if (names.Add(name.FullName))
                {
                    assemblies.Push(Assembly.Load(name));
                }
            }
        }
    }

    [SkippableFact]
    public async Task ASessionStaysWithItsUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        await using var server = LocalServer.Start();
        var users = new Users();
        var client = await server.ConnectAsync(users.Record);
        var session = await client.AuthenticateAsync(SmbCredential.CurrentUser);
        var other = await server.ConnectAsync(users.Record);
        using var anonymous = GetAnonymousToken();
        await WindowsIdentity.RunImpersonatedAsync(anonymous, async () =>
        {
            await session.ReauthenticateAsync();
            await session.AddChannelAsync(server.Address);
            session = await session.ReestablishAsync(other);
        });
        Assert.Equal([Users.Own, Users.Own, Users.Own, Users.Own], users.Seen);

        await WindowsIdentity.RunImpersonatedAsync(
            anonymous, () => session.ReauthenticateAsync(SmbCredential.CurrentUser));
        Assert.Equal(Users.Anonymous, users.Seen[^1]);
        await session.ReauthenticateAsync();
        Assert.Equal(Users.Anonymous, users.Seen[^1]);
    }

    [SkippableFact]
    public async Task AResolverHasASessionForEachUser()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        await using var server = LocalServer.Start();
        var users = new Users();
        await using var resolver = new DfsResolver(
            SmbCredential.CurrentUser, users.Record(server.Options with { Host = null }));
        var path = $@"\\localhost\{TestServer.Share}\a.txt";
        using var anonymous = GetAnonymousToken();
        var own = await resolver.ResolveAsync(path);
        var theirs = await WindowsIdentity.RunImpersonatedAsync(anonymous, () => resolver.ResolveAsync(path));
        Assert.NotSame(own.Tree.Session, theirs.Tree.Session);
        Assert.Same(own.Tree.Session, (await resolver.ResolveAsync(path)).Tree.Session);
        Assert.Equal([Users.Own, Users.Anonymous], users.Seen);
    }

    /// <summary>Whom the thread may only identify gets no session that the same user opened with all their rights.</summary>
    [SkippableFact]
    public async Task AResolverTellsWhoIsOnlyIdentified()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        await using var server = LocalServer.Start();
        var users = new Users();
        await using var resolver = new DfsResolver(
            SmbCredential.CurrentUser, users.Record(server.Options with { Host = null }));
        var path = $@"\\localhost\{TestServer.Share}\a.txt";
        var own = await resolver.ResolveAsync(path);
        async Task<SmbSession> ResolveAsync() => (await resolver.ResolveAsync(path)).Tree.Session;
        var identified = await WindowsUser.RunAsync(WindowsUserKind.Identified, true, ResolveAsync);
        Assert.NotSame(own.Tree.Session, identified);
        Assert.Same(identified, await WindowsUser.RunAsync(WindowsUserKind.Identified, true, ResolveAsync));
        Assert.Same(own.Tree.Session, await ResolveAsync());
        Assert.Equal(
            [false, true], users.Identities.Select(i => i.Level == TokenImpersonationLevel.Identification));
    }

    [SkippableFact]
    public async Task ACapturedUserConnectsFromAnyThread()
    {
        Skip.IfNot(OperatingSystem.IsWindows(), "only Windows has a current user");
        await using var server = LocalServer.Start();
        var users = new Users();
        using var anonymous = GetAnonymousToken();
        using var user = WindowsIdentity.RunImpersonated(anonymous, CapturedUser.Capture);
        var credential = new SmbCredential(user) { Package = SecurityPackage.Ntlm };
        Assert.Same(user, credential.WithCapturedUser().CapturedUser);

        // This thread impersonates nobody.
        var client = await server.ConnectAsync(users.Record);
        var session = await client.AuthenticateAsync(credential);
        await session.ReauthenticateAsync();
        await using (var resolver = new DfsResolver(
            credential, users.Record(server.Options with { Host = null })))
        {
            await resolver.ResolveAsync($@"\\localhost\{TestServer.Share}\a.txt");
        }

        Assert.Equal([Users.Anonymous, Users.Anonymous, Users.Anonymous], users.Seen);

        // Nothing of the client disposed it, and it does not fall back to the user of the process.
        Assert.Equal(user, credential.CapturedUser);
        user.Dispose();
        await Assert.ThrowsAsync<ObjectDisposedException>(() => session.ReauthenticateAsync());
        Assert.Equal(3, users.Seen.Count);
    }

    [Fact]
    public void OnlyTheCurrentUserIsCaptured()
    {
        Assert.Null(SmbCredential.CurrentUser.CapturedUser);
        var captured = SmbCredential.CurrentUser.WithCapturedUser();
        Assert.Equal(OperatingSystem.IsWindows(), captured.CapturedUser is not null);
        Assert.Equal(captured, SmbCredential.CurrentUser.WithCapturedUser());
        Assert.Same(SmbCredential.Anonymous, SmbCredential.Anonymous.WithCapturedUser());
        Assert.Same(TestServer.Credential, TestServer.Credential.WithCapturedUser());
    }

    private static SafeAccessTokenHandle GetAnonymousToken()
    {
        // On a thread of its own, which ends with the impersonation.
        SafeAccessTokenHandle? token = null;
        var thread = new Thread(() =>
        {
            if (ImpersonateAnonymousToken(GetCurrentThread())
                && OpenThreadToken(GetCurrentThread(), MaximumAllowed, true, out var opened))
            {
                token = opened;
            }
        });
        thread.Start();
        thread.Join();
        return token ?? throw new InvalidOperationException("could not impersonate the anonymous user");
    }

    private const uint MaximumAllowed = 0x0200_0000;

    [DllImport("kernel32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint GetCurrentThread();

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool ImpersonateAnonymousToken(nint thread);

    [DllImport("advapi32.dll", ExactSpelling = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern bool OpenThreadToken(nint thread, uint access, bool asSelf, out SafeAccessTokenHandle token);

    /// <summary>Remembers who asks for the credentials of the current user, and authenticates with others.</summary>
    internal sealed class Users : ISecurityContextFactory
    {
        public const string Own = "own";
        public const string Anonymous = "anonymous";

        public List<string> Seen { get; } = [];

        public List<(string? User, TokenImpersonationLevel Level)> Identities { get; } = [];

        public SmbClientOptions Record(SmbClientOptions options) =>
            options with { SecurityContextFactory = this };

        public ISecurityContext CreateClient(ClientSecurityOptions options)
        {
            Assert.True(options.UseCurrentUser);
            using var identity = WindowsIdentity.GetCurrent();
            Seen.Add(identity.IsAnonymous ? Anonymous : Own);
            Identities.Add(WindowsUser.Current);
            return new AsProcess(new ClientSecurityOptions
            {
                Package = SecurityPackage.Ntlm,
                Credential = TestServer.Credential.Credential,
                TargetName = options.TargetName,
            });
        }

        public ISecurityContext CreateServer(ServerSecurityOptions options) => throw new NotSupportedException();
    }

    /// <summary>The anonymous user may do too little for the library to work: no step is taken as them.</summary>
    private sealed class AsProcess(ClientSecurityOptions options) : ISecurityContext
    {
        private readonly ISecurityContext _inner = WindowsIdentity.RunImpersonated(
            SafeAccessTokenHandle.InvalidHandle, () => SspiSecurityContextFactory.Instance.CreateClient(options));

        public bool IsComplete => _inner.IsComplete;

        public string PackageName => _inner.PackageName;

        public string? ClientName => null;

        public bool? IsChannelBound => null;

        public SecuritySizes Sizes => _inner.Sizes;

        public async ValueTask<SecurityStep> StepAsync(
            ReadOnlyMemory<byte> token, CancellationToken cancellationToken = default) =>
            await WindowsIdentity.RunImpersonatedAsync(
                SafeAccessTokenHandle.InvalidHandle, () => _inner.StepAsync(token, cancellationToken).AsTask());

        public byte[] GetSessionKey() => _inner.GetSessionKey();

        public byte[] Seal(ReadOnlySpan<byte> signedPrefix, Span<byte> data, ReadOnlySpan<byte> signedSuffix) =>
            throw new NotSupportedException();

        public void Unseal(
            ReadOnlySpan<byte> signedPrefix,
            Span<byte> data,
            ReadOnlySpan<byte> signedSuffix,
            ReadOnlySpan<byte> token) => throw new NotSupportedException();

        public byte[] Sign(ReadOnlySpan<byte> data) => _inner.Sign(data);

        public void VerifySignature(ReadOnlySpan<byte> data, ReadOnlySpan<byte> token) =>
            _inner.VerifySignature(data, token);

        public byte[] Wrap(ReadOnlySpan<byte> data) => throw new NotSupportedException();

        public byte[] Unwrap(ReadOnlySpan<byte> token, out bool encrypted) => throw new NotSupportedException();

        public void Dispose() => _inner.Dispose();
    }
}
