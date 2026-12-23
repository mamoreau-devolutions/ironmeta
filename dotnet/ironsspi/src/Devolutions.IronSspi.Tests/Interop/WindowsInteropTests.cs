using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Runtime.InteropServices;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Ntlm;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// Windows' own NTLM and SPNEGO as the client of our server, in memory: an implementation that shares nothing with
/// ours. The account exists only here, so Windows cannot be the server.
/// </summary>
public sealed class WindowsInteropTests
{
    /// <summary>A NegTokenInit that offers NTLM only.</summary>
    private static readonly byte[] s_ntlmHint =
    [
        0x60, 0x1C, 0x06, 0x06, 0x2B, 0x06, 0x01, 0x05, 0x05, 0x02, 0xA0, 0x12, 0x30, 0x10, 0xA0, 0x0E, 0x30, 0x0C,
        0x06, 0x0A, 0x2B, 0x06, 0x01, 0x04, 0x01, 0x82, 0x37, 0x02, 0x02, 0x0A,
    ];

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, "NTLM", false)]
    [InlineData(SecurityPackage.Ntlm, "NTLM", true)]
    [InlineData(SecurityPackage.Negotiate, "Negotiate", false)]
    [InlineData(SecurityPackage.Negotiate, "Negotiate", false, true)]
    [InlineData(SecurityPackage.Negotiate, "Negotiate", true)]
    [InlineData(SecurityPackage.Negotiate, "Negotiate", true, true)]
    public async Task WindowsAuthenticatesToOurServer(
        SecurityPackage package, string windowsPackage, bool bound, bool spnego = false)
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        using var binding = bound ? new TestBinding(Peers.Binding) : null;
        using var windows = CreateWindowsClient(windowsPackage, Peers.Password, binding);
        using var server = CreateServer(package, bound);
        await AuthenticateAsync(windows, server, spnego);

        Assert.Equal(@"EXAMPLE\alice", server.ClientName);
        Assert.Equal(bound, server.IsChannelBound);
        Assert.Equal("NTLM", server.PackageName);

        for (var round = 0; round < 3; round++)
        {
            // Sealed both ways.
            var clear = Encoding.UTF8.GetBytes($"message {round}");
            var wrapped = new ArrayBufferWriter<byte>();
            Assert.Equal(
                NegotiateAuthenticationStatusCode.Completed, windows.Wrap(clear, wrapped, true, out var isEncrypted));
            Assert.True(isEncrypted);
            Assert.Equal(clear, server.Unwrap(wrapped.WrittenSpan, out var encrypted));
            Assert.True(encrypted);

            var unwrapped = new ArrayBufferWriter<byte>();
            Assert.Equal(
                NegotiateAuthenticationStatusCode.Completed, windows.Unwrap(server.Wrap(clear), unwrapped, out _));
            Assert.Equal(clear, unwrapped.WrittenSpan.ToArray());

            // Signed both ways.
            var signature = new ArrayBufferWriter<byte>();
            windows.ComputeIntegrityCheck(clear, signature);
            server.VerifySignature(clear, signature.WrittenSpan);
            Assert.True(windows.VerifyIntegrityCheck(clear, server.Sign(clear)));
        }

        Assert.ThrowsAny<Exception>(() => Assert.True(windows.VerifyIntegrityCheck("one"u8, server.Sign("two"u8))));
    }

    [SkippableTheory]
    [InlineData(SecurityPackage.Ntlm, "NTLM")]
    [InlineData(SecurityPackage.Negotiate, "Negotiate")]
    public async Task OurServerRefusesWindows(SecurityPackage package, string windowsPackage)
    {
        Skip.IfNot(OperatingSystem.IsWindows());

        using (var windows = CreateWindowsClient(windowsPackage, "wrong", null))
        using (var server = CreateServer(package, false))
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(windows, server));
            Assert.Equal(SecurityError.LogonDenied, error.Error);
        }

        using (var binding = new TestBinding([.. Peers.Binding, 1]))
        using (var windows = CreateWindowsClient(windowsPackage, Peers.Password, binding))
        using (var server = CreateServer(package, true))
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(windows, server));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }

        using (var windows = CreateWindowsClient(windowsPackage, Peers.Password, null))
        using (var server = CreateServer(package, true))
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(windows, server));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }
    }

    /// <summary>
    /// The key has the user name in capitals, and Windows decides which those are: one for each UTF-16 unit, so that
    /// "ß" stays.
    /// </summary>
    [SkippableTheory]
    [InlineData("élodie")]
    [InlineData("straße")]
    [InlineData("ırmak")]
    [InlineData("\uFB01n")]
    [InlineData("\u01C6")]
    [InlineData("ὀδός")]
    [InlineData("\u10D2\u10D0")]
    [InlineData("\u00B5")]
    [InlineData("\U00010428")]
    public async Task NamesHaveTheCapitalsOfWindows(string user)
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var account = new NetworkCredential(user, Peers.Password, "EXAMPLE");
        using var windows = CreateWindowsClient("NTLM", Peers.Password, null, user);
        using var server = ManagedSecurityContext.CreateServer(
            new ServerSecurityOptions { Package = SecurityPackage.Ntlm, Accounts = [account] });
        await AuthenticateAsync(windows, server);
        Assert.Equal($@"EXAMPLE\{user}", server.ClientName);
    }

    [SkippableFact]
    public void EveryCharacterHasTheCapitalOfWindows()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var all = string.Create(char.MaxValue + 1, 0, static (text, _) =>
        {
            for (var i = 0; i < text.Length; i++)
            {
                text[i] = (char)i;
            }
        });
        var capitals = NtlmComputations.ToUpper(all);
        Assert.All(all, value => Assert.Equal(RtlUpcaseUnicodeChar(value), capitals[value]));
    }

    [DllImport("ntdll.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern ushort RtlUpcaseUnicodeChar(ushort value);

    private static async Task AuthenticateAsync(NegotiateAuthentication windows, ISecurityContext server, bool spnego = false)
    {
        // On its own, Windows sends bare NTLM when Kerberos is not possible. After a server that speaks first, with its
        // mechanisms (MS-SPNG 2.2.1, as in SMB), it answers with SPNEGO.
        byte[]? token = spnego ? s_ntlmHint : null;
        var framed = false;
        for (var leg = 0; leg < 6 && !(server.IsComplete && windows.IsAuthenticated); leg++)
        {
            token = windows.GetOutgoingBlob(token, out var status);
            Assert.True(
                status is NegotiateAuthenticationStatusCode.Completed or NegotiateAuthenticationStatusCode.ContinueNeeded,
                status.ToString());
            framed |= token is [0x60, ..];
            if (!server.IsComplete)
            {
                token = (await server.StepAsync(token)).Token.ToArray();
            }
        }

        Assert.Equal(spnego, framed);
        Assert.True(windows.IsAuthenticated);
        Assert.True(server.IsComplete);
    }

    private static NegotiateAuthentication CreateWindowsClient(
        string package, string password, ChannelBinding? binding, string user = "alice") =>
        new(new NegotiateAuthenticationClientOptions
        {
            Package = package,
            Credential = new NetworkCredential(user, password, "EXAMPLE"),
            TargetName = "host/server.example.com",
            Binding = binding,
            RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
        });

    private static ISecurityContext CreateServer(SecurityPackage package, bool bound) =>
        Peers.Server(package, bound ? Peers.Binding : null, bound);

    /// <summary>A channel binding with chosen application data, in the layout of <c>SEC_CHANNEL_BINDINGS</c>.</summary>
    private sealed class TestBinding : ChannelBinding
    {
        private const int HeaderLength = 32;

        internal TestBinding(byte[] applicationData)
            : base(ownsHandle: true)
        {
            Size = HeaderLength + applicationData.Length;
            var memory = Marshal.AllocHGlobal(Size);
            byte[] encoded =
            [
                .. new byte[24],
                .. BitConverter.GetBytes(applicationData.Length),
                .. BitConverter.GetBytes(HeaderLength),
                .. applicationData,
            ];
            Marshal.Copy(encoded, 0, memory, Size);
            SetHandle(memory);
        }

        public override int Size { get; }

        protected override bool ReleaseHandle()
        {
            Marshal.FreeHGlobal(handle);
            return true;
        }
    }
}
