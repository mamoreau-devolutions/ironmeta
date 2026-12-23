using System.Buffers;
using System.Net;
using System.Net.Security;
using System.Security.Authentication.ExtendedProtection;
using System.Text;
using Devolutions.IronMeta.Security;
using Xunit;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// Windows' own NTLM and SPNEGO as the client of our server, in memory: an implementation that shares nothing with ours.
/// The account exists only here.
/// </summary>
public sealed class WindowsInteropTests
{
    private const string Password = "Correct horse 9 battery é";
    private static readonly byte[] s_binding = Encoding.ASCII.GetBytes("tls-server-end-point:0123456789abcdef");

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
    public async Task WindowsAuthenticatesToOurServer(SecurityPackage package, string windowsPackage, bool bound, bool spnego = false)
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        using var binding = bound ? new TestBinding(s_binding) : null;
        using var windows = CreateWindowsClient(windowsPackage, Password, binding);
        using var server = CreateServer(package, bound);
        await AuthenticateAsync(windows, server, spnego);

        Assert.Equal(@"EXAMPLE\interop", server.ClientName);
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

        using (var binding = new TestBinding([.. s_binding, 1]))
        using (var windows = CreateWindowsClient(windowsPackage, Password, binding))
        using (var server = CreateServer(package, true))
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(windows, server));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }

        using (var windows = CreateWindowsClient(windowsPackage, Password, null))
        using (var server = CreateServer(package, true))
        {
            var error = await Assert.ThrowsAsync<SecurityContextException>(() => AuthenticateAsync(windows, server));
            Assert.Equal(SecurityError.BadChannelBinding, error.Error);
        }
    }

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

    /// <summary>Its account is its own: .NET does not wait for the first steps of others, and would make them fail.</summary>
    private static NegotiateAuthentication CreateWindowsClient(string package, string password, ChannelBinding? binding) =>
        new(new NegotiateAuthenticationClientOptions
        {
            Package = package,
            Credential = new NetworkCredential("interop", password, "EXAMPLE"),
            TargetName = "host/server.example.com",
            Binding = binding,
            RequiredProtectionLevel = ProtectionLevel.EncryptAndSign,
        });

    private static ISecurityContext CreateServer(SecurityPackage package, bool bound) =>
        SecurityContext.CreateServer(new ServerSecurityOptions
        {
            Package = package,
            Accounts = [new NetworkCredential("interop", Password, "EXAMPLE")],
            ChannelBinding = bound ? s_binding : null,
            RequireChannelBinding = bound,
        });

    /// <summary>A channel binding with chosen application data, in the layout of <c>SEC_CHANNEL_BINDINGS</c>.</summary>
    private sealed class TestBinding : ChannelBinding
    {
        private const int HeaderLength = 32;

        internal TestBinding(byte[] applicationData)
            : base(ownsHandle: true)
        {
            Size = HeaderLength + applicationData.Length;
            var memory = System.Runtime.InteropServices.Marshal.AllocHGlobal(Size);
            byte[] encoded =
            [
                .. new byte[24],
                .. BitConverter.GetBytes(applicationData.Length),
                .. BitConverter.GetBytes(HeaderLength),
                .. applicationData,
            ];
            System.Runtime.InteropServices.Marshal.Copy(encoded, 0, memory, Size);
            SetHandle(memory);
        }

        public override int Size { get; }

        protected override bool ReleaseHandle()
        {
            System.Runtime.InteropServices.Marshal.FreeHGlobal(handle);
            return true;
        }
    }
}
