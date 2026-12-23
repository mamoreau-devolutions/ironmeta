using System.Net;
using System.Runtime.InteropServices;
using Devolutions.IronMeta.Security;
using Devolutions.IronSspi.Windows;
using Xunit;

namespace Devolutions.IronSspi.Tests.Interop;

/// <summary>
/// The SSPI functions of sspi-rs or of Windows, with the flags that no <c>ISecurityContext</c> has. The calls are the
/// same for both.
/// </summary>
internal sealed unsafe class SspiPeer : IDisposable
{
    /// <summary>
    /// The package that has TLS and the authentication in it, and gives the password: for a client only. Its tokens are
    /// the records of TLS.
    /// </summary>
    internal const string CredSsp = "CREDSSP";

    /// <summary><c>ISC_REQ_DELEGATE</c>, without which it does nothing.</summary>
    internal const uint Delegate = 0x1;

    /// <summary><c>ISC_REQ_USE_SESSION_KEY</c> and <c>ASC_REQ_USE_SESSION_KEY</c>.</summary>
    internal const uint UseSessionKey = 0x20;

    // Mutual authentication, replays, sequence, confidentiality and memory that is allocated.
    private const uint ClientRequirements = 0x11E;
    private const uint MutualAuthentication = 0x2;
    private const uint ClientIntegrity = 0x10000;
    private const uint ServerRequirements = 0x11C;
    private const uint ServerIntegrity = 0x20000;

    private const uint ContinueNeeded = 0x90312;
    private const uint KdcUrlAttribute = 501;
    private const uint SizesAttribute = 0;
    private const uint SessionKeyAttribute = 9;

    private readonly nint _library;
    private readonly bool _isServer;
    private readonly bool _isCredSsp;
    private readonly string _targetName;
    private readonly uint _requirements;

    // In native memory, so that their addresses stay the same.
    private readonly SecHandle* _handles = (SecHandle*)NativeMemory.AllocZeroed(2, (nuint)sizeof(SecHandle));

    /// <param name="targetName">Of the service, for a client; null for a server.</param>
    internal SspiPeer(
        bool isWindows, string package, NetworkCredential account, string? targetName, uint requirements, Uri? kdc = null)
    {
        _library = isWindows
            ? NativeLibrary.Load("secur32.dll")
            : NativeLibrary.Load("DevolutionsSspi", typeof(Devolutions.Sspi.Sspi).Assembly, null);
        _isServer = targetName is null;
        _isCredSsp = package == CredSsp;
        _targetName = targetName ?? string.Empty;
        _requirements = requirements
            | (_isServer ? ServerRequirements | ServerIntegrity : ClientRequirements | ClientIntegrity);
        if (_isCredSsp)
        {
            // Windows refuses NTLM then.
            _requirements &= ~MutualAuthentication;
        }

        const string packages = "kerberos";
        var acquire = (delegate* unmanaged<char*, char*, uint, void*, AuthIdentity*, void*, void*, SecHandle*, long*, uint>)
            Function("AcquireCredentialsHandleW");
        fixed (char* name = package, user = account.UserName, domain = account.Domain, password = account.Password)
        fixed (char* list = packages)
        {
            var identity = new AuthIdentity
            {
                Version = AuthIdentity.CurrentVersion,
                Length = (uint)sizeof(AuthIdentity),
                User = user,
                UserLength = (uint)account.UserName.Length,
                Domain = domain,
                DomainLength = (uint)account.Domain.Length,
                Password = password,
                PasswordLength = (uint)account.Password.Length,
                Flags = AuthIdentity.Unicode,
                PackageList = package == "Negotiate" ? list : null,
                PackageListLength = package == "Negotiate" ? (uint)packages.Length : 0,
            };

            // With credentials for TLS besides: any certificate will do.
            var tls = new SchannelCredential
            {
                Version = SchannelCredential.CurrentVersion,
                Flags = SchannelCredential.ManualValidation | SchannelCredential.NoDefaultCredentials,
            };
            var old = new OldAuthIdentity
            {
                User = user,
                UserLength = identity.UserLength,
                Domain = domain,
                DomainLength = identity.DomainLength,
                Password = password,
                PasswordLength = identity.PasswordLength,
                Flags = AuthIdentity.Unicode,
            };
            var both = new CredSspCredential { Type = CredSspCredential.OldIdentity, Tls = &tls, Account = &old };
            var data = _isCredSsp ? (AuthIdentity*)&both : &identity;
            Check(acquire(null, name, _isServer ? 1u : 2u, null, data, null, null, Credentials, null));
        }

        if (kdc is not null)
        {
            var set = (delegate* unmanaged<SecHandle*, uint, void*, uint, uint>)Function("SetCredentialsAttributesW");
            fixed (char* url = kdc.AbsoluteUri)
            {
                var attribute = url;
                Check(set(Credentials, KdcUrlAttribute, &attribute, (uint)sizeof(char*)));
            }
        }
    }

    internal bool IsComplete { get; private set; }

    private SecHandle* Credentials => _handles;

    private SecHandle* Context => _handles + 1;

    internal byte[] Step(ReadOnlyMemory<byte> token)
    {
        var isFirst = !Context->IsSet;
        var output = new SecBuffer { Type = 2 };
        var outputs = new SecBufferDescription { Count = 1, Buffers = &output };
        uint attributes;
        uint status;
        fixed (byte* data = token.Span)
        fixed (char* target = _targetName)
        {
            // TLS needs an empty buffer besides, for what is left.
            var input = stackalloc SecBuffer[2];
            input[0] = new SecBuffer { Type = 2, Length = (uint)token.Length, Data = data };
            input[1] = default;
            var inputs = new SecBufferDescription { Count = _isCredSsp ? 2u : 1, Buffers = input };
            var given = token.IsEmpty ? null : &inputs;
            var old = isFirst ? null : Context;
            status = _isServer
                ? ((delegate* unmanaged<SecHandle*, SecHandle*, SecBufferDescription*, uint, uint, SecHandle*,
                    SecBufferDescription*, uint*, long*, uint>)Function("AcceptSecurityContext"))(
                    Credentials, old, given, _requirements, 0x10, Context, &outputs, &attributes, null)
                : ((delegate* unmanaged<SecHandle*, SecHandle*, char*, uint, uint, uint, SecBufferDescription*, uint, SecHandle*,
                    SecBufferDescription*, uint*, long*, uint>)Function("InitializeSecurityContextW"))(
                    Credentials, old, target, _requirements, 0, 0x10, given, 0, Context, &outputs, &attributes, null);
        }

        byte[] answer = [];
        if (output.Data != null)
        {
            answer = new ReadOnlySpan<byte>(output.Data, (int)output.Length).ToArray();
            Free(output.Data);
        }

        IsComplete = status == 0;
        Check(status == ContinueNeeded ? 0 : status);
        return answer;
    }

    internal byte[] GetSessionKey()
    {
        ContextSessionKey key;
        var query = (delegate* unmanaged<SecHandle*, uint, void*, uint>)Function("QueryContextAttributesW");
        Check(query(Context, SessionKeyAttribute, &key));
        var value = new ReadOnlySpan<byte>(key.Key, (int)key.Length).ToArray();
        Free(key.Key);
        return value;
    }

    /// <summary>Encrypts the message in place, and returns the token.</summary>
    internal byte[] Seal(byte[] message)
    {
        ContextSizes sizes;
        var query = (delegate* unmanaged<SecHandle*, uint, void*, uint>)Function("QueryContextAttributesW");
        Check(query(Context, SizesAttribute, &sizes));
        var token = new byte[sizes.SecurityTrailer];
        fixed (byte* data = message, tokenData = token)
        {
            var buffers = stackalloc SecBuffer[2];
            buffers[0] = new SecBuffer { Type = 1, Length = (uint)message.Length, Data = data };
            buffers[1] = new SecBuffer { Type = 2, Length = (uint)token.Length, Data = tokenData };
            var description = new SecBufferDescription { Count = 2, Buffers = buffers };
            var encrypt = (delegate* unmanaged<SecHandle*, uint, SecBufferDescription*, uint, uint>)
                Function("EncryptMessage");
            Check(encrypt(Context, 0, &description, 0));
            return token[..(int)buffers[1].Length];
        }
    }

    internal void Unseal(byte[] message, byte[] token)
    {
        fixed (byte* data = message, tokenData = token)
        {
            var buffers = stackalloc SecBuffer[2];
            buffers[0] = new SecBuffer { Type = 1, Length = (uint)message.Length, Data = data };
            buffers[1] = new SecBuffer { Type = 2, Length = (uint)token.Length, Data = tokenData };
            var description = new SecBufferDescription { Count = 2, Buffers = buffers };
            uint quality;
            var decrypt = (delegate* unmanaged<SecHandle*, SecBufferDescription*, uint, uint*, uint>)
                Function("DecryptMessage");
            Check(decrypt(Context, &description, 0, &quality));
        }
    }

    /// <summary>Checks that both have the same key, and that each accepts the messages of the other.</summary>
    internal void ExchangeMessages(ISecurityContext other)
    {
        Assert.Equal(GetSessionKey(), other.GetSessionKey());
        for (var round = 0; round < 3; round++)
        {
            byte[] message = [(byte)round, 1, 2, 3];
            var data = message.ToArray();
            var token = Seal(data);
            Assert.NotEqual(message, data);
            other.Unseal([], data, [], token);
            Assert.Equal(message, data);

            token = other.Seal([], data, []);
            Assert.NotEqual(message, data);
            Unseal(data, token);
            Assert.Equal(message, data);
        }
    }

    public void Dispose()
    {
        if (Context->IsSet)
        {
            _ = ((delegate* unmanaged<SecHandle*, uint>)Function("DeleteSecurityContext"))(Context);
        }

        if (Credentials->IsSet)
        {
            _ = ((delegate* unmanaged<SecHandle*, uint>)Function("FreeCredentialsHandle"))(Credentials);
        }

        NativeMemory.Free(_handles);
    }

    private static void Check(uint status) => Assert.True(status == 0, $"0x{status:X8}");

    private void Free(void* data) => _ = ((delegate* unmanaged<void*, uint>)Function("FreeContextBuffer"))(data);

    private void* Function(string name) => (void*)NativeLibrary.GetExport(_library, name);

    /// <summary><c>CREDSSP_CRED</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct CredSspCredential
    {
        /// <summary>
        /// <c>CredsspSubmitBufferBothOld</c>, the only one that sspi-rs takes a password in clear with.
        /// </summary>
        internal const int OldIdentity = 51;

        internal int Type;
        internal SchannelCredential* Tls;
        internal OldAuthIdentity* Account;
    }

    /// <summary><c>SEC_WINNT_AUTH_IDENTITY_W</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct OldAuthIdentity
    {
        internal char* User;
        internal uint UserLength;
        internal char* Domain;
        internal uint DomainLength;
        internal char* Password;
        internal uint PasswordLength;
        internal uint Flags;
    }

    /// <summary><c>SCHANNEL_CRED</c>.</summary>
    [StructLayout(LayoutKind.Sequential)]
    private struct SchannelCredential
    {
        internal const uint CurrentVersion = 4;
        internal const uint ManualValidation = 0x8;
        internal const uint NoDefaultCredentials = 0x10;

        internal uint Version;
        internal uint CertificateCount;
        internal void* Certificates;
        internal void* RootStore;
        internal uint MapperCount;
        internal void* Mappers;
        internal uint AlgorithmCount;
        internal void* Algorithms;
        internal uint EnabledProtocols;
        internal uint MinimumCipherStrength;
        internal uint MaximumCipherStrength;
        internal uint SessionLifespan;
        internal uint Flags;
        internal uint CredentialFormat;
    }
}
