using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using System.Security.Cryptography;
using System.Text;
using NativeSspi = Devolutions.Sspi.Sspi;

namespace Devolutions.IronMeta.Security.Native;

/// <summary>The DPAPI-NG calls of the native library. They block, and connect to the domain controller.</summary>
internal static unsafe class NativeDpapi
{
    private const uint InvalidParameter = 0x80090027;
    private const uint BufferTooSmall = 0x80090028;
    private const uint InternalError = 0x8009002D;
    private const uint AccessDenied = 0x80070005;

    internal static byte[] Unprotect(byte[] blob, Parameters parameters)
    {
        byte* output = null;
        uint length = 0;
        var outputPointer = &output;
        var lengthPointer = &length;
        try
        {
            fixed (byte* input = blob)
            {
                // A lambda cannot capture the pointer of a fixed statement, but its address does not change here.
                var pointer = input;
                var status = parameters.Run(() => NativeSspi.DpapiUnprotectSecretV2(
                    pointer,
                    (uint)blob.Length,
                    parameters.Server.Pointer,
                    parameters.UserName.Pointer,
                    parameters.Password.Pointer,
                    parameters.ComputerName.Pointer,
                    &GetConnectionUrl,
                    parameters.Self,
                    parameters.KdcUrl.Pointer,
                    outputPointer,
                    lengthPointer));
                return Take(status, output, length, parameters);
            }
        }
        finally
        {
            _ = NativeSspi.DpapiFree(output);
        }
    }

    internal static byte[] Protect(byte[] secret, string sid, Parameters parameters)
    {
        byte* output = null;
        uint length = 0;
        var outputPointer = &output;
        var lengthPointer = &length;
        using var nativeSid = new NativeString(sid);
        try
        {
            fixed (byte* input = secret)
            {
                var pointer = input;
                var status = parameters.Run(() => NativeSspi.DpapiProtectSecretV2(
                    pointer,
                    (uint)secret.Length,
                    nativeSid.Pointer,
                    null,
                    parameters.Server.Pointer,
                    parameters.UserName.Pointer,
                    parameters.Password.Pointer,
                    parameters.ComputerName.Pointer,
                    &GetConnectionUrl,
                    parameters.Self,
                    parameters.KdcUrl.Pointer,
                    outputPointer,
                    lengthPointer));
                return Take(status, output, length, parameters);
            }
        }
        finally
        {
            _ = NativeSspi.DpapiFree(output);
        }
    }

    /// <summary>The managed copy of the output, which <c>DpapiFree</c> clears.</summary>
    private static byte[] Take(uint status, byte* output, uint length, Parameters parameters)
    {
        if (status == 0)
        {
            return new ReadOnlySpan<byte>(output, checked((int)length)).ToArray();
        }

        throw parameters.UrlFailure is { } failure
            ? new DpapiNgException(
                DpapiNgError.NoConnectionUrl, "the application gave no URL to connect to", status, failure)
            : Failure(status, parameters.KdcFailure);
    }

    /// <param name="status">The library's status.</param>
    /// <param name="kdcFailure">Why the KDC proxy could not be reached, when we know better than the library.</param>
    internal static DpapiNgException Failure(uint status, Exception? kdcFailure = null)
    {
        // NTLM takes over then, so the domain controller may still have refused the account.
        if (kdcFailure is not null && status != AccessDenied)
        {
            return new DpapiNgException(
                DpapiNgError.NoAuthority, $"the KDC proxy could not be reached (0x{status:X8})", status, kdcFailure);
        }

        switch (status)
        {
            case AccessDenied:
                return new DpapiNgException(
                    DpapiNgError.AccessDenied, $"the account may not decrypt this secret (0x{status:X8})", status);
            case InvalidParameter:
                return new DpapiNgException(
                    DpapiNgError.Other, $"the native library refused a parameter (0x{status:X8})", status);
            case InternalError:
                return new DpapiNgException(
                    DpapiNgError.Other,
                    $"the domain controller could not be reached or refused the request, or the blob is damaged (0x{status:X8})",
                    status);
            default:
                var failure = SspiStatus.StepFailed(status);
                var error = failure.Error switch
                {
                    SecurityError.LogonDenied => DpapiNgError.LogonDenied,
                    SecurityError.NoAuthority => DpapiNgError.NoAuthority,
                    SecurityError.UnknownTarget => DpapiNgError.UnknownTarget,
                    SecurityError.TimeSkew => DpapiNgError.TimeSkew,
                    _ => DpapiNgError.Other,
                };
                return error == DpapiNgError.Other
                    ? new DpapiNgException(error, $"the domain controller refused the request (0x{status:X8})", status)
                    : new DpapiNgException(error, failure.Message, status);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static uint GetConnectionUrl(void* self, byte* destination, byte* buffer, uint* length)
    {
        var parameters = (Parameters)GCHandle.FromIntPtr((nint)self).Target!;
        try
        {
            var url = parameters.GetConnectionUrl(MemoryMarshal.CreateReadOnlySpanFromNullTerminated(destination));
            var room = *length;
            *length = (uint)url.Length;
            if (url.Length > room)
            {
                return BufferTooSmall;
            }

            url.CopyTo(new Span<byte>(buffer, (int)room));
            parameters.ForgetUrl();
            return 0;
        }
        catch (Exception exception)
        {
            // It must not cross native code.
            parameters.UrlFailure = exception;
            return InternalError;
        }
    }

    /// <summary>The options as the library takes them.</summary>
    internal sealed class Parameters : IDisposable
    {
        private readonly Func<Uri, CancellationToken, ValueTask<Uri>>? _getConnectionUrl;
        private readonly CancellationToken _cancellationToken;
        private readonly KdcProxyClient? _kdcProxy;
        private readonly GCHandle _self;
        private byte[]? _url;

        internal Parameters(DpapiNgOptions options, CancellationToken cancellationToken)
        {
            var name = AccountName.Of(options.Credential);
            Server = new NativeString(options.Server);
            UserName = new NativeString(Format(name));
            ComputerName = new NativeString(options.ComputerName);
            KdcUrl = new NativeString(options.KdcUrl?.AbsoluteUri);
            Password = new NativeString(options.Credential.Password);
            _getConnectionUrl = options.GetConnectionUrl;
            _cancellationToken = cancellationToken;
            if (options is { KdcUrl.Scheme: "https", KdcCertificateAuthorities: { Count: > 0 } authorities })
            {
                _kdcProxy = new KdcProxyClient(authorities);
            }

            _self = GCHandle.Alloc(this);
        }

        internal NativeString Server { get; }

        internal NativeString UserName { get; }

        internal NativeString Password { get; }

        internal NativeString ComputerName { get; }

        internal NativeString KdcUrl { get; }

        /// <summary>This object, for the library to give to the callback; valid until it is disposed.</summary>
        internal void* Self => (void*)GCHandle.ToIntPtr(_self);

        /// <summary>Why the KDC proxy could not be reached, when it has authorities of its own.</summary>
        internal Exception? KdcFailure => _kdcProxy?.Failure;

        /// <summary>Makes the call, on this thread, with those authorities for the KDC proxy.</summary>
        internal uint Run(Func<uint> call) => _kdcProxy is null ? call() : _kdcProxy.Run(call);

        /// <summary>What the application's callback threw.</summary>
        internal Exception? UrlFailure { get; set; }

        /// <summary>
        /// Where to connect for a destination, from the application. The library asks twice for a URL that does not fit in its
        /// first buffer: the application is asked once, since it may make a new token each time.
        /// </summary>
        internal ReadOnlySpan<byte> GetConnectionUrl(ReadOnlySpan<byte> destination)
        {
            if (_getConnectionUrl is null)
            {
                return destination;
            }

            if (_url is null)
            {
                // This thread is only for the call, and has no synchronization context: it may wait.
                var asked = new Uri(Encoding.UTF8.GetString(destination));
                var url = ProcessUser.RunAsCaller(
                    () => _getConnectionUrl(asked, _cancellationToken).AsTask().GetAwaiter().GetResult());
                _url = Encoding.ASCII.GetBytes(Format(url));
            }

            return _url;
        }

        internal void ForgetUrl()
        {
            CryptographicOperations.ZeroMemory(_url);
            _url = null;
        }

        /// <summary>The URL as the library takes it: in ASCII, and without a path when it is for TCP.</summary>
        internal static string Format(Uri? url)
        {
            // The message does not have the URL, which may hold a token.
            if (url is not { IsAbsoluteUri: true, Scheme: "wss" or "ws" or "tcp" })
            {
                throw new NotSupportedException("the URL to connect to must be wss://, ws:// or tcp://");
            }

            var host = url.HostNameType == UriHostNameType.IPv6 ? url.Host : url.IdnHost;
            if (url.Scheme != "tcp")
            {
                return $"{url.Scheme}://{host}{(url.IsDefaultPort ? "" : $":{url.Port}")}{url.PathAndQuery}";
            }

            return url.Port > 0
                ? $"tcp://{host}:{url.Port}"
                : throw new NotSupportedException("a tcp:// URL to connect to needs a port");
        }

        public void Dispose()
        {
            _self.Free();
            ForgetUrl();
            _kdcProxy?.Dispose();
            Server.Dispose();
            UserName.Dispose();
            Password.Dispose();
            ComputerName.Dispose();
            KdcUrl.Dispose();
        }

        /// <summary>The library takes <c>DOMAIN\user</c> and <c>user@domain</c>, which is for a DNS name.</summary>
        internal static string Format(AccountName name) =>
            name.Domain.Length == 0 || name.User.Contains('@', StringComparison.Ordinal) ? name.User
                : name.Domain.Contains('.', StringComparison.Ordinal) ? $"{name.User}@{name.Domain}"
                : $"{name.Domain}\\{name.User}";
    }

    /// <summary>A UTF-8 string with its terminator, at a fixed address and cleared at the end. Null stays null.</summary>
    internal sealed class NativeString : IDisposable
    {
        private readonly byte[]? _bytes;

        internal NativeString(string? value)
        {
            if (value is null)
            {
                return;
            }

            if (value.Contains('\0', StringComparison.Ordinal))
            {
                throw new ArgumentException("a value has a null character", nameof(value));
            }

            _bytes = GC.AllocateArray<byte>(Encoding.UTF8.GetByteCount(value) + 1, pinned: true);
            Encoding.UTF8.GetBytes(value, _bytes);
        }

        /// <summary>Valid until this is disposed: the array is pinned.</summary>
        internal byte* Pointer => _bytes is null ? null : (byte*)Unsafe.AsPointer(ref _bytes[0]);

        public void Dispose() => CryptographicOperations.ZeroMemory(_bytes);
    }
}
