using System.Collections.Concurrent;
using System.Formats.Asn1;
using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Xunit;
using NativeSspi = Devolutions.Sspi.Sspi;

namespace Devolutions.IronMeta.Common.Tests;

/// <summary>
/// For the tests that change the native library's HTTP client, which is the same for the whole process: they do not run at the
/// same time.
/// </summary>
[CollectionDefinition(Name)]
public sealed class NativeHttpTests
{
    internal const string Name = "Native HTTP client";
}

/// <summary>
/// The same KDC without a network: as a KDC proxy (MS-KKDCP) that takes the place of the native library's HTTP client, whose
/// requests it answers on their own thread. Nothing in it waits, so a busy machine cannot make it late.
/// </summary>
/// <remarks>
/// The classes that use it are in <see cref="NativeHttpTests"/>. A test of another project can compile this file too, if it
/// allows unsafe code and uses no <c>KdcCertificateAuthorities</c> meanwhile.
/// </remarks>
internal sealed unsafe partial class TestKdc
{
    private static readonly ConcurrentDictionary<string, TestKdc> s_inMemory = new();
    private static int s_count;
    private string? _memoryHost;

    /// <summary>What becomes of a reply before the client gets it, or an exception for an HTTP error.</summary>
    internal Func<byte[], byte[]>? Altering { get; init; }

    internal Uri MemoryUrl
    {
        get
        {
            if (_memoryHost is null)
            {
                _memoryHost = $"kdc-{Interlocked.Increment(ref s_count)}.test";
                s_inMemory[_memoryHost] = this;
                NativeSspi.RustSspiSetHttpCallback(&Exchange, null);
            }

            return new Uri($"http://{_memoryHost}/KdcProxy");
        }
    }

    partial void Forget()
    {
        if (_memoryHost is not null && s_inMemory.TryRemove(_memoryHost, out _) && s_inMemory.IsEmpty)
        {
            NativeSspi.RustSspiSetHttpCallback(null, null);
        }
    }

    [UnmanagedCallersOnly(CallConvs = [typeof(CallConvCdecl)])]
    private static int Exchange(
        void* userData,
        byte* url,
        byte* body,
        nuint length,
        delegate* unmanaged[Cdecl]<void*, byte*, nuint, void> write,
        void* reply)
    {
        try
        {
            var kdc = s_inMemory[new Uri(Marshal.PtrToStringUTF8((nint)url)!).Host];
            var request = new AsnReader(new ReadOnlySpan<byte>(body, (int)length).ToArray(), AsnEncodingRules.DER);

            // KDC-PROXY-MESSAGE: the message has its length before it, as over TCP.
            var answer = kdc.Answer(Enter(request.ReadSequence()).ReadOctetString()[4..]);
            var writer = new AsnWriter(AsnEncodingRules.DER);
            using (writer.PushSequence())
            {
                Field(writer, 0, () => writer.WriteOctetString(Frame(answer)));
            }

            var data = writer.Encode();
            data = kdc.Altering?.Invoke(data) ?? data;
            fixed (byte* pointer = data)
            {
                write(reply, pointer, (nuint)data.Length);
            }

            return 0;
        }
        catch (Exception)
        {
            return 1;
        }
    }
}
