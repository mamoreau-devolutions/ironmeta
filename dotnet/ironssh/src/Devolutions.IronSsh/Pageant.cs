using System.Buffers.Binary;
using System.ComponentModel;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Principal;
using System.Text;
using System.Threading.Channels;
using Microsoft.Win32.SafeHandles;

namespace Devolutions.IronSsh;

/// <summary>The named pipe of Pageant, since PuTTY 0.75.</summary>
[SupportedOSPlatform("windows")]
internal static class PageantPipe
{
    /// <summary>What its name starts with; the name of the user and a hash follow.</summary>
    public const string Prefix = "pageant.";

    /// <summary>The first pipe of this name that belongs to the user: anyone can make one. Null when there is none.</summary>
    public static async Task<Stream?> OpenAsync(string prefix, CancellationToken cancellationToken)
    {
        var user = PageantStream.GetUser();
        foreach (var path in Directory.EnumerateFiles(@"\\.\pipe\", prefix + "*"))
        {
            // The agent learns who the user is, but cannot act for them.
            var pipe = new NamedPipeClientStream(
                ".", Path.GetFileName(path), PipeDirection.InOut, PipeOptions.Asynchronous, TokenImpersonationLevel.Identification);
            try
            {
                await pipe.ConnectAsync(1000, cancellationToken).ConfigureAwait(false);
                if (user.Equals(pipe.GetAccessControl().GetOwner(typeof(SecurityIdentifier))))
                {
                    return pipe;
                }
            }
            catch (Exception e) when (e is IOException or TimeoutException or UnauthorizedAccessException)
            {
                // Gone meanwhile, or not for us.
            }
            catch
            {
                await pipe.DisposeAsync().ConfigureAwait(false);
                throw;
            }

            await pipe.DisposeAsync().ConfigureAwait(false);
        }

        return null;
    }
}

/// <summary>
/// The window of Pageant, which all its versions and most of the agents that take its place have. A request goes into shared
/// memory, whose name is sent to the window with <c>WM_COPYDATA</c>, and the answer comes back in the same memory. As a stream, each
/// message written to it goes there, and the answer can be read.
/// </summary>
[SupportedOSPlatform("windows")]
internal sealed class PageantStream : Stream
{
    /// <summary>The class and the title of the window.</summary>
    public const string Window = "Pageant";

    /// <summary>Marks the messages of its protocol.</summary>
    internal const int CopyDataId = unchecked((int)0x804E50BA);

    /// <summary>The size of the memory: the longest message, with its length.</summary>
    private const int MaxLength = 256 * 1024;

    private const int Header = sizeof(uint);
    private const uint WmCopyData = 0x4A;
    private const uint PageReadWrite = 4;
    private const uint FileMapWrite = 2;
    private const int ErrorAlreadyExists = 183;

    private readonly string _window;
    private readonly Channel<byte[]> _answers = Channel.CreateUnbounded<byte[]>();
    private readonly List<byte> _request = [];
    private ReadOnlyMemory<byte> _answer;

    /// <exception cref="SshException">There is no such window.</exception>
    public PageantStream(string window)
    {
        _window = window;
        FindWindow(window);
    }

    public override bool CanRead => true;

    public override bool CanWrite => true;

    public override bool CanSeek => false;

    public override long Length => throw new NotSupportedException();

    public override long Position
    {
        get => throw new NotSupportedException();
        set => throw new NotSupportedException();
    }

    /// <summary>The user of the process, whatever the thread acts as: the agent looks at the owner of the memory.</summary>
    public static SecurityIdentifier GetUser() => WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () =>
    {
        using var identity = WindowsIdentity.GetCurrent();
        return identity.User!;
    });

    /// <summary>Waits for the answer when a message is complete. The agent may ask the user first.</summary>
    public override async ValueTask WriteAsync(ReadOnlyMemory<byte> buffer, CancellationToken cancellationToken = default)
    {
        cancellationToken.ThrowIfCancellationRequested();
        _request.AddRange(buffer.Span);
        while (_request.Count >= Header)
        {
            var length = BinaryPrimitives.ReadUInt32BigEndian(CollectionsMarshal.AsSpan(_request));
            if (length > MaxLength - Header)
            {
                throw Error($"a request of {length} bytes");
            }

            var end = Header + (int)length;
            if (_request.Count < end)
            {
                return;
            }

            var request = _request.GetRange(0, end).ToArray();
            _request.RemoveRange(0, end);
            var answer = await Task.Run(() => Exchange(request), CancellationToken.None).WaitAsync(cancellationToken)
                .ConfigureAwait(false);
            _answers.Writer.TryWrite(answer);
        }
    }

    public override Task WriteAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        WriteAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override void Write(byte[] buffer, int offset, int count) =>
        WriteAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override async ValueTask<int> ReadAsync(Memory<byte> buffer, CancellationToken cancellationToken = default)
    {
        if (buffer.IsEmpty)
        {
            return 0;
        }

        while (_answer.IsEmpty)
        {
            if (!await _answers.Reader.WaitToReadAsync(cancellationToken).ConfigureAwait(false))
            {
                return 0;
            }

            _answer = _answers.Reader.TryRead(out var answer) ? answer : default;
        }

        var count = Math.Min(buffer.Length, _answer.Length);
        _answer[..count].CopyTo(buffer);
        _answer = _answer[count..];
        return count;
    }

    public override Task<int> ReadAsync(byte[] buffer, int offset, int count, CancellationToken cancellationToken) =>
        ReadAsync(buffer.AsMemory(offset, count), cancellationToken).AsTask();

    public override int Read(byte[] buffer, int offset, int count) =>
        ReadAsync(buffer, offset, count, CancellationToken.None).GetAwaiter().GetResult();

    public override void Flush()
    {
    }

    public override long Seek(long offset, SeekOrigin origin) => throw new NotSupportedException();

    public override void SetLength(long value) => throw new NotSupportedException();

    protected override void Dispose(bool disposing)
    {
        _answers.Writer.TryComplete();
        base.Dispose(disposing);
    }

    private static SshException Error(string message) => new(SshError.Agent, $"SSH agent: {message}");

    private static nint FindWindow(string name)
    {
        var window = FindWindowW(name, name);
        return window != 0 ? window : throw Error("Pageant is not running");
    }

    /// <summary>Sends one message, with its length in front, and gives the answer in the same form.</summary>
    private byte[] Exchange(byte[] request) => WindowsIdentity.RunImpersonated(SafeAccessTokenHandle.InvalidHandle, () =>
    {
        var window = FindWindow(_window);
        var name = $"PageantRequest{GetCurrentThreadId():x8}";

        // Without this, the memory of an administrator would belong to a group, which the agent refuses.
        var descriptor = new RawSecurityDescriptor(ControlFlags.SelfRelative, GetUser(), null, null, null);
        var owner = new byte[descriptor.BinaryLength];
        descriptor.GetBinaryForm(owner, 0);
        var pinnedOwner = GCHandle.Alloc(owner, GCHandleType.Pinned);
        var pinnedName = GCHandle.Alloc(Encoding.ASCII.GetBytes(name + "\0"), GCHandleType.Pinned);
        try
        {
            var attributes = new SecurityAttributes
            {
                Length = Marshal.SizeOf<SecurityAttributes>(),
                SecurityDescriptor = pinnedOwner.AddrOfPinnedObject(),
            };
            using var memory = CreateFileMappingW(-1, ref attributes, PageReadWrite, 0, MaxLength, name);
            var error = Marshal.GetLastPInvokeError();
            if (memory.IsInvalid || error == ErrorAlreadyExists)
            {
                // Memory that exists is not ours: someone would read the request, or give the answer.
                throw Error(new Win32Exception(error).Message);
            }

            var view = MapViewOfFile(memory, FileMapWrite, 0, 0, MaxLength);
            if (view == 0)
            {
                throw Error(new Win32Exception(Marshal.GetLastPInvokeError()).Message);
            }

            try
            {
                Marshal.Copy(request, 0, view, request.Length);
                var data = new CopyData
                {
                    Id = CopyDataId,
                    Length = name.Length + 1,
                    Data = pinnedName.AddrOfPinnedObject(),
                };
                if (SendMessageW(window, WmCopyData, 0, ref data) == 0)
                {
                    throw Error("Pageant does not take the request");
                }

                // Read once: another process could change it.
                var header = new byte[Header];
                Marshal.Copy(view, header, 0, Header);
                var length = BinaryPrimitives.ReadUInt32BigEndian(header);
                if (length is 0 or > MaxLength - Header)
                {
                    throw Error($"answer of {length} bytes");
                }

                var answer = new byte[Header + (int)length];
                header.CopyTo(answer, 0);
                Marshal.Copy(view + Header, answer, Header, (int)length);
                return answer;
            }
            finally
            {
                UnmapViewOfFile(view);
            }
        }
        finally
        {
            pinnedOwner.Free();
            pinnedName.Free();
        }
    });

    [StructLayout(LayoutKind.Sequential)]
    internal struct CopyData
    {
        public nint Id;
        public int Length;
        public nint Data;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct SecurityAttributes
    {
        public int Length;
        public nint SecurityDescriptor;
        public int InheritHandle;
    }

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint FindWindowW(string className, string windowName);

    [DllImport("user32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint SendMessageW(nint window, uint message, nint wParam, ref CopyData data);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern uint GetCurrentThreadId();

    [DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern SafeMemoryMappedFileHandle CreateFileMappingW(
        nint file, ref SecurityAttributes attributes, uint protection, uint maxSizeHigh, uint maxSizeLow, string name);

    [DllImport("kernel32.dll", SetLastError = true)]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    private static extern nint MapViewOfFile(
        SafeMemoryMappedFileHandle memory, uint access, uint offsetHigh, uint offsetLow, nuint length);

    [DllImport("kernel32.dll")]
    [DefaultDllImportSearchPaths(DllImportSearchPath.System32)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool UnmapViewOfFile(nint view);
}
