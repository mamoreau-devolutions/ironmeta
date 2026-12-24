using System.Buffers.Binary;
using System.IO.MemoryMappedFiles;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using System.Runtime.Versioning;
using System.Security.AccessControl;
using System.Security.Cryptography;
using System.Security.Principal;
using Xunit;

namespace Devolutions.IronSsh.Tests.Client;

/// <summary>The client of Pageant, against a window and a pipe of this process. Their names differ from those of the real one.</summary>
[SupportedOSPlatform("windows")]
public class PageantTests
{
    private delegate nint WindowProcedure(nint window, uint message, nint wParam, nint lParam);

    [SkippableFact]
    public async Task Window()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var name = $"ironssh-test-{Guid.NewGuid():N}";
        Assert.Equal(SshError.Agent, Assert.Throws<SshException>(() => new PageantStream(name)).Error);
        var ready = new TaskCompletionSource<nint>(TaskCreationOptions.RunContinuationsAsynchronously);
        var thread = new Thread(() => RunWindow(name, ready)) { IsBackground = true };
        thread.Start();
        var window = await ready.Task;
        try
        {
            await using (var stream = new PageantStream(name))
            {
                foreach (var contents in new[] { [1, 2, 3], RandomNumberGenerator.GetBytes(200_000), [9] })
                {
                    // Before the answer is there, and in pieces.
                    var answer = new byte[4 + contents.Length];
                    var reading = stream.ReadExactlyAsync(answer).AsTask();
                    var request = Frame(contents);
                    await stream.WriteAsync(request.AsMemory(0, 2));
                    await stream.WriteAsync(request.AsMemory(2));
                    await reading.WaitAsync(TimeSpan.FromSeconds(30));
                    Assert.Equal(Frame([.. contents.Reverse()]), answer);
                }
            }

            foreach (var contents in new[] { "esufer"u8.ToArray(), "wolfrevo"u8.ToArray(), new byte[256 * 1024] })
            {
                await using var stream = new PageantStream(name);
                var error = await Assert.ThrowsAsync<SshException>(() => stream.WriteAsync(Frame(contents)).AsTask());
                Assert.Equal(SshError.Agent, error.Error);
            }
        }
        finally
        {
            PostMessageW(window, 0x10, 0, 0); // WM_CLOSE
            Assert.True(thread.Join(10_000));
        }
    }

    [SkippableFact]
    public async Task Pipe()
    {
        Skip.IfNot(OperatingSystem.IsWindows());
        var prefix = $"ironssh-test-{Guid.NewGuid():N}.";
        Assert.Null(await PageantPipe.OpenAsync(prefix, default));

        // Without the owner that Pageant sets, that of an administrator would be a group.
        var security = new PipeSecurity();
        security.SetOwner(PageantStream.GetUser());
        security.AddAccessRule(new PipeAccessRule(
            PageantStream.GetUser(), PipeAccessRights.FullControl, AccessControlType.Allow));
        await using var server = NamedPipeServerStreamAcl.Create(
            prefix + "user.0123", PipeDirection.InOut, 1, PipeTransmissionMode.Byte, PipeOptions.Asynchronous, 0, 0, security);
        var connecting = server.WaitForConnectionAsync();
        await using var client = await PageantPipe.OpenAsync(prefix, default);
        await connecting;

        // The pipe has no buffer: a write waits for the other end to read.
        var request = new byte[7];
        var reading = server.ReadExactlyAsync(request).AsTask();
        await client!.WriteAsync("request"u8.ToArray());
        await reading.WaitAsync(TimeSpan.FromSeconds(30));
        Assert.Equal("request"u8, request);
    }

    private static byte[] Frame(byte[] contents)
    {
        var message = new byte[4 + contents.Length];
        BinaryPrimitives.WriteInt32BigEndian(message, contents.Length);
        contents.CopyTo(message, 4);
        return message;
    }

    private static void RunWindow(string name, TaskCompletionSource<nint> ready)
    {
        WindowProcedure procedure = Answer;
        var pointer = Marshal.StringToHGlobalUni(name);
        var windowClass = new WindowClass
        {
            Procedure = Marshal.GetFunctionPointerForDelegate(procedure),
            ClassName = pointer,
        };
        RegisterClassW(ref windowClass);
        ready.SetResult(CreateWindowExW(0, name, name, 0, 0, 0, 0, 0, 0, 0, 0, 0));
        while (GetMessageW(out var message, 0, 0, 0) > 0)
        {
            DispatchMessageW(ref message);
        }

        Marshal.FreeHGlobal(pointer);
        GC.KeepAlive(procedure);
    }

    /// <summary>
    /// As Pageant does it: checks the owner of the memory, and answers there. The answer is the request, turned around.
    /// </summary>
    private static nint Answer(nint window, uint message, nint wParam, nint lParam)
    {
        switch (message)
        {
            case 0x4A: // WM_COPYDATA
                var data = Marshal.PtrToStructure<PageantStream.CopyData>(lParam);
                using (var memory = MemoryMappedFile.OpenExisting(
                    Marshal.PtrToStringAnsi(data.Data)!, MemoryMappedFileRights.ReadWrite | MemoryMappedFileRights.ReadPermissions))
                using (var view = memory.CreateViewAccessor())
                {
                    var header = new byte[4];
                    view.ReadArray(0, header, 0, 4);
                    var contents = new byte[BinaryPrimitives.ReadInt32BigEndian(header)];
                    view.ReadArray(4, contents, 0, contents.Length);
                    Array.Reverse(contents);
                    var isOwner = PageantStream.GetUser().Equals(
                        new MemorySecurity(memory.SafeMemoryMappedFileHandle).GetOwner(typeof(SecurityIdentifier)));
                    if (!isOwner || (int)data.Id != PageantStream.CopyDataId || contents.AsSpan().SequenceEqual("refuse"u8))
                    {
                        return 0;
                    }

                    view.WriteArray(4, contents, 0, contents.Length);
                    view.Write(0, contents.AsSpan().SequenceEqual("overflow"u8) ? -1 : BinaryPrimitives.ReadInt32LittleEndian(header));
                    return 1;
                }

            case 0x10: // WM_CLOSE
                DestroyWindow(window);
                PostQuitMessage(0);
                return 0;
            default:
                return DefWindowProcW(window, message, wParam, lParam);
        }
    }

    private sealed class MemorySecurity(SafeHandle handle)
        : NativeObjectSecurity(false, ResourceType.KernelObject, handle, AccessControlSections.Owner)
    {
        public override Type AccessRightType => throw new NotSupportedException();

        public override Type AccessRuleType => throw new NotSupportedException();

        public override Type AuditRuleType => throw new NotSupportedException();

        public override AccessRule AccessRuleFactory(
            IdentityReference identityReference, int accessMask, bool isInherited, InheritanceFlags inheritanceFlags,
            PropagationFlags propagationFlags, AccessControlType type) => throw new NotSupportedException();

        public override AuditRule AuditRuleFactory(
            IdentityReference identityReference, int accessMask, bool isInherited, InheritanceFlags inheritanceFlags,
            PropagationFlags propagationFlags, AuditFlags flags) => throw new NotSupportedException();
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowClass
    {
        public uint Style;
        public nint Procedure;
        public int ClassExtra;
        public int WindowExtra;
        public nint Instance;
        public nint Icon;
        public nint Cursor;
        public nint Background;
        public nint MenuName;
        public nint ClassName;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct WindowMessage
    {
        public nint Window;
        public uint Message;
        public nint WParam;
        public nint LParam;
        public uint Time;
        public int X;
        public int Y;
        public uint Private;
    }

    [DllImport("user32.dll")]
    private static extern ushort RegisterClassW(ref WindowClass windowClass);

    [DllImport("user32.dll", CharSet = CharSet.Unicode)]
    private static extern nint CreateWindowExW(
        uint extendedStyle, string className, string title, uint style, int x, int y, int width, int height, nint parent, nint menu,
        nint instance, nint parameter);

    [DllImport("user32.dll")]
    private static extern int GetMessageW(out WindowMessage message, nint window, uint first, uint last);

    [DllImport("user32.dll")]
    private static extern nint DispatchMessageW(ref WindowMessage message);

    [DllImport("user32.dll")]
    private static extern nint DefWindowProcW(nint window, uint message, nint wParam, nint lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool PostMessageW(nint window, uint message, nint wParam, nint lParam);

    [DllImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static extern bool DestroyWindow(nint window);

    [DllImport("user32.dll")]
    private static extern void PostQuitMessage(int exitCode);
}
