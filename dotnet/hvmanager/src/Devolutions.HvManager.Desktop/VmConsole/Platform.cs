using System.Runtime.CompilerServices;
using System.Runtime.InteropServices;
using Avalonia.Controls;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>A monitor of this computer, in pixels of the whole desktop.</summary>
/// <param name="HasWindow">Whether the window of the console is on it.</param>
internal readonly record struct ScreenArea(int Left, int Top, ushort Width, ushort Height, bool IsPrimary, bool HasWindow);

/// <summary>A drive of this computer that a session can use.</summary>
/// <param name="Id">As <c>C:</c>.</param>
internal sealed record LocalDrive(string Id, string Name);

/// <summary>A key as Windows reports it before any window gets it.</summary>
/// <param name="IsPause">Pause, or Break with the Control key.</param>
internal readonly record struct Keystroke(byte Scancode, bool IsExtended, bool IsDown, bool IsPause);

/// <summary>What the console needs of the operating system beyond Avalonia. Everything here runs on the thread of the user interface.</summary>
internal static partial class Platform
{
    /// <summary>The rectangle that covers all the screens: left, top, width and height.</summary>
    public static (int Left, int Top, int Width, int Height)? Covering(IReadOnlyList<ScreenArea> screens)
    {
        if (screens.Count == 0)
        {
            return null;
        }

        var left = screens.Min(screen => screen.Left);
        var top = screens.Min(screen => screen.Top);
        var right = screens.Max(screen => screen.Left + screen.Width);
        var bottom = screens.Max(screen => screen.Top + screen.Height);
        return (left, top, right - left, bottom - top);
    }

    public static IReadOnlyList<ScreenArea> Screens(Window window)
    {
        var current = window.Screens.ScreenFromWindow(window);
        return
        [
            .. window.Screens.All.Select(screen => new ScreenArea(
                screen.Bounds.X,
                screen.Bounds.Y,
                (ushort)Math.Clamp(screen.Bounds.Width, 0, ushort.MaxValue),
                (ushort)Math.Clamp(screen.Bounds.Height, 0, ushort.MaxValue),
                screen.IsPrimary,
                current is not null && screen.Bounds == current.Bounds)),
        ];
    }

    private static nint Handle(Window window) => window.TryGetPlatformHandle()?.Handle ?? 0;

    /// <summary>Put a window at a place of the desktop, in pixels.</summary>
    public static bool Cover(Window window, (int Left, int Top, int Width, int Height) area)
    {
        if (!OperatingSystem.IsWindows() || Handle(window) is var handle && handle == 0)
        {
            return false;
        }

        return SetWindowPos(handle, 0, area.Left, area.Top, area.Width, area.Height, SwpNoZOrder | SwpFrameChanged);
    }

    /// <summary>Move a window that reaches out of its screen, or behind the taskbar, back into it.</summary>
    public static void KeepOnScreen(Window window)
    {
        if (!OperatingSystem.IsWindows() || Handle(window) is var handle && handle == 0 || !GetWindowRect(handle, out var area))
        {
            return;
        }

        var info = new MonitorInfo { Size = (uint)Unsafe.SizeOf<MonitorInfo>() };
        if (!GetMonitorInfoW(MonitorFromWindow(handle, MonitorDefaultToNearest), ref info))
        {
            return;
        }

        var free = info.Work;

        // The title bar matters more than the other end, for a window that is too large.
        var left = Math.Max(Math.Min(area.Left, free.Right - (area.Right - area.Left)), free.Left);
        var top = Math.Max(Math.Min(area.Top, free.Bottom - (area.Bottom - area.Top)), free.Top);
        if ((left, top) != (area.Left, area.Top))
        {
            SetWindowPos(handle, 0, left, top, 0, 0, SwpNoZOrder | SwpNoSize | SwpNoActivate);
        }
    }

    /// <summary>The layout of the keyboard of this user, as the guest takes it.</summary>
    public static uint? KeyboardLayout()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        // The low word is the language, whose usual layout has the same number.
        var language = (uint)(GetKeyboardLayout(0) & 0xFFFF);
        return language == 0 ? null : language;
    }

    /// <summary>Whether Scroll Lock, Num Lock and Caps Lock are on.</summary>
    public static (bool Scroll, bool Number, bool Capitals)? LockKeys()
    {
        if (!OperatingSystem.IsWindows())
        {
            return null;
        }

        static bool IsOn(int key) => (GetKeyState(key) & 1) != 0;
        return (IsOn(0x91), IsOn(0x90), IsOn(0x14));
    }

    public static IReadOnlyList<LocalDrive> LocalDrives()
    {
        if (!OperatingSystem.IsWindows())
        {
            return Environment.GetEnvironmentVariable("HOME") is { } home ? [new LocalDrive(home, $"Home folder ({home})")] : [];
        }

        List<LocalDrive> drives = [];
        var letters = GetLogicalDrives();
        for (var index = 0; index < 26; index++)
        {
            if ((letters & (1u << index)) == 0)
            {
                continue;
            }

            var letter = (char)('A' + index);
            var root = $"{letter}:\\";
            var kind = GetDriveTypeW(root);

            // There is no such drive, or it has no disk.
            if (kind is 0 or 1)
            {
                continue;
            }

            var label = VolumeLabel(root);
            var name = (label.Length > 0, kind) switch
            {
                (true, _) => $"{label} ({letter}:)",
                (false, 2) => $"Removable drive ({letter}:)",
                (false, 4) => $"Network drive ({letter}:)",
                (false, 5) => $"DVD drive ({letter}:)",
                _ => $"Local disk ({letter}:)",
            };
            drives.Add(new LocalDrive($"{letter}:", name));
        }

        return drives;
    }

    private static unsafe string VolumeLabel(string root)
    {
        var label = stackalloc char[64];
        return GetVolumeInformationW(root, label, 64, 0, 0, 0, 0, 0) ? new string(label) : "";
    }

    /// <summary>
    /// Put a picture on the clipboard, from rows of red, green, blue and alpha. Returns the file to put there instead, on
    /// systems where the picture cannot be; an exception says why it failed.
    /// </summary>
    public static string? CopyPicture(ushort width, ushort height, byte[] rgba)
    {
        if (!OperatingSystem.IsWindows())
        {
            var path = Path.Combine(Path.GetTempPath(), "hvmanager-screen.png");
            var bitmap = new Avalonia.Media.Imaging.WriteableBitmap(
                new Avalonia.PixelSize(width, height),
                new Avalonia.Vector(96, 96),
                Avalonia.Platform.PixelFormat.Rgba8888,
                Avalonia.Platform.AlphaFormat.Unpremul);
            using (var buffer = bitmap.Lock())
            {
                for (var row = 0; row < height; row++)
                {
                    Marshal.Copy(rgba, row * width * 4, buffer.Address + (row * buffer.RowBytes), width * 4);
                }
            }

            bitmap.Save(path);
            return path;
        }

        const uint Bitmap = 8;
        var data = new byte[40 + (width * height * 4)];
        BitConverter.TryWriteBytes(data.AsSpan(0), 40u);
        BitConverter.TryWriteBytes(data.AsSpan(4), (int)width);
        BitConverter.TryWriteBytes(data.AsSpan(8), (int)height);
        BitConverter.TryWriteBytes(data.AsSpan(12), (ushort)1);
        BitConverter.TryWriteBytes(data.AsSpan(14), (ushort)32);

        // The rows go from the bottom to the top.
        var at = 40;
        for (var row = height - 1; row >= 0; row--)
        {
            for (var column = 0; column < width; column++)
            {
                var pixel = ((row * width) + column) * 4;
                data[at++] = rgba[pixel + 2];
                data[at++] = rgba[pixel + 1];
                data[at++] = rgba[pixel];
                data[at++] = 0;
            }
        }

        var memory = GlobalAlloc(GmemMoveable, (nuint)data.Length);
        if (memory == 0)
        {
            throw new InvalidOperationException(Marshal.GetPInvokeErrorMessage(Marshal.GetLastPInvokeError()));
        }

        var target = GlobalLock(memory);
        if (target == 0)
        {
            var error = Marshal.GetLastPInvokeError();
            GlobalFree(memory);
            throw new InvalidOperationException(Marshal.GetPInvokeErrorMessage(error));
        }

        Marshal.Copy(data, 0, target, data.Length);
        GlobalUnlock(memory);
        var isPut = OpenClipboard(0);
        var failure = 0;
        if (isPut)
        {
            isPut = EmptyClipboard() && SetClipboardData(Bitmap, memory) != 0;
            failure = isPut ? 0 : Marshal.GetLastPInvokeError();
            CloseClipboard();
        }
        else
        {
            failure = Marshal.GetLastPInvokeError();
        }

        if (!isPut)
        {
            // The clipboard did not take the memory.
            GlobalFree(memory);
            throw new InvalidOperationException(Marshal.GetPInvokeErrorMessage(failure));
        }

        return null;
    }

    /// <summary>Keeps the pointer where it is, to tell its movements only. Disposing it frees the pointer.</summary>
    internal sealed class MouseTrap : IDisposable
    {
        /// <summary>How far the pointer can go before it is put back: a fast movement is cut there.</summary>
        private const int Reach = 200;

        private readonly Point _center;

        private MouseTrap(Point center) => _center = center;

        /// <summary>Null where the pointer cannot be held: its movements are those within the window then.</summary>
        public static MouseTrap? Create()
        {
            if (!OperatingSystem.IsWindows() || !GetCursorPos(out var center))
            {
                return null;
            }

            var area = new Rect { Left = center.X - Reach, Top = center.Y - Reach, Right = center.X + Reach, Bottom = center.Y + Reach };
            return ClipCursor(in area) ? new MouseTrap(center) : null;
        }

        /// <summary>How far the pointer moved since the last time.</summary>
        public (int X, int Y) Motion()
        {
            if (!GetCursorPos(out var position))
            {
                return (0, 0);
            }

            var motion = (position.X - _center.X, position.Y - _center.Y);
            if (motion != (0, 0))
            {
                SetCursorPos(_center.X, _center.Y);
            }

            return motion;
        }

        public void Dispose() => ClipCursor(0);
    }

    /// <summary>Gets the keys before Windows uses them, such as Alt+Tab, until it is disposed. There is one at a time.</summary>
    internal sealed class KeyboardHook : IDisposable
    {
        /// <summary>Who gets the keys: Windows calls a hook on the thread that made it, without any data of its own.</summary>
        [ThreadStatic]
        private static Func<Keystroke, bool>? _onKey;

        private nint _hook;

        private KeyboardHook(nint hook) => _hook = hook;

        /// <summary><paramref name="onKey"/> tells whether it used the key, which no window gets then. Null where there is none.</summary>
        public static unsafe KeyboardHook? Create(Func<Keystroke, bool> onKey)
        {
            if (!OperatingSystem.IsWindows())
            {
                return null;
            }

            var hook = SetWindowsHookExW(WhKeyboardLl, &HookProcedure, GetModuleHandleW(null), 0);
            if (hook == 0)
            {
                return null;
            }

            _onKey = onKey;
            return new KeyboardHook(hook);
        }

        public void Dispose()
        {
            if (_hook != 0)
            {
                _onKey = null;
                UnhookWindowsHookEx(_hook);
                _hook = 0;
            }
        }

        [UnmanagedCallersOnly(CallConvs = [typeof(CallConvStdcall)])]
        private static unsafe nint HookProcedure(int code, nint message, nint data)
        {
            if (code == 0)
            {
                var key = *(KeyboardHookData*)data;
                if (key.ScanCode > 0xFF)
                {
                    // The Control key that Windows adds to AltGr. The guest adds its own.
                    return 1;
                }

                var stroke = new Keystroke(
                    (byte)key.ScanCode,
                    (key.Flags & LlkhfExtended) != 0,
                    (key.Flags & LlkhfUp) == 0,
                    key.VkCode is VkPause or VkCancel);
                try
                {
                    if (_onKey?.Invoke(stroke) == true)
                    {
                        return 1;
                    }
                }
                catch (Exception error)
                {
                    Log.Warn("The console could not take a key", error);
                }
            }

            return CallNextHookEx(0, code, message, data);
        }
    }

    // ---------------------------------------------------------------------
    // Windows
    // ---------------------------------------------------------------------

    private const uint SwpNoSize = 0x0001;
    private const uint SwpNoZOrder = 0x0004;
    private const uint SwpNoActivate = 0x0010;
    private const uint SwpFrameChanged = 0x0020;
    private const uint MonitorDefaultToNearest = 2;
    private const uint GmemMoveable = 0x0002;
    private const int WhKeyboardLl = 13;
    private const uint LlkhfExtended = 0x01;
    private const uint LlkhfUp = 0x80;
    private const uint VkCancel = 0x03;
    private const uint VkPause = 0x13;

    [StructLayout(LayoutKind.Sequential)]
    private struct Point
    {
        public int X;
        public int Y;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct Rect
    {
        public int Left;
        public int Top;
        public int Right;
        public int Bottom;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct MonitorInfo
    {
        public uint Size;
        public Rect Monitor;
        public Rect Work;
        public uint Flags;
    }

    [StructLayout(LayoutKind.Sequential)]
    private struct KeyboardHookData
    {
        public uint VkCode;
        public uint ScanCode;
        public uint Flags;
        public uint Time;
        public nuint ExtraInfo;
    }

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetWindowPos(nint window, nint after, int x, int y, int width, int height, uint flags);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetWindowRect(nint window, out Rect area);

    [LibraryImport("user32.dll")]
    private static partial nint MonitorFromWindow(nint window, uint flags);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetMonitorInfoW(nint monitor, ref MonitorInfo info);

    [LibraryImport("user32.dll")]
    private static partial nint GetKeyboardLayout(uint thread);

    [LibraryImport("user32.dll")]
    private static partial short GetKeyState(int key);

    [LibraryImport("kernel32.dll")]
    private static partial uint GetLogicalDrives();

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial uint GetDriveTypeW(string root);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static unsafe partial bool GetVolumeInformationW(
        string root, char* label, uint labelSize, nint serial, nint maximumLength, nint flags, nint system, uint systemSize);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalAlloc(uint flags, nuint size);

    [LibraryImport("kernel32.dll", SetLastError = true)]
    private static partial nint GlobalLock(nint memory);

    [LibraryImport("kernel32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GlobalUnlock(nint memory);

    [LibraryImport("kernel32.dll")]
    private static partial nint GlobalFree(nint memory);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool OpenClipboard(nint owner);

    [LibraryImport("user32.dll", SetLastError = true)]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool EmptyClipboard();

    [LibraryImport("user32.dll", SetLastError = true)]
    private static partial nint SetClipboardData(uint format, nint memory);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool CloseClipboard();

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool GetCursorPos(out Point position);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool SetCursorPos(int x, int y);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ClipCursor(in Rect area);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool ClipCursor(nint none);

    [LibraryImport("user32.dll", SetLastError = true)]
    private static unsafe partial nint SetWindowsHookExW(
        int kind, delegate* unmanaged[Stdcall]<int, nint, nint, nint> procedure, nint module, uint thread);

    [LibraryImport("user32.dll")]
    [return: MarshalAs(UnmanagedType.Bool)]
    private static partial bool UnhookWindowsHookEx(nint hook);

    [LibraryImport("user32.dll")]
    private static partial nint CallNextHookEx(nint hook, int code, nint message, nint data);

    [LibraryImport("kernel32.dll", StringMarshalling = StringMarshalling.Utf16)]
    private static partial nint GetModuleHandleW(string? name);
}
