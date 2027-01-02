using Avalonia.Input;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Rdp;
using MouseButton = Devolutions.HvManager.Rdp.MouseButton;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>What a key combination does in this window.</summary>
internal enum Combination
{
    CtrlAltDelete,
    Release,
}

/// <summary>What the console keeps from the rest of this computer.</summary>
internal sealed class Held
{
    /// <summary>The guest only takes movements of the mouse, so that the pointer of this computer has nowhere to be.</summary>
    public bool IsRelative { get; set; }

    /// <summary>Whether the user clicked on the screen of such a guest.</summary>
    public bool HasMouse { get; set; }

    public Platform.MouseTrap? Trap { get; set; }

    /// <summary>Where the pointer was, when it cannot be held.</summary>
    public (double X, double Y)? Last { get; set; }

    public Platform.KeyboardHook? Hook { get; set; }

    /// <summary>The key that ended a combination of this window: its release is not for the guest.</summary>
    public Scancode? Swallowed { get; set; }

    public void ReleaseMouse()
    {
        HasMouse = false;
        Trap?.Dispose();
        Trap = null;
        Last = null;
    }
}

internal static class Keys
{
    public static readonly Scancode[] Control = [new(false, 0x1D), new(true, 0x1D)];
    public static readonly Scancode[] Alt = [new(false, 0x38), new(true, 0x38)];
    public static readonly Scancode[] Shift = [new(false, 0x2A), new(false, 0x36)];
    public static readonly Scancode Delete = new(true, 0x53);
    public static readonly Scancode End = new(true, 0x4F);
    public static readonly Scancode Left = new(true, 0x4B);
    public static readonly Scancode Right = new(true, 0x4D);
    public static readonly Scancode Space = new(false, 0x39);

    /// <summary>Caps Lock, Num Lock and Scroll Lock.</summary>
    public static readonly Scancode[] Locks = [new(false, 0x3A), new(false, 0x45), new(false, 0x46)];

    /// <summary>What a key does while Control and Alt are pressed.</summary>
    public static Combination? CombinationOf(Scancode scancode, string releaseKey)
    {
        var releases = AppPreferences.MouseReleaseKeys.ToList().IndexOf(releaseKey) switch
        {
            1 => scancode == Right,
            2 => scancode == Space,
            3 => Shift.Contains(scancode),
            _ => scancode == Left,
        };
        if (releases)
        {
            return Combination.Release;
        }

        return scancode == End ? Combination.CtrlAltDelete : null;
    }

    public static MouseButton? ButtonOf(MouseButtonKind button) => button switch
    {
        MouseButtonKind.Left => MouseButton.Left,
        MouseButtonKind.Right => MouseButton.Right,
        MouseButtonKind.Middle => MouseButton.Middle,
        MouseButtonKind.X1 => MouseButton.X1,
        MouseButtonKind.X2 => MouseButton.X2,
        _ => null,
    };

    public static void PressCtrlAltDelete(Input input)
    {
        input.ReleaseAll();
        Scancode[] keys = [Control[0], Alt[0], Delete];
        foreach (var key in keys)
        {
            input.Key(key, true);
        }

        foreach (var key in keys.Reverse())
        {
            input.Key(key, false);
        }
    }

    public static bool HasControlAndAlt(Input input) =>
        Control.Any(input.IsPressed) && Alt.Any(input.IsPressed);

    public static int Distance(double from, double to) => (int)(Math.Round(to) - Math.Round(from));
}

/// <summary>The button of a pointer event of Avalonia, by its name in the Rust port.</summary>
internal enum MouseButtonKind
{
    None,
    Left,
    Right,
    Middle,
    X1,
    X2,
}

internal sealed partial class ConsoleWindow
{
    private readonly Held _held = new();

    private void AttachInput()
    {
        _surface.SizeChanged += (_, _) => SurfaceChanged();
        _surface.KeyDown += (_, e) => e.Handled = OnKeyEvent(e, true);
        _surface.KeyUp += (_, e) => e.Handled = OnKeyEvent(e, false);
        _surface.TextInput += (_, e) => e.Handled = IsConnected;
        _surface.PointerEntered += (_, e) => e.Handled = OnPointer(e, PointerKind.Entered);
        _surface.PointerExited += (_, e) => e.Handled = OnPointer(e, PointerKind.Exited);
        _surface.PointerMoved += (_, e) => e.Handled = OnPointer(e, PointerKind.Moved);
        _surface.PointerPressed += (_, e) => e.Handled = OnPointer(e, PointerKind.Pressed);
        _surface.PointerReleased += (_, e) => e.Handled = OnPointer(e, PointerKind.Released);
        _surface.PointerWheelChanged += (_, e) => e.Handled = OnPointer(e, PointerKind.Wheel);
        _surface.PointerCaptureLost += (_, _) =>
        {
            if (IsConnected && !_held.IsRelative)
            {
                WithInput(input => input.ReleaseAll());
            }
        };
    }

    private enum PointerKind
    {
        Entered,
        Exited,
        Moved,
        Pressed,
        Released,
        Wheel,
    }

    // ---------------------------------------------------------------------
    // Keyboard
    // ---------------------------------------------------------------------

    private bool OnKeyEvent(KeyEventArgs e, bool isDown)
    {
        if (!IsConnected || e.PhysicalKey == PhysicalKey.None)
        {
            return false;
        }

        var name = e.PhysicalKey.ToString();
        return OnKey(KeyMap.ScancodeOf(name), name == "Pause", isDown);
    }

    /// <summary>Returns whether the key is used: the menus do not get the others.</summary>
    private bool OnKey(Scancode? scancode, bool isPause, bool isDown)
    {
        var hasModifiers = _link.Session is { } session && Keys.HasControlAndAlt(session.Input);
        if (isPause)
        {
            if (isDown && hasModifiers)
            {
                WithInput(input => input.ReleaseAll());
                SetFullScreen(!_isFullScreen.GetUntracked());
            }
            else if (isDown)
            {
                WithInput(input => input.Pause());
            }

            return true;
        }

        if (scancode is not { } key)
        {
            return false;
        }

        if (!isDown && _held.Swallowed == key)
        {
            _held.Swallowed = null;
            return true;
        }

        if (isDown && hasModifiers)
        {
            switch (Keys.CombinationOf(key, _state.Preferences.VmConnectReleaseKey))
            {
                case Combination.CtrlAltDelete:
                    _held.Swallowed = key;
                    WithInput(input => input.ReleaseAll());
                    PressCtrlAltDelete();
                    return true;
                case Combination.Release when _held.HasMouse:
                    _held.Swallowed = key;
                    WithInput(input => input.ReleaseAll());
                    ReleaseMouse();
                    return true;
            }
        }

        WithInput(input => input.Key(key, isDown));
        return true;
    }

    private bool OnKeystroke(Keystroke stroke)
    {
        var scancode = new Scancode(stroke.IsExtended, stroke.Scancode);
        if (Keys.Locks.Contains(scancode) && !stroke.IsPause)
        {
            // This computer has to know them too. They come back by the window.
            return false;
        }

        return OnKey(scancode, stroke.IsPause, stroke.IsDown);
    }

    /// <summary>Take or give back what the preferences and the focus ask for.</summary>
    private void UpdateCapture()
    {
        if (_isClosed)
        {
            return;
        }

        var hasFocus = _window.IsActive && _surface.IsFocused;
        var isUsed = hasFocus && IsConnected;
        if (!isUsed)
        {
            WithInput(input => input.ReleaseAll());
            ReleaseMouse();
        }

        var wantsKeyboard = _state.Preferences.KeyboardMode switch
        {
            KeyboardMode.Host => _held.HasMouse,
            KeyboardMode.Vm => true,
            _ => _isFullScreen.GetUntracked() || _held.HasMouse,
        };
        var hasHook = _held.Hook is not null;
        if (isUsed && wantsKeyboard && !hasHook)
        {
            _held.Hook = Platform.KeyboardHook.Create(stroke => !_isClosed && OnKeystroke(stroke));
        }
        else if (hasHook && !(isUsed && wantsKeyboard))
        {
            _held.Hook?.Dispose();
            _held.Hook = null;
        }

        _hasKeyboard.SetChanged(_held.Hook is not null);
        if (isUsed && Platform.LockKeys() is var (scroll, number, capitals))
        {
            WithInput(input => input.SetLocks(scroll, number, capitals));
        }
    }

    /// <summary>Give back all that the window holds, when it closes.</summary>
    private void ReleaseHeld()
    {
        WithInput(input => input.ReleaseAll());
        _held.ReleaseMouse();
        _held.Hook?.Dispose();
        _held.Hook = null;
    }

    // ---------------------------------------------------------------------
    // Mouse
    // ---------------------------------------------------------------------

    private void SetRelativeMouse(bool isRelative)
    {
        _held.IsRelative = isRelative;
        if (!isRelative)
        {
            ReleaseMouse();
        }
    }

    /// <summary>Without telling: the session is closing.</summary>
    private void ForgetMouse() => _held.ReleaseMouse();

    private void ReleaseMouse()
    {
        var hadMouse = _held.HasMouse;
        _held.ReleaseMouse();
        if (hadMouse)
        {
            _hasMouse.Set(false);
            _surface.Cursor = Cursor.Default;
            UpdateCapture();
        }
    }

    private void TakeMouse()
    {
        _held.HasMouse = true;
        _held.Trap = Platform.MouseTrap.Create();
        _hasMouse.Set(true);
        _surface.Cursor = new Cursor(StandardCursorType.None);
        UpdateCapture();
    }

    private static MouseButtonKind ButtonOf(PointerEventArgs e, PointerKind kind)
    {
        var button = kind switch
        {
            PointerKind.Pressed => (e as PointerPressedEventArgs)?.GetCurrentPoint(null).Properties.PointerUpdateKind,
            PointerKind.Released => (e as PointerReleasedEventArgs)?.GetCurrentPoint(null).Properties.PointerUpdateKind,
            _ => null,
        };
        return button switch
        {
            PointerUpdateKind.LeftButtonPressed or PointerUpdateKind.LeftButtonReleased => MouseButtonKind.Left,
            PointerUpdateKind.RightButtonPressed or PointerUpdateKind.RightButtonReleased => MouseButtonKind.Right,
            PointerUpdateKind.MiddleButtonPressed or PointerUpdateKind.MiddleButtonReleased => MouseButtonKind.Middle,
            PointerUpdateKind.XButton1Pressed or PointerUpdateKind.XButton1Released => MouseButtonKind.X1,
            PointerUpdateKind.XButton2Pressed or PointerUpdateKind.XButton2Released => MouseButtonKind.X2,
            _ => MouseButtonKind.None,
        };
    }

    private bool OnPointer(PointerEventArgs e, PointerKind kind)
    {
        var point = e.GetPosition(_surface);
        if (_isFullScreen.GetUntracked())
        {
            WatchBar(e.GetPosition(_window).Y);
        }

        if (!IsConnected)
        {
            return false;
        }

        if (kind == PointerKind.Pressed)
        {
            _surface.Focus();
        }

        var button = ButtonOf(e, kind);
        var (deltaX, deltaY) = e is PointerWheelEventArgs wheel ? (wheel.Delta.X, wheel.Delta.Y) : (0, 0);
        if (_held.IsRelative)
        {
            OnRelativePointer(kind, point.X, point.Y, button, deltaX, deltaY);
            return true;
        }

        var position = _geometry.ToGuest(_desktop, point.X, point.Y);
        switch (kind)
        {
            case PointerKind.Exited:
                PlacePointer(false);
                break;
            case PointerKind.Wheel:
                WithInput(input => input.Wheel(deltaY, deltaX));
                break;
            case PointerKind.Entered or PointerKind.Moved:
                MovePointer(position);
                WithInput(input => input.MoveTo(position.X, position.Y));
                break;
            case PointerKind.Pressed or PointerKind.Released:
                if (kind == PointerKind.Pressed)
                {
                    e.Pointer.Capture(_surface);
                }

                WithInput(input =>
                {
                    input.MoveTo(position.X, position.Y);
                    if (Keys.ButtonOf(button) is { } pressed)
                    {
                        input.Button(pressed, kind == PointerKind.Pressed);
                    }
                });
                break;
        }

        return true;
    }

    /// <summary>The first click gives the mouse to the guest, until the user takes it back with the keyboard.</summary>
    private void OnRelativePointer(PointerKind kind, double x, double y, MouseButtonKind button, double deltaX, double deltaY)
    {
        if (!_held.HasMouse)
        {
            if (kind == PointerKind.Pressed)
            {
                TakeMouse();
            }

            return;
        }

        switch (kind)
        {
            case PointerKind.Moved:
                var last = _held.Last;
                _held.Last = (x, y);
                var (moveX, moveY) = (_held.Trap, last) switch
                {
                    ({ } trap, _) => trap.Motion(),
                    (null, var (lastX, lastY)) => (Keys.Distance(lastX, x), Keys.Distance(lastY, y)),
                    _ => (0, 0),
                };
                static short Short(int value) => (short)Math.Clamp(value, -1000, 1000);
                WithInput(input => input.MoveBy(Short(moveX), Short(moveY)));
                break;
            case PointerKind.Wheel:
                WithInput(input => input.Wheel(deltaY, deltaX));
                break;
            case PointerKind.Pressed or PointerKind.Released:
                if (Keys.ButtonOf(button) is { } pressed)
                {
                    WithInput(input => input.RelativeButton(pressed, kind == PointerKind.Pressed));
                }

                break;
        }
    }
}
