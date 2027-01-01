using Devolutions.IronRdp;

namespace Devolutions.HvManager.Rdp;

/// <summary>The scan code (set 1) of a key; an extended one has the prefix <c>0xE0</c>.</summary>
public readonly record struct Scancode(bool IsExtended, byte Code)
{
    /// <summary>As the engine takes it: <c>0xE0xx</c> for an extended key.</summary>
    public ushort Value => (ushort)(IsExtended ? 0xE000 | Code : Code);

    public static Scancode FromUInt16(ushort value) => new((value & 0xFF00) == 0xE000, (byte)value);
}

public enum MouseButton
{
    Left,
    Middle,
    Right,
    X1,
    X2,
}

/// <summary>
/// What the user types and points at, sent to the session: its keyboard and mouse. It knows what is pressed. It can be
/// used from any thread; once the session is disposed, it does nothing.
/// </summary>
public sealed class Input
{
    private readonly Lock _gate = new();
    private RdpClientSession? _session;

    internal Input(RdpClientSession session) => _session = session;

    public void MoveTo(ushort x, ushort y) => Send(session => session.MouseMove(x, y));

    /// <summary>Move by a distance, for a guest that only knows a mouse without position.</summary>
    public void MoveBy(short x, short y)
    {
        if ((x, y) != (0, 0))
        {
            Send(session => session.MouseMoveRelative(x, y));
        }
    }

    public void Button(MouseButton button, bool isPressed) => Send(session => session.MouseButton(TypeOf(button), isPressed));

    /// <summary>As <see cref="Button"/>, of a mouse without position.</summary>
    public void RelativeButton(MouseButton button, bool isPressed) =>
        Send(session => session.MouseButtonRelative(TypeOf(button), isPressed));

    /// <summary>Turn the wheels by notches. Touchpads turn them by parts of one, which add up.</summary>
    public void Wheel(double vertical, double horizontal) => Send(session => session.MouseWheel(vertical, horizontal));

    public void Key(Scancode scancode, bool isPressed) => Send(session => session.Key(scancode.Value, isPressed));

    /// <summary>The Pause key, which has no release of its own.</summary>
    public void Pause() => Send(session => session.PauseKey());

    public bool IsPressed(Scancode scancode)
    {
        lock (_gate)
        {
            return _session?.IsKeyPressed(scancode.Value) ?? false;
        }
    }

    /// <summary>Release all keys and buttons, when the session loses the focus.</summary>
    public void ReleaseAll() => Send(session => session.ReleaseAll());

    /// <summary>Tell which lock keys are on.</summary>
    public void SetLocks(bool scroll, bool number, bool capitals) => Send(session => session.SetLockKeys(scroll, number, capitals));

    /// <summary>Only for an enhanced session: a basic one would connect again.</summary>
    public void Resize(ushort width, ushort height, uint scaleFactor) => Send(session => session.Resize(width, height, scaleFactor));

    /// <summary>The session is going away: nothing is sent anymore.</summary>
    internal void Detach()
    {
        lock (_gate)
        {
            _session = null;
        }
    }

    /// <summary>After the session ended, the input goes nowhere, which its events tell.</summary>
    private void Send(Action<RdpClientSession> send)
    {
        lock (_gate)
        {
            if (_session is not null)
            {
                send(_session);
            }
        }
    }

    private static MouseButtonType TypeOf(MouseButton button) => button switch
    {
        MouseButton.Left => MouseButtonType.Left,
        MouseButton.Middle => MouseButtonType.Middle,
        MouseButton.Right => MouseButtonType.Right,
        MouseButton.X1 => MouseButtonType.X1,
        MouseButton.X2 => MouseButtonType.X2,
        _ => throw new ArgumentOutOfRangeException(nameof(button), button, null),
    };
}
