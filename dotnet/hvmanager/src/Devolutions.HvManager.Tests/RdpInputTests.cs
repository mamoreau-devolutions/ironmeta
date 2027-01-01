using Devolutions.HvManager.Core;
using Devolutions.HvManager.Rdp;
using Xunit;

namespace Devolutions.HvManager.Tests;

/// <summary>The input of a session that is not started: the engine keeps what is pressed, and sends it once it is.</summary>
public sealed class RdpInputTests
{
    private static readonly Scancode Control = new(false, 0x1D);

    private static Session NewSession() => Session.Create(new SessionRequest
    {
        Server = ServerConnectionConfig.Remote("host.example.com", "admin", "secret"),
        VmId = "8d4b1f4e-0000-4000-8000-000000000001",
        Mode = new Mode.Basic(),
    });

    [Fact]
    public void WhatIsPressedIsReleasedWhenTheFocusIsLost()
    {
        using var session = NewSession();
        session.Input.Key(Control, true);
        session.Input.Button(MouseButton.Left, true);
        Assert.True(session.Input.IsPressed(Control));
        session.Input.ReleaseAll();
        Assert.False(session.Input.IsPressed(Control));
    }

    [Fact]
    public void AClosedSessionTakesNoInput()
    {
        var session = NewSession();
        var input = session.Input;
        session.Dispose();
        input.Key(Control, true);
        input.MoveBy(3, -2);
        input.Wheel(0.5, 0);
        Assert.False(input.IsPressed(Control));
        Assert.True(session.Events.Completion.IsCompleted);
    }
}
