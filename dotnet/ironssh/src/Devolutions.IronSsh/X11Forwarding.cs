using System.Diagnostics.CodeAnalysis;
using System.Globalization;
using System.Net;
using System.Net.Sockets;
using Devolutions.IronSsh.Connector;

namespace Devolutions.IronSsh;

/// <summary>Where the X server of this side listens, from a <c>DISPLAY</c> value.</summary>
/// <param name="Host">The host of the X server, without brackets.</param>
/// <param name="Port">6000 and the number of the display.</param>
/// <param name="SocketPath">The socket of a local display, tried first, except on Windows.</param>
/// <param name="Screen">The number of the screen.</param>
public sealed record X11Display(string Host, int Port, string? SocketPath, uint Screen)
{
    /// <summary>
    /// Parses <c>[host]:display[.screen]</c>. Without a host, the display is local: the Unix socket, or TCP to 127.0.0.1, where
    /// the X servers for Windows listen. An IPv6 host may be in brackets. One that starts with <c>/</c> is the path of the
    /// socket itself, as on macOS with XQuartz.
    /// </summary>
    public static bool TryParse(string text, [NotNullWhen(true)] out X11Display? display)
    {
        display = null;
        var colon = text.LastIndexOf(':');
        if (colon < 0)
        {
            return false;
        }

        var (host, rest) = (text[..colon], text[(colon + 1)..]);
        var dot = rest.IndexOf('.', StringComparison.Ordinal);
        uint screen = 0;
        if ((dot >= 0 && !uint.TryParse(rest.AsSpan(dot + 1), NumberStyles.None, CultureInfo.InvariantCulture, out screen))
            || !ushort.TryParse(
                dot < 0 ? rest : rest.AsSpan(0, dot), NumberStyles.None, CultureInfo.InvariantCulture, out var number)
            || number > ushort.MaxValue - 6000)
        {
            return false;
        }

        var port = 6000 + number;
        display = host switch
        {
            "" or "unix" => new X11Display("127.0.0.1", port, $"/tmp/.X11-unix/X{number}", screen),
            ['/', ..] => new X11Display("127.0.0.1", port, dot < 0 ? text : text[..(colon + 1 + dot)], screen),
            ['[', .. var address, ']'] => new X11Display(address, port, null, screen),
            _ => new X11Display(host, port, null, screen),
        };
        return true;
    }

    internal async ValueTask<Stream> ConnectAsync(CancellationToken cancellationToken)
    {
        if (SocketPath is not null && !OperatingSystem.IsWindows())
        {
            try
            {
                return await LocalSocket.ConnectAsync(new UnixDomainSocketEndPoint(SocketPath), cancellationToken)
                    .ConfigureAwait(false);
            }
            catch (Exception e) when (e is SocketException or ArgumentException)
            {
            }
        }

        return await LocalSocket.ConnectAsync(new DnsEndPoint(Host, Port), cancellationToken).ConfigureAwait(false);
    }
}

/// <summary>The forwarding of an X display, for <see cref="SshChannel.RequestX11ForwardingAsync"/>.</summary>
/// <param name="Cookie">
/// The cookie that the server gets. It is made up: only a client that shows it reaches the X server, with the real one in its
/// place.
/// </param>
/// <param name="Screen">The number of the screen.</param>
public sealed record X11Forwarding(X11Cookie Cookie, uint Screen)
{
    /// <summary>Checks the cookie that an X client sends first, and joins it to the X server.</summary>
    internal async Task JoinAsync(SshChannel channel, X11Display display, X11Cookie? realCookie)
    {
        var input = new List<byte>();
        var buffer = new byte[4096];
        byte[]? setup;
        int consumed;
        do
        {
            var count = await channel.StandardOutput.ReadAsync(buffer).ConfigureAwait(false);
            if (count == 0)
            {
                return;
            }

            input.AddRange(buffer.AsSpan(0, count));
        }
        while (!X11Cookie.TryRewriteSetup(input.ToArray(), Cookie, realCookie, out setup, out consumed));

        var server = await display.ConnectAsync(CancellationToken.None).ConfigureAwait(false);
        try
        {
            await server.WriteAsync(setup).ConfigureAwait(false);
            await server.WriteAsync(input.ToArray().AsMemory(consumed)).ConfigureAwait(false);
        }
        catch
        {
            await server.DisposeAsync().ConfigureAwait(false);
            throw;
        }

        await Relay.JoinAsync(channel, server).ConfigureAwait(false);
    }
}
