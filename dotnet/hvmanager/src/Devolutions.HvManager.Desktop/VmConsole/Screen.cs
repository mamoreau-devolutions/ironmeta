using System.Runtime.InteropServices;
using Avalonia;
using Avalonia.Controls;
using Avalonia.Controls.Primitives;
using Avalonia.Input;
using Avalonia.Media;
using Avalonia.Media.Imaging;
using Avalonia.Platform;
using Devolutions.HvManager.Core;
using Devolutions.HvManager.Rdp;

namespace Devolutions.HvManager.Desktop.VmConsole;

/// <summary>Where the desktop is on the surface, in device-independent pixels.</summary>
/// <param name="Factor">The size of a pixel of the guest.</param>
internal readonly record struct Geometry(double Left, double Top, double Factor)
{
    /// <summary>In the middle of an area, in its natural size or as small as it takes to see all of it.</summary>
    public static Geometry Centered((ushort Width, ushort Height) desktop, (double Width, double Height) area, double natural)
    {
        var (width, height) = ((double)desktop.Width, (double)desktop.Height);
        var factor = Math.Min(natural, Math.Min(area.Width / width, area.Height / height));
        return new Geometry(Math.Max((area.Width - (width * factor)) / 2, 0), Math.Max((area.Height - (height * factor)) / 2, 0), factor);
    }

    /// <summary>The pixel of the guest at a point of the surface.</summary>
    public (ushort X, ushort Y) ToGuest((ushort Width, ushort Height) desktop, double x, double y)
    {
        var factor = Factor;
        ushort Pixel(double offset, ushort size) => Math.Min(Whole(offset / factor), (ushort)Math.Max(size - 1, 0));
        return (Pixel(x - Left, desktop.Width), Pixel(y - Top, desktop.Height));
    }

    public Rect Rectangle(double x, double y, ushort width, ushort height) =>
        new(Left + (x * Factor), Top + (y * Factor), width * Factor, height * Factor);

    public static ushort Whole(double value) => double.IsNaN(value) ? (ushort)0 : (ushort)Math.Clamp(value, 0, ushort.MaxValue);
}

/// <summary>Draws the desktop of the guest, and its pointer above it.</summary>
internal sealed class Surface : Control
{
    private static readonly IBrush Background = new SolidColorBrush(Color.FromRgb(0x14, 0x14, 0x18));

    private WriteableBitmap? _desktop;
    private Rect _desktopPlace;
    private BitmapInterpolationMode _interpolation = BitmapInterpolationMode.HighQuality;
    private WriteableBitmap? _pointer;
    private Rect _pointerPlace;
    private bool _isPointerShown;

    public Surface()
    {
        Focusable = true;
        ClipToBounds = true;
    }

    public PixelSize DesktopSize => _desktop?.PixelSize ?? default;

    public void SetDesktop(ushort width, ushort height)
    {
        _desktop?.Dispose();
        _desktop = width == 0 || height == 0
            ? null
            : new WriteableBitmap(new PixelSize(width, height), new Vector(96, 96), PixelFormat.Bgra8888, AlphaFormat.Opaque);
        InvalidateVisual();
    }

    /// <summary>Copy the pixels that changed.</summary>
    public void Write(Frame frame)
    {
        if (_desktop is null)
        {
            return;
        }

        using (var buffer = _desktop.Lock())
        {
            var (row, stride) = (frame.Width * 4, buffer.RowBytes);
            var (right, bottom) = (frame.X + frame.Width, frame.Y + frame.Height);
            if (right > buffer.Size.Width || bottom > buffer.Size.Height || frame.Pixels.Length < row * frame.Height)
            {
                return;
            }

            for (var line = 0; line < frame.Height; line++)
            {
                Marshal.Copy(frame.Pixels, line * row, buffer.Address + ((frame.Y + line) * stride) + (frame.X * 4), row);
            }
        }

        InvalidateVisual();
    }

    public void PlaceDesktop(Rect place, bool isExact)
    {
        _desktopPlace = place;
        _interpolation = isExact ? BitmapInterpolationMode.None : BitmapInterpolationMode.HighQuality;
        InvalidateVisual();
    }

    /// <summary>The colors are multiplied by their opacity already.</summary>
    public void SetPointer(ushort width, ushort height, byte[] pixels)
    {
        _pointer?.Dispose();
        _pointer = null;
        if (width > 0 && height > 0 && pixels.Length >= width * height * 4)
        {
            _pointer = new WriteableBitmap(new PixelSize(width, height), new Vector(96, 96), PixelFormat.Rgba8888, AlphaFormat.Premul);
            using var buffer = _pointer.Lock();
            for (var line = 0; line < height; line++)
            {
                Marshal.Copy(pixels, line * width * 4, buffer.Address + (line * buffer.RowBytes), width * 4);
            }
        }

        InvalidateVisual();
    }

    public void PlacePointer(Rect place, bool isShown)
    {
        _pointerPlace = place;
        _isPointerShown = isShown;
        InvalidateVisual();
    }

    public void Clear()
    {
        SetDesktop(0, 0);
        _pointer?.Dispose();
        _pointer = null;
        Cursor = Cursor.Default;
    }

    public override void Render(DrawingContext context)
    {
        context.FillRectangle(Background, new Rect(Bounds.Size));
        if (_desktop is { } desktop)
        {
            using (context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = _interpolation }))
            {
                context.DrawImage(desktop, new Rect(desktop.Size), _desktopPlace);
            }
        }

        if (_pointer is { } pointer && _isPointerShown)
        {
            using (context.PushRenderOptions(new RenderOptions { BitmapInterpolationMode = BitmapInterpolationMode.HighQuality }))
            {
                context.DrawImage(pointer, new Rect(pointer.Size), _pointerPlace);
            }
        }
    }

    protected override void OnDetachedFromVisualTree(VisualTreeAttachmentEventArgs e)
    {
        base.OnDetachedFromVisualTree(e);
        _desktop?.Dispose();
        _desktop = null;
        _pointer?.Dispose();
        _pointer = null;
    }
}

internal sealed partial class ConsoleWindow
{
    /// <summary>What the window leaves of the screen when the desktop is larger than it, in device-independent pixels.</summary>
    private const double ScreenMargin = 80;

    /// <summary>How long the window keeps its size before the guest gets it.</summary>
    private static readonly TimeSpan ResizePause = TimeSpan.FromMilliseconds(500);

    /// <summary>What an enhanced session can have.</summary>
    private const ushort Smallest = 200;

    private const ushort Largest = 8192;

    private readonly Surface _surface;
    private (ushort Width, ushort Height) _desktop = (800, 600);
    private Geometry _geometry = new(0, 0, 1);

    /// <summary>The size of the picture of the desktop.</summary>
    private (ushort Width, ushort Height) _drawn;

    /// <summary>The size and the hotspot of the pointer of the guest, when it has a picture.</summary>
    private ((ushort Width, ushort Height) Size, (ushort X, ushort Y) Hotspot)? _pointerShape;

    /// <summary>In pixels of the guest.</summary>
    private (ushort X, ushort Y) _position;

    /// <summary>Counts the changes of the size of the window, to wait for the last one.</summary>
    private ulong _resizes;

    private nint Handle => _window.TryGetPlatformHandle()?.Handle ?? 0;

    private double Scaling => Math.Max(_window.RenderScaling, 0.1);

    /// <summary>In percent.</summary>
    private uint Scale => Geometry.Whole(Math.Round(Scaling * 100));

    /// <summary>The size to ask an enhanced session for, from that of the surface in pixels.</summary>
    internal static (ushort Width, ushort Height) SessionSize(double width, double height, double scaling)
    {
        static ushort Limit(double size) => (ushort)Math.Clamp(Math.Round(size), Smallest, Largest);
        return ((ushort)(Limit(width * scaling) & ~1), Limit(height * scaling));
    }

    // ---------------------------------------------------------------------
    // Drawing
    // ---------------------------------------------------------------------

    private void Draw(Frame frame)
    {
        SetDesktop(frame.Desktop);
        if (_drawn != frame.Desktop)
        {
            _surface.SetDesktop(frame.Desktop.Width, frame.Desktop.Height);
            _drawn = frame.Desktop;
        }

        _surface.Write(frame);
    }

    /// <summary>Remove the picture, when the session ends for good.</summary>
    private void ClearScreen()
    {
        _surface.Clear();
        _drawn = (0, 0);
        _pointerShape = null;
    }

    private void SetDesktop((ushort Width, ushort Height) size)
    {
        if (size.Width == 0 || size.Height == 0 || _desktop == size)
        {
            return;
        }

        _desktop = size;
        Arrange();
        if (!_isEnhanced.GetUntracked())
        {
            FitWindow();
        }
    }

    private void SetPointer(PointerShape shape)
    {
        switch (shape)
        {
            case PointerShape.Bitmap bitmap:
                _surface.SetPointer(bitmap.Width, bitmap.Height, bitmap.Pixels);
                _pointerShape = ((bitmap.Width, bitmap.Height), bitmap.Hotspot);
                _surface.Cursor = new Cursor(StandardCursorType.None);
                break;
            case PointerShape.Hidden:
                _surface.SetPointer(0, 0, []);
                _pointerShape = null;
                _surface.Cursor = new Cursor(StandardCursorType.None);
                break;
            default:
                _surface.SetPointer(0, 0, []);
                _pointerShape = null;
                _surface.Cursor = _held.HasMouse ? new Cursor(StandardCursorType.None) : Cursor.Default;
                break;
        }

        PlacePointer(true);
    }

    private void MovePointer((ushort X, ushort Y) position)
    {
        _position = position;
        PlacePointer(true);
    }

    /// <summary>The pointer of the guest is drawn where that of this computer is, which is hidden.</summary>
    private void PlacePointer(bool isInside)
    {
        if (_pointerShape is not var (size, hotspot))
        {
            return;
        }

        var x = (double)_position.X - hotspot.X;
        var y = (double)_position.Y - hotspot.Y;
        _surface.PlacePointer(_geometry.Rectangle(x, y, size.Width, size.Height), isInside);
    }

    // ---------------------------------------------------------------------
    // Size
    // ---------------------------------------------------------------------

    /// <summary>Whether the window takes the size of the desktop, rather than the other way.</summary>
    private bool FollowsDesktop => !_isEnhanced.GetUntracked() && !_isFullScreen.GetUntracked();

    /// <summary>Put the desktop on the surface, after one of them changed.</summary>
    private void Arrange()
    {
        var desktop = _desktop;
        var scaling = Scaling;
        Geometry geometry;
        if (FollowsDesktop)
        {
            var factor = _zoom.GetUntracked() is { } percent ? percent / 100.0 / scaling : 1.0;
            _surface.Width = desktop.Width * factor;
            _surface.Height = desktop.Height * factor;
            geometry = new Geometry(0, 0, factor);
        }
        else
        {
            _surface.Width = double.NaN;
            _surface.Height = double.NaN;
            var bounds = _surface.Bounds.Size;
            geometry = Geometry.Centered(desktop, (Math.Max(bounds.Width, 1), Math.Max(bounds.Height, 1)), 1 / scaling);
        }

        _geometry = geometry;

        // Filtering would blur the pixels that need none.
        var isExact = Math.Abs((geometry.Factor * scaling) - 1) < 0.001;
        _surface.PlaceDesktop(geometry.Rectangle(0, 0, desktop.Width, desktop.Height), isExact);
        PlacePointer(true);
    }

    /// <summary>Give the window its size, when what it shows changes.</summary>
    private void FitWindow()
    {
        if (_isFullScreen.GetUntracked())
        {
            Arrange();
            return;
        }

        var window = _window;
        var bars = FollowsDesktop ? ScrollBarVisibility.Auto : ScrollBarVisibility.Disabled;
        _scroller.HorizontalScrollBarVisibility = bars;
        _scroller.VerticalScrollBarVisibility = bars;
        if (FollowsDesktop)
        {
            if (Platform.Screens(window).FirstOrDefault(screen => screen.HasWindow) is { HasWindow: true } screen)
            {
                var scaling = Scaling;
                window.MaxWidth = screen.Width / scaling;
                window.MaxHeight = Math.Max((screen.Height / scaling) - ScreenMargin, ScreenMargin);
            }

            window.WindowState = WindowState.Normal;
            Arrange();
            window.SizeToContent = SizeToContent.WidthAndHeight;
            window.CanResize = false;
            window.UpdateLayout();
            Platform.KeepOnScreen(window);
        }
        else
        {
            window.MaxWidth = double.PositiveInfinity;
            window.MaxHeight = double.PositiveInfinity;
            window.CanResize = true;
            Arrange();
        }
    }

    /// <summary>Make the window as large as an enhanced session wants it. The user can change that afterwards.</summary>
    private void OpenToSize((ushort Width, ushort Height) size)
    {
        if (_isFullScreen.GetUntracked())
        {
            return;
        }

        var scaling = Scaling;
        var window = _window;
        FitWindow();
        window.SizeToContent = SizeToContent.Manual;
        _surface.Width = double.NaN;
        _surface.Height = double.NaN;
        window.UpdateLayout();

        // The menu, the toolbar and the status bar.
        var bars = window.ClientSize.Height - _scroller.Bounds.Height;
        var (width, height) = ((double)size.Width / scaling, ((double)size.Height / scaling) + bars);
        if (Platform.Screens(window).FirstOrDefault(screen => screen.HasWindow) is { HasWindow: true } screen)
        {
            width = Math.Min(width, screen.Width / scaling);
            height = Math.Min(height, (screen.Height / scaling) - ScreenMargin);
        }

        window.Width = width;
        window.Height = Math.Max(height, ScreenMargin);
        window.UpdateLayout();
        Platform.KeepOnScreen(window);
        Arrange();
    }

    /// <summary>The surface has another size.</summary>
    private void SurfaceChanged()
    {
        if (FollowsDesktop)
        {
            return;
        }

        Arrange();
        AskForSize();
    }

    /// <summary>Ask the guest for a desktop as large as the surface, once the size stays.</summary>
    private void AskForSize()
    {
        var number = ++_resizes;
        if (!CanResizeSession)
        {
            return;
        }

        Avalonia.Threading.DispatcherTimer.RunOnce(
            () =>
            {
                if (_isClosed || _resizes != number || !CanResizeSession)
                {
                    return;
                }

                var bounds = _surface.Bounds.Size;
                var size = SessionSize(bounds.Width, bounds.Height, Scaling);
                if (size != _desktop)
                {
                    var scale = Scale;
                    WithInput(input => input.Resize(size.Width, size.Height, scale));
                }
            },
            ResizePause);
    }

    /// <summary>The desktop that an enhanced session starts with.</summary>
    private Rdp.Desktop FirstDesktop(SessionOptions options)
    {
        var screens = Platform.Screens(_window);
        var scale = Scale;
        if (options.FullScreen && options.AllMonitors && screens.Count > 1
            && Platform.Covering(screens) is var (_, _, width, height) && width <= ushort.MaxValue && height <= ushort.MaxValue)
        {
            return new Rdp.Desktop
            {
                Width = (ushort)width,
                Height = (ushort)height,
                Scale = scale,
                Monitors = [.. screens.Select(screen => new MonitorArea(screen.Left, screen.Top, screen.Width, screen.Height, screen.IsPrimary))],
            };
        }

        var here = screens.FirstOrDefault(screen => screen.HasWindow);
        var size = here.HasWindow && options.FullScreen ? (here.Width, here.Height) : (options.Width, options.Height);
        return new Rdp.Desktop { Width = size.Item1, Height = size.Item2, Scale = scale };
    }

    // ---------------------------------------------------------------------
    // Full screen
    // ---------------------------------------------------------------------

    private void SetFullScreen(bool isOn)
    {
        if (_isFullScreen.GetUntracked() == isOn)
        {
            return;
        }

        var window = _window;
        if (isOn)
        {
            RememberPosition();
            _isFullScreen.Set(true);
            window.SizeToContent = SizeToContent.Manual;
            window.MaxWidth = double.PositiveInfinity;
            window.MaxHeight = double.PositiveInfinity;
            window.CanResize = true;
            _scroller.HorizontalScrollBarVisibility = ScrollBarVisibility.Disabled;
            _scroller.VerticalScrollBarVisibility = ScrollBarVisibility.Disabled;
            var screens = Platform.Screens(window);
            var area = CoversAllScreens && screens.Count > 1 ? Platform.Covering(screens) : null;
            if (area is { } covered)
            {
                window.WindowState = WindowState.Normal;
                window.SystemDecorations = SystemDecorations.None;
                if (!Platform.Cover(window, covered))
                {
                    window.WindowState = WindowState.FullScreen;
                }
            }
            else
            {
                window.WindowState = WindowState.FullScreen;
            }

            ShowBar();
        }
        else
        {
            _isFullScreen.Set(false);
            window.WindowState = WindowState.Normal;
            window.SystemDecorations = SystemDecorations.Full;
            if (_state.Preferences.Console.Position is var (x, y))
            {
                window.Position = new PixelPoint(x, y);
            }

            if (_isEnhanced.GetUntracked())
            {
                OpenToSize(WindowSizeOfSession);
            }
            else
            {
                FitWindow();
            }
        }

        UpdateCapture();
        SurfaceChanged();
    }
}
