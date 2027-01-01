//! How the desktop of the guest is drawn, and the size of the window around it.

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Duration;

use hvmanager_rdp::{Desktop, Frame, MonitorArea, PointerShape};
use rustolonia::pixel_surface::{Cursor, Interpolation, PixelFormat, Placement, SurfaceMetrics};
use rustolonia::{PixelPoint, Result, ScrollBarVisibility, SizeToContent, WindowDecorations, WindowState};

use super::{Console, platform};

const DESKTOP: usize = 0;
const POINTER: usize = 1;
/// What the window leaves of the screen when the desktop is larger than it, in device-independent pixels.
const SCREEN_MARGIN: f64 = 80.0;
/// How long the window keeps its size before the guest gets it.
const RESIZE_PAUSE: Duration = Duration::from_millis(500);
/// What an enhanced session can have.
const SMALLEST: u16 = 200;
const LARGEST: u16 = 8192;

/// Where the desktop is on the surface, in device-independent pixels.
#[derive(Debug, Clone, Copy, PartialEq)]
pub struct Geometry {
    pub left: f64,
    pub top: f64,
    /// The size of a pixel of the guest.
    pub factor: f64,
}

impl Geometry {
    /// In the middle of an area, in its natural size or as small as it takes to see all of it.
    fn centered(desktop: (u16, u16), area: (f64, f64), natural: f64) -> Self {
        let (width, height) = (f64::from(desktop.0), f64::from(desktop.1));
        let factor = natural.min(area.0 / width).min(area.1 / height);
        Self {
            left: ((area.0 - width * factor) / 2.0).max(0.0),
            top: ((area.1 - height * factor) / 2.0).max(0.0),
            factor,
        }
    }

    /// The pixel of the guest at a point of the surface.
    pub fn to_guest(self, desktop: (u16, u16), x: f64, y: f64) -> (u16, u16) {
        let pixel = |offset: f64, size: u16| whole(offset / self.factor).min(size.saturating_sub(1));
        (pixel(x - self.left, desktop.0), pixel(y - self.top, desktop.1))
    }

    fn rectangle(self, x: f64, y: f64, width: u16, height: u16) -> Placement {
        Placement::Rect {
            x: self.left + x * self.factor,
            y: self.top + y * self.factor,
            width: f64::from(width) * self.factor,
            height: f64::from(height) * self.factor,
        }
    }
}

#[expect(
    clippy::as_conversions,
    clippy::cast_possible_truncation,
    clippy::cast_sign_loss,
    reason = "the value is clamped to the range of the type"
)]
fn whole(value: f64) -> u16 {
    value.clamp(0.0, f64::from(u16::MAX)) as u16
}

/// A picture of the pointer that the guest has.
struct Pointer {
    size: (u16, u16),
    hotspot: (u16, u16),
}

/// What is drawn.
pub struct Screen {
    pub desktop: Cell<(u16, u16)>,
    pub geometry: Cell<Geometry>,
    /// The size of the picture of the desktop.
    drawn: Cell<(u16, u16)>,
    pointer: RefCell<Option<Pointer>>,
    /// In pixels of the guest.
    position: Cell<(u16, u16)>,
    /// Counts the changes of the size of the window, to wait for the last one.
    resizes: Cell<u64>,
}

impl Screen {
    pub const fn new() -> Self {
        Self {
            desktop: Cell::new((800, 600)),
            geometry: Cell::new(Geometry {
                left: 0.0,
                top: 0.0,
                factor: 1.0,
            }),
            drawn: Cell::new((0, 0)),
            pointer: RefCell::new(None),
            position: Cell::new((0, 0)),
            resizes: Cell::new(0),
        }
    }
}

/// The size to ask an enhanced session for, from that of the surface in pixels.
fn session_size(metrics: SurfaceMetrics) -> (u16, u16) {
    let (width, height) = metrics.physical_size();
    let limit = |size: u32| u16::try_from(size).unwrap_or(u16::MAX).clamp(SMALLEST, LARGEST);
    (limit(width) & !1, limit(height))
}

impl Console {
    fn scaling(&self) -> f64 {
        self.window.render_scaling().unwrap_or(1.0).max(0.1)
    }

    /// In percent.
    fn scale(&self) -> u32 {
        u32::from(whole((self.scaling() * 100.0).round()))
    }

    // ---------------------------------------------------------------------
    // Drawing
    // ---------------------------------------------------------------------

    pub(super) fn draw(self: &Rc<Self>, frame: &Frame) -> Result<()> {
        self.set_desktop(frame.desktop)?;
        if self.screen.drawn.get() != frame.desktop {
            let (width, height) = frame.desktop;
            self.surface
                .set_layer(DESKTOP, width.into(), height.into(), PixelFormat::Bgra8)?;
            self.screen.drawn.set(frame.desktop);
        }
        self.surface.write_layer(
            DESKTOP,
            frame.x.into(),
            frame.y.into(),
            frame.width.into(),
            frame.height.into(),
            &frame.pixels,
            usize::from(frame.width) * 4,
        )
    }

    /// Remove the picture, when the session ends for good.
    pub(super) fn clear_screen(&self) -> Result<()> {
        self.surface.set_layer(DESKTOP, 0, 0, PixelFormat::Bgra8)?;
        self.surface.set_layer(POINTER, 0, 0, PixelFormat::Rgba8)?;
        self.surface.set_cursor(Cursor::Arrow)?;
        self.screen.drawn.set((0, 0));
        self.screen.pointer.take();
        Ok(())
    }

    pub(super) fn set_desktop(self: &Rc<Self>, size: (u16, u16)) -> Result<()> {
        if size.0 == 0 || size.1 == 0 || self.screen.desktop.replace(size) == size {
            return Ok(());
        }
        self.arrange()?;
        if !self.is_enhanced.get_untracked() {
            self.fit_window()?;
        }
        Ok(())
    }

    pub(super) fn set_pointer(&self, shape: PointerShape) -> Result<()> {
        let (cursor, pointer) = match shape {
            PointerShape::Default => (Cursor::Arrow, None),
            PointerShape::Hidden => (Cursor::None, None),
            PointerShape::Bitmap {
                width,
                height,
                hotspot,
                mut pixels,
            } => {
                multiply_by_alpha(&mut pixels);
                self.surface
                    .set_layer_pixels(POINTER, width.into(), height.into(), PixelFormat::Rgba8, &pixels)?;
                let pointer = Pointer {
                    size: (width, height),
                    hotspot,
                };
                (Cursor::None, Some(pointer))
            }
        };
        if pointer.is_none() {
            self.surface.set_layer(POINTER, 0, 0, PixelFormat::Rgba8)?;
        }
        self.screen.pointer.replace(pointer);
        self.surface.set_cursor(cursor)?;
        self.place_pointer(true)
    }

    pub(super) fn move_pointer(&self, position: (u16, u16)) -> Result<()> {
        self.screen.position.set(position);
        self.place_pointer(true)
    }

    /// The pointer of the guest is drawn where that of this computer is, which is hidden.
    pub(super) fn place_pointer(&self, is_inside: bool) -> Result<()> {
        let pointer = self.screen.pointer.borrow();
        let Some(pointer) = pointer.as_ref() else {
            return Ok(());
        };
        let (x, y) = self.screen.position.get();
        let x = f64::from(x) - f64::from(pointer.hotspot.0);
        let y = f64::from(y) - f64::from(pointer.hotspot.1);
        let (width, height) = pointer.size;
        let placement = self.screen.geometry.get().rectangle(x, y, width, height);
        let opacity = if is_inside { 1.0 } else { 0.0 };
        self.surface
            .place_layer(POINTER, placement, Interpolation::High, opacity)
    }

    // ---------------------------------------------------------------------
    // Size
    // ---------------------------------------------------------------------

    /// Whether the window takes the size of the desktop, rather than the other way.
    fn follows_desktop(&self) -> bool {
        !self.is_enhanced.get_untracked() && !self.is_full_screen.get_untracked()
    }

    /// Put the desktop on the surface, after one of them changed.
    pub(super) fn arrange(&self) -> Result<()> {
        let desktop = self.screen.desktop.get();
        let scaling = self.scaling();
        let geometry = if self.follows_desktop() {
            let factor = match self.zoom.get_untracked() {
                Some(percent) => f64::from(percent) / 100.0 / scaling,
                None => 1.0,
            };
            self.surface
                .set_desired_size(f64::from(desktop.0) * factor, f64::from(desktop.1) * factor)?;
            Geometry {
                left: 0.0,
                top: 0.0,
                factor,
            }
        } else {
            self.surface.set_desired_size(0.0, 0.0)?;
            let metrics = self.surface.metrics()?;
            Geometry::centered(
                desktop,
                (metrics.width.max(1.0), metrics.height.max(1.0)),
                1.0 / scaling,
            )
        };
        self.screen.geometry.set(geometry);
        // Filtering would blur the pixels that need none.
        let is_exact = (geometry.factor * scaling - 1.0).abs() < 0.001;
        let interpolation = if is_exact {
            Interpolation::None
        } else {
            Interpolation::High
        };
        let placement = geometry.rectangle(0.0, 0.0, desktop.0, desktop.1);
        self.surface.place_layer(DESKTOP, placement, interpolation, 1.0)?;
        self.place_pointer(true)
    }

    /// Give the window its size, when what it shows changes.
    pub(super) fn fit_window(&self) -> Result<()> {
        if self.is_full_screen.get_untracked() {
            return self.arrange();
        }
        let window = &self.window;
        let bars = if self.follows_desktop() {
            ScrollBarVisibility::Auto
        } else {
            ScrollBarVisibility::Disabled
        };
        self.view.scroller.set_horizontal_scroll_bar_visibility(bars)?;
        self.view.scroller.set_vertical_scroll_bar_visibility(bars)?;
        if self.follows_desktop() {
            if let Some(screen) = platform::screens(self.handle()).iter().find(|screen| screen.has_window) {
                let scaling = self.scaling();
                window.set_max_width(f64::from(screen.width) / scaling)?;
                window.set_max_height((f64::from(screen.height) / scaling - SCREEN_MARGIN).max(SCREEN_MARGIN))?;
            }
            window.set_window_state(WindowState::Normal)?;
            self.arrange()?;
            window.set_size_to_content(SizeToContent::WIDTH_AND_HEIGHT)?;
            window.set_can_resize(false)?;
            window.set_can_maximize(false)?;
            window.update_layout()?;
            platform::keep_on_screen(self.handle());
            Ok(())
        } else {
            window.set_max_width(f64::INFINITY)?;
            window.set_max_height(f64::INFINITY)?;
            window.set_can_resize(true)?;
            window.set_can_maximize(true)?;
            self.arrange()
        }
    }

    /// Make the window as large as an enhanced session wants it. The user can change that afterwards.
    pub(super) fn open_to_size(&self, (width, height): (u16, u16)) -> Result<()> {
        if self.is_full_screen.get_untracked() {
            return Ok(());
        }
        let scaling = self.scaling();
        let window = &self.window;
        self.fit_window()?;
        window.set_size_to_content(SizeToContent::MANUAL)?;
        self.surface.set_desired_size(0.0, 0.0)?;
        window.update_layout()?;
        // The menu, the toolbar and the status bar.
        let bars = window.client_size()?.height - self.view.scroller.bounds()?.height;
        let (mut width, mut height) = (f64::from(width) / scaling, f64::from(height) / scaling + bars);
        if let Some(screen) = platform::screens(self.handle()).iter().find(|screen| screen.has_window) {
            width = width.min(f64::from(screen.width) / scaling);
            height = height.min(f64::from(screen.height) / scaling - SCREEN_MARGIN);
        }
        window.set_width(width)?;
        window.set_height(height.max(SCREEN_MARGIN))?;
        window.update_layout()?;
        platform::keep_on_screen(self.handle());
        self.arrange()
    }

    /// The surface has another size.
    pub(super) fn surface_changed(self: &Rc<Self>) -> Result<()> {
        if self.follows_desktop() {
            return Ok(());
        }
        self.arrange()?;
        self.ask_for_size();
        Ok(())
    }

    /// Ask the guest for a desktop as large as the surface, once the size stays.
    pub(super) fn ask_for_size(self: &Rc<Self>) {
        let number = self.screen.resizes.get() + 1;
        self.screen.resizes.set(number);
        if !self.can_resize_session() {
            return;
        }
        let this = Rc::downgrade(self);
        let scope = self.state.scope.clone();
        let _ = self.state.scope.spawn_local(async move {
            let _ = scope.delay_async(RESIZE_PAUSE).await;
            let Some(console) = this.upgrade() else { return Ok(()) };
            if console.screen.resizes.get() != number || !console.can_resize_session() {
                return Ok(());
            }
            let size = session_size(console.surface.metrics()?);
            if size != console.screen.desktop.get() {
                let scale = console.scale();
                console.with_input(|input| input.resize(size.0, size.1, scale));
            }
            Ok(())
        });
    }

    /// The desktop that an enhanced session starts with.
    pub(super) fn first_desktop(&self, options: &hvmanager_core::SessionOptions) -> Desktop {
        let screens = platform::screens(self.handle());
        let scale = self.scale();
        if options.full_screen
            && options.all_monitors
            && screens.len() > 1
            && let Some((_, _, width, height)) = platform::covering(&screens)
            && let (Ok(width), Ok(height)) = (u16::try_from(width), u16::try_from(height))
        {
            let monitor = |screen: &platform::Screen| MonitorArea {
                left: screen.left,
                top: screen.top,
                width: screen.width,
                height: screen.height,
                is_primary: screen.is_primary,
            };
            return Desktop {
                width,
                height,
                scale,
                monitors: screens.iter().map(monitor).collect(),
            };
        }
        let here = screens.iter().find(|screen| screen.has_window);
        let size = match here {
            Some(screen) if options.full_screen => (screen.width, screen.height),
            _ => (options.width, options.height),
        };
        Desktop {
            width: size.0,
            height: size.1,
            scale,
            monitors: Vec::new(),
        }
    }

    // ---------------------------------------------------------------------
    // Full screen
    // ---------------------------------------------------------------------

    pub(super) fn set_full_screen(self: &Rc<Self>, is_on: bool) -> Result<()> {
        if self.is_full_screen.get_untracked() == is_on {
            return Ok(());
        }
        let window = &self.window;
        if is_on {
            self.remember_position();
            self.is_full_screen.set(true);
            window.set_size_to_content(SizeToContent::MANUAL)?;
            window.set_max_width(f64::INFINITY)?;
            window.set_max_height(f64::INFINITY)?;
            window.set_can_resize(true)?;
            self.view
                .scroller
                .set_horizontal_scroll_bar_visibility(ScrollBarVisibility::Disabled)?;
            self.view
                .scroller
                .set_vertical_scroll_bar_visibility(ScrollBarVisibility::Disabled)?;
            let screens = platform::screens(self.handle());
            let area = if self.covers_all_screens() && screens.len() > 1 {
                platform::covering(&screens)
            } else {
                None
            };
            match area {
                Some(area) => {
                    window.set_window_state(WindowState::Normal)?;
                    window.set_window_decorations(WindowDecorations::None)?;
                    platform::cover(self.handle(), area);
                }
                None => window.set_window_state(WindowState::FullScreen)?,
            }
            self.show_bar();
        } else {
            self.is_full_screen.set(false);
            window.set_window_state(WindowState::Normal)?;
            window.set_window_decorations(WindowDecorations::Full)?;
            if let Some((x, y)) = self.state.preferences.borrow().console.position {
                window.set_position(PixelPoint::new(x, y))?;
            }
            if self.is_enhanced.get_untracked() {
                self.open_to_size(self.window_size_of_session())?;
            } else {
                self.fit_window()?;
            }
        }
        self.update_capture();
        self.surface_changed()
    }
}

/// The surface takes colors that are multiplied by their opacity.
fn multiply_by_alpha(pixels: &mut [u8]) {
    for pixel in pixels.as_chunks_mut::<4>().0 {
        let alpha = u16::from(pixel[3]);
        for color in &mut pixel[..3] {
            *color = u8::try_from(u16::from(*color) * alpha / 255).unwrap_or(u8::MAX);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_small_desktop_is_in_the_middle_and_a_large_one_shrinks() {
        let small = Geometry::centered((800, 600), (1000.0, 1000.0), 1.0);
        assert_eq!((small.left, small.top, small.factor), (100.0, 200.0, 1.0));
        let large = Geometry::centered((2000, 1000), (1000.0, 1000.0), 1.0);
        assert_eq!((large.left, large.top, large.factor), (0.0, 250.0, 0.5));
    }

    #[test]
    fn points_of_the_surface_are_pixels_of_the_guest() {
        let geometry = Geometry {
            left: 10.0,
            top: 0.0,
            factor: 0.5,
        };
        assert_eq!(geometry.to_guest((800, 600), 20.0, 5.0), (20, 10));
        assert_eq!(geometry.to_guest((800, 600), 0.0, 9999.0), (0, 599));
    }

    #[test]
    fn sessions_have_sizes_that_are_allowed() {
        let metrics = |width, height| SurfaceMetrics {
            width,
            height,
            scaling: 1.0,
        };
        assert_eq!(session_size(metrics(1367.0, 768.0)), (1366, 768));
        assert_eq!(session_size(metrics(10.0, 10.0)), (200, 200));
    }

    #[test]
    fn transparent_pixels_are_black() {
        let mut pixels = [200, 100, 50, 0, 200, 100, 50, 255, 255, 255, 255, 128];
        multiply_by_alpha(&mut pixels);
        assert_eq!(pixels, [0, 0, 0, 0, 200, 100, 50, 255, 128, 128, 128, 128]);
    }
}
