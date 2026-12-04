// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

//! The device's setup (spec 3): GET_DISPLAY_INFO, which gives the mode of
//! the screen (`choose`), then the three resources, each one RESOURCE_CREATE_2D and RESOURCE_ATTACH_BACKING
//! over its object, one command at a time, the next from the interrupt that
//! brings the answer to the one before. Resource 1 is the compositing
//! target over `fb`, 2 the pool over `pool`, 3 the cursor's picture over
//! `cursor`; the numbers are the ids of the sources `proto_gpu` names.

use crate::commands::{FORMAT_B8G8R8A8, FORMAT_B8G8R8X8};
use proto_gpu::{BUFFER_BYTES, CURSOR_SIZE, Mode};

/// One resource of the device: its id, format, size in points, and the
/// bytes of its backing, which its object holds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Resource {
    pub id: u32,
    pub format: u32,
    pub width: u32,
    pub height: u32,
    pub bytes: u32,
}

/// The resources in the order of the setup, which is the order of the
/// objects in init's table after `dma`: `fb`, `pool`, `cursor`; the first
/// two have the screen of `mode`.
pub const fn resources(mode: &Mode) -> [Resource; 3] {
    let bytes = mode.bytes() as u32;
    [
        Resource {
            id: 1,
            format: FORMAT_B8G8R8X8,
            width: mode.width,
            height: mode.height,
            bytes,
        },
        Resource {
            id: 2,
            format: FORMAT_B8G8R8X8,
            width: mode.width,
            height: mode.height,
            bytes,
        },
        Resource {
            id: 3,
            format: FORMAT_B8G8R8A8,
            width: CURSOR_SIZE,
            height: CURSOR_SIZE,
            bytes: CURSOR_SIZE * CURSOR_SIZE * 4,
        },
    ]
}

/// What the display information says about the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Chosen {
    /// The device's mode, within the bounds.
    Reported(Mode),
    /// The device tells no usable mode (no answer, a scanout that is off
    /// or empty): the default, for the reason given.
    Default(&'static str),
    /// The device's mode cannot be the screen (`Why`): the screen is the default mode all the
    /// same, as it is on a device that tells none. QEMU sizes its display from the scanout
    /// rectangle the driver sets, so 640 by 400 shows right on a device of another size.
    Fallback(Mode, Why),
    /// Not even the default mode fits the buffers (`capacity` bytes each): no screen.
    NoRoom(u64),
}

/// Why the device's mode is not the screen.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Why {
    /// The mode is outside the bounds of `Mode::check`, for the reason it gives.
    Bounds(&'static str),
    /// The mode is within the bounds and does not fit the buffers the image's table gave the
    /// driver (`capacity` bytes each).
    Buffers(u64),
}

impl Chosen {
    /// The mode the screen has, None when the service gives no screen.
    pub const fn mode(self) -> Option<Mode> {
        match self {
            Chosen::Reported(mode) => Some(mode),
            Chosen::Default(_) | Chosen::Fallback(..) => Some(Mode::DEFAULT),
            Chosen::NoRoom(_) => None,
        }
    }
}

/// The mode of the screen from the first scanout of GET_DISPLAY_INFO's
/// answer (`commands::first_mode`: width, height, enabled). QEMU fills it
/// from the device's `xres` and `yres`. `capacity` is the size of each of the buffers `fb` and
/// `pool` init gave the driver, in bytes. The device's mode is the screen when it is within the
/// bounds and the buffers hold it; otherwise the screen is the default mode, which is what the
/// images that ship always showed (a plain device has QEMU's own 1280 by 800), and only a
/// default mode that the buffers do not hold gives no screen.
pub const fn choose(info: Option<(u32, u32, bool)>, capacity: u64) -> Chosen {
    let chosen = match info {
        None => Chosen::Default("no display info"),
        Some((_, _, false)) => Chosen::Default("the device's display is disabled"),
        Some((0, _, _) | (_, 0, _)) => Chosen::Default("the device's display is empty"),
        Some((w, h, true)) => {
            let mode = Mode::new(w, h);
            match mode.check() {
                Ok(()) if mode.pages() * 4096 > capacity => {
                    Chosen::Fallback(mode, Why::Buffers(capacity))
                }
                Ok(()) => Chosen::Reported(mode),
                Err(why) => Chosen::Fallback(mode, Why::Bounds(why)),
            }
        }
    };
    if chosen.mode().is_some() && Mode::DEFAULT.pages() * 4096 > capacity {
        // Whatever the device said, the default does not fit: the buffers are too small.
        if let Chosen::Reported(_) = chosen {
            return chosen;
        }
        return Chosen::NoRoom(capacity);
    }
    chosen
}

/// The bytes of the cursor's object, four pages.
pub const CURSOR_BYTES: u32 = 4 * 4096;

const _: () = assert!(resources(&Mode::DEFAULT)[0].bytes <= BUFFER_BYTES);
const _: () = assert!(resources(&Mode::DEFAULT)[2].bytes == CURSOR_BYTES);

/// The resources of the setup.
pub const RESOURCE_COUNT: usize = 3;

/// Where the setup stands: the commands go in this order, each from the
/// answer to the one before. `Create` and `Attach` name the index of the
/// resource in RESOURCES.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Setup {
    Info,
    Create(usize),
    Attach(usize),
    Ready,
    /// A command of the setup failed, or could not be sent: no screen to
    /// give.
    Failed,
}

impl Setup {
    /// The state once the command of this one is back; `bad` when it
    /// failed. The info is for the log, so its failure does not stop the
    /// setup; a failed Create or Attach does, and so does any state past
    /// them.
    pub fn after(self, bad: bool) -> Setup {
        match self {
            Setup::Info => Setup::Create(0),
            Setup::Create(_) | Setup::Attach(_) if bad => Setup::Failed,
            Setup::Create(i) => Setup::Attach(i),
            Setup::Attach(i) if i + 1 < RESOURCE_COUNT => Setup::Create(i + 1),
            Setup::Attach(_) => Setup::Ready,
            Setup::Ready => Setup::Ready,
            Setup::Failed => Setup::Failed,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The buffers of a probe table of a large screen: 1 024 pages each.
    const LARGE: u64 = 1024 * 4096;

    #[test]
    fn the_setup_goes_through_info_and_six_steps_to_ready() {
        let mut state = Setup::Info;
        let mut seen = Vec::new();
        while state != Setup::Ready {
            seen.push(state);
            state = state.after(false);
        }
        assert_eq!(
            seen,
            [
                Setup::Info,
                Setup::Create(0),
                Setup::Attach(0),
                Setup::Create(1),
                Setup::Attach(1),
                Setup::Create(2),
                Setup::Attach(2),
            ]
        );
        // Ready stays ready.
        assert_eq!(Setup::Ready.after(false), Setup::Ready);
    }

    #[test]
    fn a_failed_create_or_attach_stops_the_setup_and_a_failed_info_does_not() {
        assert_eq!(Setup::Info.after(true), Setup::Create(0));
        for state in [
            Setup::Create(0),
            Setup::Attach(0),
            Setup::Create(1),
            Setup::Attach(1),
            Setup::Create(2),
            Setup::Attach(2),
        ] {
            assert_eq!(state.after(true), Setup::Failed, "{state:?}");
        }
        assert_eq!(Setup::Failed.after(false), Setup::Failed);
    }

    #[test]
    fn the_resources_are_the_sources_proto_gpu_names() {
        let mode = Mode::DEFAULT;
        let resources = resources(&mode);
        let ids: Vec<u32> = resources.iter().map(|r| r.id).collect();
        assert_eq!(ids, [1, 2, 3]);
        assert_eq!(
            [
                proto_gpu::SOURCE_TARGET,
                proto_gpu::SOURCE_POOL,
                proto_gpu::SOURCE_CURSOR
            ],
            [1, 2, 3]
        );
        // The cursor is the 64 by 64 picture QEMU takes, in B8G8R8A8.
        assert_eq!(
            (resources[2].width, resources[2].height, resources[2].format),
            (64, 64, 1)
        );
        for (resource, info) in resources.iter().zip(proto_gpu::SourceInfo::virtio(&mode)) {
            assert_eq!(resource.id, info.id);
            assert_eq!(resource.width * 4, info.stride);
            assert_eq!(resource.height, info.height);
        }
    }

    #[test]
    fn the_resources_have_the_screen_of_the_mode() {
        for (w, h) in [(640, 400), (1024, 768), (480, 480)] {
            let mode = Mode::new(w, h);
            let resources = resources(&mode);
            for resource in &resources[..2] {
                assert_eq!((resource.width, resource.height), (w, h));
                assert_eq!(u64::from(resource.bytes), u64::from(w) * u64::from(h) * 4);
                assert!(resource.bytes <= BUFFER_BYTES);
            }
            for (resource, info) in resources.iter().zip(proto_gpu::SourceInfo::virtio(&mode)) {
                assert_eq!(resource.width * 4, info.stride);
            }
        }
    }

    #[test]
    fn the_mode_is_the_devices_when_it_is_within_the_bounds() {
        assert_eq!(
            choose(Some((1024, 768, true)), LARGE),
            Chosen::Reported(Mode::new(1024, 768))
        );
        // QEMU's own default for the device's `xres` and `yres`.
        assert_eq!(
            choose(Some((1280, 800, true)), LARGE).mode(),
            Some(Mode::new(1280, 800))
        );
        assert_eq!(
            choose(Some((480, 480, true)), LARGE).mode(),
            Some(Mode::new(480, 480))
        );
        assert_eq!(
            choose(Some((640, 400, true)), LARGE).mode(),
            Some(Mode::DEFAULT)
        );
    }

    #[test]
    fn a_device_that_tells_no_mode_gets_the_default() {
        for info in [
            None,
            Some((640, 400, false)),
            Some((0, 0, true)),
            Some((0, 400, true)),
        ] {
            assert!(
                matches!(choose(info, LARGE), Chosen::Default(_)),
                "{info:?}"
            );
            assert_eq!(choose(info, LARGE).mode(), Some(Mode::DEFAULT));
        }
    }

    #[test]
    fn a_mode_over_the_bounds_falls_back_to_the_default_with_its_reason() {
        let c = choose(Some((1920, 1080, true)), LARGE);
        assert_eq!(
            c,
            Chosen::Fallback(
                Mode::new(1920, 1080),
                Why::Bounds("the width is over 1280 points")
            )
        );
        assert_eq!(c.mode(), Some(Mode::DEFAULT));
        assert_eq!(
            choose(Some((1280, 820, true)), LARGE).mode(),
            Some(Mode::DEFAULT)
        );
        assert_eq!(
            choose(Some((32, 400, true)), LARGE).mode(),
            Some(Mode::DEFAULT)
        );
    }

    #[test]
    fn a_mode_that_does_not_fit_the_buffers_of_the_image_falls_back_to_the_default() {
        // The images that ship have 256 pages for each buffer (1 MiB).
        let small = 256 * 4096;
        assert_eq!(
            choose(Some((640, 400, true)), small),
            Chosen::Reported(Mode::DEFAULT)
        );
        assert_eq!(
            choose(Some((480, 480, true)), small).mode(),
            Some(Mode::new(480, 480))
        );
        // 800 by 600 is 469 pages, 1024 by 768 768, QEMU's own 1280 by 800 1 000: the screen is
        // 640 by 400 on a shipped image, as it always was.
        for (w, h) in [(800, 600), (1024, 768), (1280, 800)] {
            let c = choose(Some((w, h, true)), small);
            assert_eq!(
                c,
                Chosen::Fallback(Mode::new(w, h), Why::Buffers(small)),
                "{w}x{h}"
            );
            assert_eq!(c.mode(), Some(Mode::DEFAULT));
            assert!(choose(Some((w, h, true)), LARGE).mode() == Some(Mode::new(w, h)));
        }
        // A mode over the bounds is a fallback for its bounds first.
        assert_eq!(
            choose(Some((1920, 1080, true)), small),
            Chosen::Fallback(
                Mode::new(1920, 1080),
                Why::Bounds("the width is over 1280 points")
            )
        );
    }

    #[test]
    fn only_buffers_that_do_not_hold_the_default_give_no_screen() {
        let tiny = 100 * 4096;
        assert_eq!(choose(None, tiny), Chosen::NoRoom(tiny));
        assert_eq!(choose(Some((1280, 800, true)), tiny), Chosen::NoRoom(tiny));
        assert_eq!(choose(Some((1920, 1080, true)), tiny), Chosen::NoRoom(tiny));
        assert_eq!(choose(None, tiny).mode(), None);
        // A mode the tiny buffers do hold is the screen.
        assert_eq!(
            choose(Some((100, 100, true)), tiny),
            Chosen::Reported(Mode::new(100, 100))
        );
    }
}
