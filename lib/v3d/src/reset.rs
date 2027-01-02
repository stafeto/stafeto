// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The reset of a hung GPU (the design note, 6), in this order: the interrupts masked, the
//! requests to the memory bus stopped through the GMP and confirmed to have ended, the reset of
//! the SMS block, the reset of the whole block through the power manager (done by init for the
//! service), and the setup from the start. The caller then runs one job of the service as a
//! check ([`Engine::begin_clean`]).
//!
//! A reset in the middle of a bus transaction can hang the bus, so a step that is not confirmed
//! ends the sequence: the GPU counts as dead, the service ends, and init quiesces the device.

use crate::Bus;
use crate::regs::Block::{Core, Hub, Sms};
use crate::regs::{self, linux_only};
use crate::service::Init;
use crate::switch::{Engine, SetupError, Wait};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ResetError {
    /// The stop of the bus or the SMS reset was not confirmed.
    Stop(Wait),
    /// Init refused or failed the reset of the block.
    Device,
    Setup(SetupError),
}

pub fn reset<B: Bus + Init>(
    engine: &mut Engine<B>,
    wait_us: u32,
    step_us: u32,
) -> Result<(), ResetError> {
    engine.forget();
    sms_reset(engine.bus_mut(), wait_us, step_us)?;
    let bus = engine.bus_mut();
    bus.device_reset().map_err(|()| ResetError::Device)?;
    engine.setup().map_err(ResetError::Setup)?;
    engine.forget_dirt();
    Ok(())
}

/// The first half of a reset: the interrupts masked, the bus stopped and confirmed to be idle,
/// and the reset of the SMS block, which the driver does by itself. It is also done at every
/// change of program ([`crate::Driver::set_sms_reset_at_switch`]); a setup follows it.
pub(crate) fn sms_reset<B: Bus>(bus: &mut B, wait_us: u32, step_us: u32) -> Result<(), ResetError> {
    bus.write(Core, regs::CTL_INT_MSK_SET, !0);
    bus.write(Hub, linux_only::HUB_INT_MSK_SET, !0);
    bus.write(Hub, linux_only::GMP_CFG, linux_only::GMP_CFG_STOP);
    confirm(bus, wait_us, step_us, Wait::Bus, |b| {
        b.read(Hub, linux_only::GMP_STATUS) & (linux_only::GMP_IDLE_MASK | linux_only::GMP_OVERFLOW)
            == 0
    })?;
    confirm(bus, wait_us, step_us, Wait::Tfu, |b| {
        b.read(Hub, linux_only::TFU_STATUS) & linux_only::TFU_BUSY == 0
    })?;
    bus.write(Sms, regs::SMS_REE, regs::SMS_RESET);
    confirm(bus, wait_us, step_us, Wait::SmsReset, |b| {
        let state = b.read(Sms, regs::SMS_REE) & regs::SMS_STATE;
        state != regs::SMS_ISOLATING && state != regs::SMS_RESETTING
    })
}

fn confirm<B: Bus>(
    bus: &mut B,
    wait_us: u32,
    step_us: u32,
    what: Wait,
    mut done: impl FnMut(&mut B) -> bool,
) -> Result<(), ResetError> {
    let start = bus.now_us();
    while !done(bus) {
        if bus.now_us().saturating_sub(start) >= u64::from(wait_us) {
            return Err(ResetError::Stop(what));
        }
        bus.pause_us(step_us);
    }
    Ok(())
}
