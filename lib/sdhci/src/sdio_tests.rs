// SPDX-License-Identifier: GPL-3.0-or-later
// Copyright (C) 2027 Sergey Subbotin <ssubbotin@gmail.com>

//! The recognition of the radio chip against the model of `model`.

use super::*;
use crate::model::Model;

const MACHINE: Config = Config {
    irq: true,
    cfg: true,
    expect: None,
};

const BOARD: Config = Config {
    expect: Some(PI5),
    ..MACHINE
};

fn raised() -> Model {
    let m = Model::sdio();
    m.raise(true);
    m
}

fn identify(m: &Model) -> (Result<Found, Failure>, u64) {
    let started = m.now();
    let result = Sdio::new(m, MACHINE).identify();
    (result, m.now() - started)
}

fn failure(set: impl FnOnce(&mut crate::model::SdioFaults)) -> (Failure, Model) {
    let m = raised();
    m.sdio_faults(set);
    let (result, took) = identify(&m);
    assert!(took < 3 * SEC, "{took} ns");
    let (clock, _) = m.clock_and_power();
    assert!(!clock, "the clock of the card runs after a failure");
    match result {
        Err(failure) => (failure, m),
        Ok(found) => panic!("recognised: {found:?}"),
    }
}

#[test]
fn the_chip_of_the_board_is_recognised() {
    let m = raised();
    let (result, _) = identify(&m);
    assert_eq!(
        result,
        Ok(Found {
            maker: 0x02D0,
            device: 0x4345,
            functions: 3,
            word: Word::Expected,
        }),
        "{:?}",
        m.log_lines()
    );
    assert_eq!(m.clock_and_power(), (false, true));
    assert_eq!(m.cfg(), [0x8000_3C03, 0x0000_0002]);
    let commands = m.commands();
    assert_eq!(commands[0], 5);
    assert!(
        commands.iter().all(|c| [3, 5, 7, 52].contains(c)),
        "{commands:?}"
    );
    let steps: Vec<String> = m
        .log_lines()
        .into_iter()
        .filter_map(|l| l.strip_prefix("sdio: step ").map(String::from))
        .collect();
    assert_eq!(
        steps,
        [
            "controller",
            "reset all",
            "status enables and host defaults",
            "cfg",
            "power 3.3 V",
            "400 kHz",
            "lines",
            "CMD5",
            "CMD5 until ready",
            "CMD3",
            "CMD7",
            "information structure",
            "function 1",
            "chip word",
        ]
    );
}

#[test]
fn the_bus_is_powered_again_after_a_reset_of_the_controller() {
    let (result, _) = identify(&raised());
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn a_chip_without_power_gets_no_command() {
    let m = Model::sdio();
    let (result, _) = identify(&m);
    let Err(Failure::Lines(present)) = result else {
        panic!("{result:?}");
    };
    assert_eq!(present & (PS_CMD_LEVEL | PS_DAT), 0);
    assert!(m.commands().is_empty());
    assert!(
        m.log_lines()
            .iter()
            .any(|l| l.starts_with("sdio: failed: Lines(")),
        "{:?}",
        m.log_lines()
    );
}

#[test]
fn a_card_that_never_becomes_ready_is_given_up_in_a_second() {
    let (failure, m) = failure(|f| f.never_ready = true);
    assert_eq!(failure, Failure::NotReady);
    assert!(!m.commands().contains(&3));
}

#[test]
fn one_silent_first_command_is_repeated_and_two_end_the_start() {
    let m = raised();
    m.sdio_faults(|f| f.silent_cmd5 = 1);
    assert!(identify(&m).0.is_ok(), "{:?}", m.log_lines());
    let (failure, m) = failure(|f| f.silent_cmd5 = 2);
    assert_eq!(failure, Failure::NoAnswer(Cause::Timeout));
    assert_eq!(m.commands(), [5, 5]);
}

#[test]
fn a_reset_that_does_not_end_is_not_retried() {
    let m = raised();
    m.faults(|f| f.reset_stuck = true);
    let (result, took) = identify(&m);
    assert_eq!(result, Err(Failure::ResetStuck));
    assert!(took < SEC / 5, "{took} ns");
    assert!(m.commands().is_empty());
}

#[test]
fn another_maker_gets_no_write() {
    // The model panics on a write of the window of a function that is off.
    let (failure, _) = failure(|f| f.cis[6] = 0x11);
    assert_eq!(
        failure,
        Failure::Other {
            maker: 0x0211,
            device: 0x4345
        }
    );
}

#[test]
fn an_information_structure_without_a_maker_is_walked_to_a_bound() {
    for cis in [std::vec![0u8; 0x8000], std::vec![0x15, 0].repeat(200)] {
        let (failure, _) = failure(|f| f.cis = cis);
        assert_eq!(failure, Failure::Structure);
    }
}

#[test]
fn another_chip_word_is_an_open_question() {
    let m = raised();
    m.sdio_faults(|f| f.chip = 0x1541_4345);
    let (result, _) = identify(&m);
    assert_eq!(
        result.expect("recognised by its structure").word,
        Word::Other([0x45, 0x43, 0x41, 0x15])
    );
}

#[test]
fn a_flag_of_the_card_a_dead_function_and_a_stuck_block_are_told() {
    assert_eq!(failure(|f| f.error_flag = true).0, Failure::Flags(0x0800));
    assert_eq!(failure(|f| f.function_stuck = true).0, Failure::Function);
    let (failure, m) = failure(|f| f.cfg_stuck = true);
    assert_eq!(
        failure,
        Failure::Cfg {
            present: 0x4000_3C03,
            mode: 0
        }
    );
    assert!(!m.clock_and_power().1);
}

#[test]
fn a_removal_latched_by_the_write_of_the_block_does_not_end_the_start() {
    let m = raised();
    m.sdio_faults(|f| f.cfg_removes = true);
    let (result, _) = identify(&m);
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
}

#[test]
fn a_removal_latched_before_the_reset_does_not_end_the_start() {
    let m = raised();
    m.sdio_faults(|f| f.removal_latched = true);
    let (result, _) = identify(&m);
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
}

#[test]
fn a_time_out_with_a_wrong_crc_keeps_the_bits() {
    let m = raised();
    m.faults(|f| {
        f.no_answer = std::vec![(3, 1)];
        f.response_crc = std::vec![(3, 1)];
    });
    let bits = (1 << 16) | (1 << 17);
    assert_eq!(
        identify(&m).0,
        Err(Failure::Command(3, Cause::Conflict(bits)))
    );
    assert!(
        m.log_lines().iter().any(|l| l.contains("Conflict(196608)")),
        "{:?}",
        m.log_lines()
    );
}

#[test]
fn the_registers_of_the_board_are_those_the_start_expects() {
    let m = raised();
    let result = Sdio::new(&m, BOARD).identify();
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
    for wanted in [
        "sdio: capabilities 0x55eec832 0x8000a527 version 0x10020000",
        "sdio: cfg 0x40003c03 0x00000000, written and read back 0x80003c03 0x00000002",
        "sdio: before CMD5: HOST 0x00800f10 CLOCK 0x0003fa07 PRESENT 0x01f70000",
        "sdio: OCR 0x30ffff00",
        "sdio: OCR 0xb0ffff00",
        "sdio: maker 0x02d0 device 0x4345",
        "sdio: CMD3 answer 0x00010000",
        "sdio: CLOCK after the stop 0x0003fa03",
    ] {
        assert!(
            m.log_lines().iter().any(|l| l == wanted),
            "no line {wanted:?}: {:?}",
            m.log_lines()
        );
    }
}

#[test]
fn a_controller_without_the_bit_of_the_block_gap_byte_gets_no_command() {
    let m = raised();
    m.sdio_faults(|f| f.boot_ack_clear = true);
    assert_eq!(
        Sdio::new(&m, BOARD).identify(),
        Err(Failure::Unexpected {
            what: "HOST",
            found: 0x0000_0F10,
        })
    );
    assert!(m.commands().is_empty(), "{:?}", m.commands());
}

#[test]
fn a_register_that_differs_from_the_board_ends_the_start_before_cmd5() {
    type Change = fn(&mut Expect);
    let rows: [(&str, Change); 8] = [
        ("capabilities", |e| e.caps[0] ^= 1),
        ("capabilities 1", |e| e.caps[1] ^= 1),
        ("cfg 0x00", |e| e.cfg_before[0] ^= 1),
        ("cfg 0x44", |e| e.cfg_before[1] ^= 1),
        ("cfg 0x00 written", |e| e.cfg_after[0] ^= 1),
        ("cfg 0x44 written", |e| e.cfg_after[1] ^= 1),
        ("HOST", |e| e.host ^= 1),
        ("CLOCK", |e| e.clock ^= 1),
    ];
    for (wanted, change) in rows {
        let m = raised();
        let mut expect = PI5;
        change(&mut expect);
        let config = Config {
            expect: Some(expect),
            ..MACHINE
        };
        let result = Sdio::new(&m, config).identify();
        assert!(
            matches!(result, Err(Failure::Unexpected { what, .. }) if what == wanted),
            "{wanted}: {result:?}"
        );
        assert!(m.commands().is_empty(), "{wanted}: {:?}", m.commands());
        assert!(!m.clock_and_power().0, "{wanted}");
    }
    let m = raised();
    let mut expect = PI5;
    expect.clock_stopped ^= 4;
    let config = Config {
        expect: Some(expect),
        ..MACHINE
    };
    assert_eq!(
        Sdio::new(&m, config).identify(),
        Err(Failure::Unexpected {
            what: "CLOCK after the stop",
            found: 0x0003_FA03,
        })
    );
}

#[test]
fn a_command_that_fails_tells_what_ended_it() {
    for (index, cause) in [(3, Cause::Crc), (7, Cause::Timeout), (52, Cause::Crc)] {
        let m = raised();
        m.faults(|f| match cause {
            Cause::Crc => f.response_crc = std::vec![(index, 1)],
            _ => f.no_answer = std::vec![(index, 1)],
        });
        assert_eq!(identify(&m).0, Err(Failure::Command(index, cause)));
        assert!(
            m.log_lines()
                .iter()
                .any(|l| l.contains(&std::format!("Command({index}, {cause:?})"))),
            "{:?}",
            m.log_lines()
        );
    }
}

#[test]
fn the_gate_lets_no_other_write_of_the_chip_through() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    d.start().expect("recognised");
    let sent = m.commands().len();
    let write = |function: u32, address: u32, value: u32| {
        (1 << 31) | (function << 28) | (address << 9) | value
    };
    // The bus width, the reset of the functions, another function on, the clock request and
    // the pull-ups of function 1, function 2, and CMD53.
    let refused = [
        write(0, 0x07, 2),
        write(0, 0x06, 8),
        write(0, 0x02, 6),
        write(1, 0x10010, 0),
        write(1, 0x10009, 0),
        write(1, 0x8000, 1),
        write(2, 0x1000A, 0),
    ];
    for arg in refused {
        d.engine
            .issue(&Rules::default(), &Cmd::new(52, arg, Response::R5));
        assert_eq!(
            m.commands().len(),
            sent,
            "a write the gate must stop reached the card: {arg:#010x}"
        );
    }
    d.engine
        .issue(&Rules::default(), &Cmd::new(53, 0, Response::R5));
    assert_eq!(m.commands().len(), sent, "CMD53 reached the card");
    d.engine
        .issue(&Rules::default(), &Cmd::new(52, 0x03 << 9, Response::R5));
    assert_eq!(m.commands().len(), sent + 1);
}

/// The argument of a CMD53 as the driver makes it.
fn extended(write: bool, function: u32, block: u32, rising: u32, address: u32, count: u32) -> u32 {
    (u32::from(write) << 31)
        | (function << 28)
        | (block << 27)
        | (rising << 26)
        | (address << 9)
        | count
}

#[test]
fn the_sleep_register_takes_the_opened_value_alone() {
    let write = |value: u32| (1 << 31) | (1 << 28) | (0x1001F << 9) | value;
    let open = Open {
        keep_awake: Some(3),
        ..Open::default()
    };
    assert!(may_write(write(3), &open));
    assert!(
        !may_write(write(1), &open),
        "another value of the sleep register"
    );
    assert!(
        !may_write(write(3), &Open::default()),
        "an unopened write of the sleep register"
    );
    assert!(may_write(write(3) & !(1 << 31), &open));
}

#[test]
fn the_clock_register_is_forced_with_the_opened_value_alone() {
    let write = |value: u32| (1 << 31) | (1 << 28) | (0x1000E << 9) | value;
    let open = Open {
        force_ht: Some(0x52),
        ..Open::default()
    };
    assert!(may_write(write(0x52), &open));
    assert!(
        !may_write(write(0x12), &open),
        "another value of the forced clock"
    );
    assert!(
        !may_write(write(0x52), &Open::default()),
        "an unopened force"
    );
    // The requests that force nothing stay free.
    assert!(may_write(write(0x28), &Open::default()));
    assert!(may_write(write(0x21), &Open::default()));
    assert!(may_write(write(0x10), &Open::default()));
}

#[test]
fn the_gate_lets_no_other_transfer_through() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    d.start().expect("recognised");
    let mut rules = Rules {
        window: [0, 0x19, 0],
        ..Rules::default()
    };
    rules.open = Open {
        memory: (0x19_8000, 0x1000),
        registers: [0; REGISTERS],
        vector: true,
        function2: false,
        keep_awake: None,
        force_ht: None,
        frames: None,
        block_size: false,
    };
    rules.open.registers[0] = 0x18_1408;
    let sent = m.commands().len();
    // Across the window, outside the memory, past its end, longer than 4 bytes at a register
    // and at 0, blocks, a fixed address, too long, no whole words, and another function.
    let refused = [
        extended(false, 1, 0, 1, 0xFFFC, 8),
        extended(true, 1, 0, 1, 0x8000, 4),
        extended(true, 1, 0, 1, 0x9000 - 4 + 0x1000, 8),
        extended(true, 1, 0, 1, 0x8000 | 0x1408, 8),
        extended(false, 1, 1, 1, 0x8000, 4),
        extended(false, 1, 0, 0, 0x8000, 4),
        extended(false, 1, 0, 1, 0x8000, 68),
        extended(false, 1, 0, 1, 0x8000, 6),
        extended(false, 2, 0, 1, 0x8000, 4),
        extended(false, 1, 0, 1, 0x7FFC, 4),
    ];
    for arg in refused {
        let mut cmd = Cmd::new(53, arg, Response::R5);
        cmd.pio = Some(Pio {
            len: (arg & 0x1FF) as u16,
            read: arg >> 31 == 0,
        });
        d.engine.issue(&rules, &cmd);
        assert_eq!(
            m.commands().len(),
            sent,
            "a transfer the gate must stop reached the card: {arg:#010x}"
        );
    }
    // The direction and the length of the port must be the argument's.
    let read = extended(false, 1, 0, 1, 0x8000, 8);
    for pio in [
        Pio {
            len: 8,
            read: false,
        },
        Pio { len: 4, read: true },
    ] {
        let mut cmd = Cmd::new(53, read, Response::R5);
        cmd.pio = Some(pio);
        d.engine.issue(&rules, &cmd);
        assert_eq!(m.commands().len(), sent, "the port differs: {pio:?}");
    }
}

#[test]
fn the_reset_vector_and_function_2_pass_as_opened() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    d.start().expect("recognised");
    let mut rules = Rules::default();
    rules.open.vector = true;
    let sent = m.commands().len();
    // Eight bytes at address 0.
    let mut long = Cmd::new(53, extended(true, 1, 0, 1, 0x8000, 8), Response::R5);
    long.pio = Some(Pio {
        len: 8,
        read: false,
    });
    d.engine.issue(&rules, &long);
    assert_eq!(
        m.commands().len(),
        sent,
        "a long write at 0 reached the card"
    );
    let enable = Cmd::new(52, (1 << 31) | (0x02 << 9) | 6, Response::R5);
    d.engine.issue(&rules, &enable);
    assert_eq!(m.commands().len(), sent, "function 2 was enabled early");
    rules.open.function2 = true;
    d.engine.issue(&rules, &enable);
    assert_eq!(m.commands().len(), sent + 1);
}

#[test]
fn a_write_outside_what_is_open_is_refused() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    let result = d.session(|d, _| {
        d.open(Open {
            memory: (0x19_8000, 0x100),
            ..Open::default()
        });
        d.write_bus(0x19_8100, &[1; 4])
    });
    assert_eq!(
        result.map(|_| ()),
        Err(Failure::Refused { address: 0x19_8100 }),
        "a write outside the memory"
    );
    assert!(!m.commands().contains(&53));
}

#[test]
fn bytes_written_to_the_bus_are_read_back_in_pieces() {
    let m = raised();
    let mut d = Sdio::new(&m, BOARD);
    // Across the edge of a window, and a single register.
    let start = 0x1_FFC0;
    let data: std::vec::Vec<u8> = (0..200u32).map(|i| (i * 7) as u8).collect();
    let mut back = std::vec![0; data.len()];
    let mut chip = [0; 4];
    let result = d.session(|d, _| {
        let mut open = Open {
            memory: (start, 0x1000),
            ..Open::default()
        };
        open.registers[0] = 0x1800_2000;
        d.open(open);
        d.fast_clock()?;
        d.write_bus(start, &data)?;
        d.read_bus(start, &mut back)?;
        d.write_bus(0x1800_2000, &[1, 2, 3, 4])?;
        d.read_bus(0x1800_0000, &mut chip)
    });
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
    assert_eq!(back, data);
    assert_eq!(u32::from_le_bytes(chip), 0x1526_4345);
    assert_eq!(m.bus_bytes(0x1800_2000, 4), [1, 2, 3, 4]);
    assert_eq!(m.bus_bytes(start, 200), data);
    assert!(!m.clock_and_power().0);
    // The clock of 25 MHz, stopped, as the board printed it after a load.
    assert!(
        m.log_lines()
            .iter()
            .any(|l| l == "sdio: CLOCK after the stop 0x00030403"),
        "{:?}",
        m.log_lines()
    );
}

#[test]
fn a_clock_left_running_is_stopped_before_the_reset_of_the_controller() {
    let m = raised();
    // The model panics on a reset of the whole controller while a clock runs.
    m.leave_clock_running();
    let (result, _) = identify(&m);
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn the_power_and_the_voltage_of_the_lines_are_read_back() {
    let (failed, m) = failure(|f| f.power_stuck = true);
    assert!(matches!(failed, Failure::Power(_)), "{failed:?}");
    assert!(m.commands().is_empty());
    let (failed, m) = failure(|f| f.signal_18_stays = true);
    assert_eq!(failed, Failure::Signal18(H2_SIGNAL_18));
    assert!(m.commands().is_empty());
}

#[test]
fn a_bit_of_the_block_that_moves_by_itself_is_no_failure() {
    let m = raised();
    m.sdio_faults(|f| f.cfg_live_bit = true);
    let (result, _) = identify(&m);
    assert!(result.is_ok(), "{result:?}");
}

#[test]
fn frames_go_through_function_2_once_it_is_open() {
    let m = raised();
    let out: Vec<u8> = (0..200u32).map(|i| i as u8).collect();
    m.frames_wait(&out);
    let mut d = Sdio::new(&m, MACHINE);
    let result = d.session(|d, _| {
        let mut open = Open {
            function2: true,
            ..Open::default()
        };
        d.open(open);
        d.register_byte(0, 0x02, Some(6))?;
        let mut none = [0; 12];
        assert!(d.read_frame(&mut none).is_err(), "frames of no core");
        assert!(d.write_frame(&none).is_err(), "frames of no core");
        open.frames = Some(0x1800_2000);
        d.open(open);
        let mut head = [0; 12];
        let mut rest = [0; 188];
        d.read_frame(&mut head)?;
        d.read_frame(&mut rest)?;
        assert_eq!([&head[..], &rest[..]].concat(), out);
        d.write_frame(&out)
    });
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
    assert_eq!(m.frames_sent(), out);
}

#[test]
fn a_frame_past_its_span_is_refused() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    let result = d.session(|d, _| {
        let mut open = Open {
            function2: true,
            frames: Some(0x1800_2000),
            ..Open::default()
        };
        d.open(open);
        d.register_byte(0, 0x02, Some(6))?;
        open.function2 = false;
        d.open(open);
        let closed = d.write_frame(&[0; 16]);
        open.function2 = true;
        d.open(open);
        d.write_frame(&[0; FRAME_SPAN as usize + 4])
            .map(|()| closed)
    });
    let refused = Failure::Refused {
        address: 0x1800_2000 + FRAME_SPAN,
    };
    assert_eq!(
        result.map(|(_, closed)| closed),
        Err(refused),
        "a frame outside what was opened went"
    );
    assert_eq!(m.frames_sent().len(), FRAME_SPAN as usize);
}

#[test]
fn the_block_size_of_function_2_takes_512_alone_once_opened() {
    let m = raised();
    let mut d = Sdio::new(&m, MACHINE);
    let result = d.session(|d, _| {
        let shut = d.register_byte(0, 0x211, Some(2));
        assert!(shut.is_err(), "the block size before it was opened");
        d.open(Open {
            block_size: true,
            ..Open::default()
        });
        assert!(
            d.register_byte(0, 0x211, Some(1)).is_err(),
            "another block size went"
        );
        d.register_byte(0, 0x210, Some(0))?;
        d.register_byte(0, 0x211, Some(2))
    });
    assert!(result.is_ok(), "{result:?} {:?}", m.log_lines());
}
