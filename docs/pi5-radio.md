# The radio chip of the Raspberry Pi 5: power and pins

The chip of Wi-Fi and Bluetooth has one power line for each half, `WL_ON` (GPIO28) and `BT_ON` (GPIO29). The service `radio-power` (`services/radio-power`, stafeto#1928) is their one owner, and the owner of the pins of the chip's ports. No release image has it. Nothing of it has written a register on a board yet.

## Why one owner

Both lines stand in one word of the block `gio`, with other pins of the SoC, and no register sets or clears a bit. The words of the pin multiplexer are shared the same way. Two writers would lose each other's bits, and the MMU gives a device by pages, so it cannot give a driver one bit. The service therefore has the only windows over the two pages (`0x10_7d50_4000` and `0x10_7d50_8000`). The pages hold interrupt controllers and I2C too: the service is in the trusted base.

The exclusivity against the firmware is assumed and not proved: nothing shows that the firmware, which runs beside the system, writes none of these words.

## What it writes

| Word | Offset in its page | Bits it may change |
|---|---|---|
| functions of GPIO24 to 31 | 0x108 of the pins | 0xff00ffff (GPIO28 and 29 stay) |
| functions of GPIO32 to 35 | 0x10c | 0x0000ffff |
| pulls of GPIO24 to 32 | 0x114 | 0x3f0ff000 |
| pulls of GPIO33 to 35 | 0x118 | 0x0000003f |
| levels of `gio` | 0x504 of `gio` | bits 28 and 29 |
| directions of `gio` | 0x508 | bits 28 and 29 |

It writes a word only when it differs, reads every write back (the pad of an output is given 10 us to follow), and after each write compares all directions and the levels of the other outputs. A difference ends the service with exit code 5, which init takes as final; no other pin is ever written to repair it. The same code answers a word it does not know at the start, and a device tree that names no D0 pin block (`brcm,bcm2712d0-pinctrl`): then nothing is written.

The pins of the UART (24 to 27) are set at the start, those of SDIO (30 to 35) at the first raise of `WL_ON`, so an unknown state of an SDIO pin stops Wi-Fi alone. A pin field may hold what Linux leaves or what the firmware leaves, so a word left half written by an instance that died is known.

## Lines and sessions

`proto_radio` has one method, RAISE. Init marks the session by the name of the client's record: `bthci` raises `BT_ON`, `wlan` raises `WL_ON`, any other gets a refusal. The answer comes once the half answers, 150 ms after the line rose; a line stays low 10 ms at least before it rises. Both times count from the moment the writes are done. The line is up while the session lives and goes down when it ends. A client that restarts may be told BUSY until the end of its old session is heard, and asks again.

An orderly stop of the system lowers both lines.

**A crash of `radio-power` leaves the lines as they are.** Between a crash and the restart the line stays up; the next instance lowers both at its start. A service that ended for good leaves the chip powered: init's writes at the end of an instance hold a whole word, and this word is shared.

## Checking

`cargo xtask radio-power` runs the service on QEMU over a model of the words (`radio_lines::model`, with the values the board's firmware leaves). `cargo xtask pi5 --radio --limit SECONDS` builds the board's image with it. A time limit is required until stafeto#1905 is closed.

`cargo xtask pi5 --radio-board --limit SECONDS` builds the image of the probe of the service on the board: two clients raise and close both lines, end the service with both up, and compare the six words at every step, stopping at the first difference; nothing is written when the words differ from the firmware's. `cargo xtask radio-power board` runs the same probe on QEMU, and once more with a failure while `wlan` is up: after any failure the probe has `wlan` close its line and prints whether both lines are low.

## The Wi-Fi driver, first step

The service `wlan` (`services/wlan`, stafeto#1925) raises `WL_ON` through `radio-power`, recognises the chip over SDIO (`sdhci::sdio`), prints one line and ends. The recognition stops the clock of the card on every path, and `wlan` closes the session of the power after it, so the line stays up while the controller is driven. It maps the page of the controller and has no DMA object. It prints what it reads on the way. On the board it holds the capabilities, the two words of the block beside the controller, Host Control and the clock against the values the board is known to show (`sdhci::sdio::PI5`), and stops before CMD5 when one differs. `cargo xtask wlan-probe` runs it on QEMU over the SD host controller of the virt machine, with the slot empty and with a memory card, which answers no command of SDIO; `cargo xtask wlan-breaks` closes the session early and must be caught. `cargo xtask pi5 --wlan --limit SECONDS` builds the board's image. Nothing of it has run on a board yet.
