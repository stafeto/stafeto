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

## The Wi-Fi driver

The service `wlan` (`services/wlan`, stafeto#1925) raises `WL_ON` through `radio-power`, recognises the chip over SDIO (`sdhci::sdio`), prints one line and ends. The recognition stops the clock of the card on every path, and `wlan` closes the session of the power after it, so the line stays up while the controller is driven. It maps the page of the controller and has no DMA object. It prints what it reads on the way. On the board it holds the capabilities, the two words of the block beside the controller, Host Control and the clock against the values the board is known to show (`sdhci::sdio::PI5`), and stops before CMD5 when one differs. `cargo xtask wlan-probe` runs it on QEMU over the SD host controller of the virt machine, with the slot empty and with a memory card, which answers no command of SDIO; `cargo xtask wlan-breaks` closes the session early and must be caught. `cargo xtask pi5 --wlan --limit SECONDS` builds the board's image, in which init arms the kernel's watchdog.

### The load of the firmware

The chip runs a firmware that its maker publishes under a licence of its own. No file of it is in the tree or in an image built here. `cargo xtask pi5 --wlan` leaves an empty slot in the driver's program (`cyw::slot`) and prints the offsets in the initial image where the owner of the board writes the firmware, the settings (NVRAM) and the table of countries of the board's own system with `dd conv=notrunc`.

With an empty slot `wlan` recognises the chip and ends. With a filled one it takes the firmware and the settings by their length and SHA-256 alone; the known ones stand in `cyw::slot` (the files of the package firmware-brcm80211 1:20260519-1~bpo13+1+rpt4). Another file ends the driver with the chip untouched, and its line says the length and sum it met.

The load (`cyw::load`) raises the clock of the card to 25 MHz and moves the bytes with CMD53 through the buffer port, with no DMA. It asks for the chip's clock, requires the chip word of the board, reads the sleep register of function 1 and sets its keep-awake bit when that is clear, halts the chip's processor and holds the radio's core, writes both files to the chip's memory in pieces of 2 KiB with each piece read back, writes the reset vector, lets the processor go, forces the fast clock on, writes the protocol version to the mailbox and enables function 2. It stops after the first 4 KiB when the upload would take more than 20 s, and at any later piece that finds 20 s passed. A failure names a step, an offset or a number of a line, and no byte of a file. The driver then asks the firmware its version (below), closes the session of the power and prints how long the firmware ran. No transmission is requested.

The load is tested on the host against a model of the chip.

### Commands

`cyw::talk` sends a command as one frame of function 2 and waits for its answer. No interrupt is used: it reads the word of the bus's core that says what the chip has for the host, clears it, answers the word of the mailbox, and reads frames until one read finds no header, and also every 50 ms with no word. A frame is read at one address and written from it on, in pieces of 64 bytes by CMD53. From the first command on the gate lets the card write two registers of that core and frames of at most 2 KiB at its addresses.

With no country in the image the one command the driver sends is the read of the variable `ver`, and of the answer it prints the word behind "version " alone, with a notice when it is another than the 7.45.265 the board's own Linux reports. The radio stays off. This is tested on the host against a model of a firmware; it has not run on the board.

The frames are read and written at the window of the chip's common core, and the first of them has the number 255. A window of the chip out of range is cut to two frames and counted. Each new word of the mailbox is printed, and the one with which the firmware says that it stopped ends the talk. After a failure the status of the bus's core is printed. No block size of function 2, no watermark and no `MESBUSYCTRL` is written: this exchange needs none, and `cargo xtask pi5 --wlan --block-512` builds a driver that sets blocks of 512 bytes, the first thing to try should no answer come.

### The runs on the board

2 January 2027, a warm start from the board's own Linux, an image with a limit of 120 s.

The recognition took three runs, and two of the expected values were wrong. The first stopped before CMD5: Host Control read 0x00800f10 where 0x00000f10 was expected. Bit 23, the top bit of the block gap byte, was also in the reading of the read-only probe with the controller off; the expected value had left it out. The second reached the chip and refused it: the information structure says maker 0x02d0 and device 0x4345, and the driver expected the device 0xa9bf, a number that a driver table names for the part and that no reading of this board had shown. The third ended well: OCR 0x30ffff00, then 0xb0ffff00 at the second CMD5, CMD3 answer 0x00010000, three functions, and the chip word 0x15264345.

The load passed at its first run, with the firmware written into the slot on the board:

| What | Measured |
|---|---|
| Sleep register | 0x03: awake, no write of it |
| First 4 KiB, written and read back | 5692 us |
| The whole load | about 1 s |
| The firmware ran before the power went | 95 ms |
| Clock register after the stop, at 25 MHz | 0x00030403 |

The firmware ran and function 2 was ready. No command went to the firmware and no transmission was requested. The session of `WL_ON` ended and the driver exited with 0. No byte of the firmware or of the settings left the board.

### Country and scan

`cyw::up` is what follows the start of the firmware: the events that are asked for, the table of countries, the country of the owner and its read back, and "up". With no country the radio is never started, and another country read back ends the way. The scan it leads to is passive: the radio listens on every channel and sends nothing.

The country is a parameter of the image with no default: `cargo xtask pi5 --wlan --country CC --limit SECONDS` writes its two letters into the slot. With one the driver also takes the table of countries by its sum, brings the radio up, runs one passive scan, prints how it ended, the number of networks heard and their channels, and takes the radio down. No name and no address of a network is printed. A scan with no end in 10 s is told to end. This is tested on the host against models; it has not run on the board.
