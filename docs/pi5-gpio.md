# The pins of the Raspberry Pi 5's header

The service `gpio` (services/gpio) gives programs the pins GPIO0 to GPIO27 of the 40-pin header. It has the three blocks of bank 0 of the RP1 and nothing else: the pins of the board itself are in banks 1 and 2, and the bridge stays with init and `rp1`. The source of the registers is "RP1 Peripherals" by Raspberry Pi Ltd, sections 2.4, 3.1, 3.3 and 6.2.

What is shown so far: the library and the service on a model of the bank, on the host and in QEMU (`cargo xtask gpio-probe`), and on one board the start, the levels, the interrupt, edges of a pin the program drives itself, and the end of a holder by its exit and by `kill -9`. Not tried on a board: an edge over a wire between two pins (step 4), and the outputs at a panic, a hang or a reset by the watchdog. No figure of the board is published. The control loop of 1 ms has run on it for ten minutes, without the wire.

## Which pins

`/etc/gpio.conf` has a line for each pin a program may use: its number, what a program may make of it (`in`, `out` or `both`) and the resistor at rest (`down`, `up` or `none`).

```
# GPIO, what a program may make of it, the resistor at rest
17 out down
27 in down
18 both up
```

A pin that two lines name, or one of a line that does not read, is given to nobody, and the service prints the number of the line. A file of 2048 bytes or more gives no pin. The file is read when the service starts. With no file no pin is given.

## Who may use them

Root and the members of the group `gpio` (986) open pins through `<stafeto/gpio.h>`. A set of pins has one holder. When the holder closes it, ends, is killed or runs another program, its pins come to rest: the output off and the resistor of the file on. A child of `fork` holds none of its parent's pins.

```
gpio get 27                    the level
gpio set 17 1                  drives the pin until the program ends
gpio set 17 1 -- COMMAND       drives it while COMMAND runs
gpio watch 27                  a line for each edge
```

An event says which pins rose and fell in one look of the service, the levels after it, and the time of the look. The last level is always told, and so is each change of the level that a look can see. A pulse shorter than one look may go unseen. The service looks once a millisecond at most, and a pin with edges in eight looks in a row is looked at every 10 ms until it is quiet.

## A control loop

The service has a second thread in the band of the real-time programs (docs/levels.md), at level 60 on CPU 3 with 100 us of each millisecond. A program of init's table with a record in the band, at 59 on the same CPU, asks for it with BAND on its session of pins and gets a second session, which answers WRITE, READ and EXCHANGE. A call of it from the band waits for no service. One program has it at a time, and a process of the process service never gets it: its threads end at level 31.

While the session of the band lives, the first one still reads and waits for edges, and its changes are refused. When the session of the band goes, its outputs go off, and the first session has to set the pins up again.

`cargo xtask pi5 --ctl-loop` writes the shell image with such a program (tests/ctl-loop) to `target/pi5-ctl-loop`. From the boot on it drives GPIO17 with a square wave of 500 Hz, so take nothing else to contact 11 but the wires of the bench; the commands above get `Device or resource busy` for GPIO17 and GPIO27. Each minute it prints the steps that ended a period late, the reads that differ from what was written, how often its budget ran out, the times from the moment a step was due to its wake-up and to the end of its call, and the most CPU time two steps in a row took. The service prints the same of its thread. With the wire from contact 11 to contact 13 it checks GPIO27 as well.

`cargo xtask ctl-loop` shows on one CPU of QEMU, which counts instructions, that no step is late beside a thread above the services that takes 3 ms of each 10 ms. Both budgets are twice those of the board there, for an instruction costs more: the run shows the order of the levels, and says nothing of the size of the budgets or of the time on the board. After each phase the loop gives its pins back and takes them again, so GPIO17 rests for some milliseconds.

The service needs CPU 3: a board where it does not start has no pins. The main thread of the service has no budget, so members of the group `gpio` who call it without a pause can take CPU 3 from the ordinary programs there. The loop stands above that, but each call of the service from another CPU interrupts CPU 3 for a moment, the loop included, and nothing bounds how many come.

## What a circuit must not rely on

A holder that ends, and a service that ends, leave the outputs off. In these cases an output may keep its last level: a service that hangs (init ends it after 8 s, after about 14 s when other work holds its CPU, and later still when init's own timers come late or init itself held that CPU), a PCIe link that is down, a panic of the kernel, a hang of init, and the time until the watchdog resets the board: 12 to 24 seconds when a CPU other than init's is held with interrupts masked, 15 seconds after the last feed when init's CPU is (docs/debugging.md), longer when the hardware watchdog has to end it. That figure is no bound for safety. A circuit that switches power needs a resistor of its own and a separate enable or cut-off. The resistor inside a pin is weak. GPIO2 and GPIO3 are expected to have pull-ups on the board, which `down` does not hold low.

## The image and the bench

`cargo xtask pi5 --gpio` writes the shell image with the service to `target/pi5-gpio`. Start it as the other images of the board (docs/pi5-boot.md); its `tryboot.txt` has `pciex4_reset=0`.

The board resets 600 s after the boot (`--limit SECONDS` changes it); `touch /run/reboot` ends the run earlier. Keep the USB ports empty.

Take the power off before you touch a wire. Contacts 2 and 4 of the header carry 5 V: check contacts 11 and 13 with a meter first. The wires of the bench:

| Pin | Contact | Goes to |
|---|---|---|
| GPIO17 | 11 | channel 1 of the logic analyzer, and through 1 kOhm to contact 13 |
| GPIO27 | 13 | channel 2 of the analyzer, on this side of the resistor |
| GPIO18 | 12 | channel 3 of the analyzer |
| ground | 9 | ground of the analyzer |

The wire from contact 11 to contact 13 is not there yet. The pins of the analyzer stay inputs. Set its trigger on channel 1 before the boot.

Steps, each with what it should show. Steps 1, 2, 3 and 5 can run without the wire.

1. Boot. The log has `rp1: interrupt of the pins on INTID 160`, the lines `gpio: found` with what the firmware left (voltage 0), `gpio: 3 pins given, inputs 0x08040000, outputs 0x00060000`, and `gpio: the interrupt of the pins came in N us: edges and levels`. When the PHY of the network does not answer, the lines of `gpio` come 40 s later. The line `levels alone` means that the test message did not come: leave step 4 out.
2. `gpio get 17 27 18` shows 0, 0 and 1. GPIO18 rests on the weak pull-up of its pin: when it shows 0, measure contact 12 or take channel 3 off before you look for a fault in the service.
3. `gpio set 17 1 -- gpio get 27` shows `27 1` with the wire and `27 0` without it. Channel 1 is high for the time of the command and low after it.
4. `gpio watch 27 2 & sleep 1; gpio set 17 1 -- sleep 1; wait` shows a rise and a fall about a second apart.
5. `gpio set 17 1 &`, then `kill -9 $!`. Channel 1 goes low.

## The times

`cargo xtask pi5 --gpio-measure` writes an image of its own to `target/pi5-gpio-measure`. No wire is needed.

- While the service starts it prints lines `gpio: measure:` with the time of a register read right after another, after 20 us and after 2 ms of rest, of a write with the read that waits for it, and of a write handed over. A write is posted: the last row is the time the CPU takes to issue it, and says nothing of its arrival at the pin.
- `gpio-measure` drives GPIO18 and watches it in the same set. It prints the time of a call that reads and of one that writes, the time from before a write to the look of the service at the edge, and the time to the return of a thread that slept in the wait. Both times to an edge hold the way of the call and of the write to the pin, and the service may answer the write first. At its end it sends 400 pairs of writes 0 to 2 ms apart and counts the last levels that were never told. A line `an edge came without its interrupt` in the log counts as a fault too.

The service makes every write of these runs itself, so no edge falls between two steps of its own look: the time a reset of the latches takes needs a source outside, such as a PWM output. The state of the PCIe link's power saving is not printed.

The service answers these calls at level 31, above the ordinary programs, and the longest times hold what the services above it did. `cargo xtask gpio-probe measure` runs the same on the model in QEMU, where the times say nothing of the board.
