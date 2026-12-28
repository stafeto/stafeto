# stafeto on the Raspberry Pi 5

This archive starts stafeto on a Raspberry Pi 5 from the boot partition of a card that already
holds Raspberry Pi OS. It changes no file of that system: `tryboot` boots the files below once,
and the next restart is Raspberry Pi OS again.

It was tried on one board. Other board revisions (the D0 stepping takes another device tree) and
other EEPROM versions have not been tried: where the registers of the RP1 lie elsewhere, the RP1
service refuses and the board has no network.

## Files

- `stafeto-kernel.img`: the kernel.
- `stafeto-initrd.img`: the boot image with the services and the programs.
- `stafeto-cmdline.txt`: the command line, with your public key (below).
- `tryboot.txt`: the settings of the one boot.
- `NOTICE-gem`, `NOTICE-rp1`: the notices of the Ethernet driver and of the RP1 service.
- `LICENSES/`: the licences of stafeto, and the notices of relibc, of the crates and of every
  package of the boot image (`LICENSES/INDEX.txt`). The notices of every program, with where its
  source is, are in the boot image too, under `/usr/share/licenses/`.

## Start

1. Put your public key into `stafeto-cmdline.txt`. The file is one line; add one space and the
   word below at its end, with your own key, as `ssh-keygen -t ed25519` writes it into the
   `.pub` file:

       stafeto.panic=reset stafeto.ssh_key=ssh-ed25519 AAAAC3NzaC1lZDI1NTE5...

   Only `ssh-ed25519` keys are taken: an RSA key does not fit. A comment after the key is ignored.
2. Copy the four files to the boot partition (`/boot/firmware` under Raspberry Pi OS). Save your own
   `tryboot.txt` first if you have one.
3. Connect the Ethernet cable and run `sudo reboot "0 tryboot"`.

With `BOOT_UART=1` in the EEPROM settings the firmware of the board prints the command line, your
public key included, on the serial console. A public key is no secret.

The board asks for its address by DHCP, under the same MAC address as Raspberry Pi OS, and sends
the host name `stafeto`: look for it in the list of your router, or for the line `net: lease` on
the debug console. It may or may not get the address it had. On a direct cable to a computer the
computer has to give an address by DHCP (internet sharing): no address is assigned otherwise.

Then `ssh user@ADDRESS`. `doas` gives root without a password, so your key opens the whole machine.

## Copy a file

`scp` and `sftp` copy files to the board and from it:

    scp file user@ADDRESS:
    sftp user@ADDRESS

The files land in the home of `user`, which is in memory.

## The key of the server

The server makes a new key at every boot, so its fingerprint changes at every boot. When your
computer has seen another key at the address (an earlier boot of stafeto, or Raspberry Pi OS,
which usually gets the same address), `ssh` refuses to connect. `ssh-keygen -R ADDRESS` makes it
forget the old key. Run it when you know why the key changed: you have just restarted the board
yourself, and you connect over a direct cable or a network you trust.

The one way to check the server is the line `ssh: host key SHA256:...` on the debug console.
Without that console, log in only over a direct cable or on a network you trust. Somebody in
between does not learn your private key and does see all you type in the session.

## Without a key

With no key or a damaged one the SSH server does not start and port 22 is closed. There is no
password login in any setting: it is left out of the build. The shell on the debug console (the
UART connector) is root and asks for no password.

## Back to Raspberry Pi OS

`doas touch /run/reboot` over SSH, or `touch /run/reboot` on the console, restarts the board; disconnecting the power does the same. The board then starts Raspberry Pi OS. `reboot` and `poweroff` do the same from the root shell (`doas reboot` over SSH): the services stop in order and the board starts Raspberry Pi OS. `poweroff` cannot leave this board off: a halted board would be woken by its power button alone, so it restarts as `reboot` does. There is no `halt` or `shutdown` command.

## Limits

- Tried on a board with 1 GB of memory. The processes of the shell come from one pool that takes about 850 MB, so less memory is not enough.
- The data live in memory and are lost at a restart. Nothing is written to the card. `df` shows 12.0 MB free on the memory file system, about 11 MB of which your files can take, and one file is at most 8 MiB.
- There is no USB, screen or Wi-Fi.
- Keep the USB ports empty while stafeto runs: the firmware leaves the USB controllers running, and no driver owns them yet.
- Five ends of the console shell within a minute with a status other than 0 (`exit 1`, or `exit` after a command that failed) leave the console without a shell until a restart. SSH goes on.
- The clock starts at 2026-01-01.

## Known limits of the network

- The Ethernet driver of the Raspberry Pi 5 is experimental. It was tested on one board, at 1000 and 100 Mbit/s full duplex. 10 Mbit/s and half duplex are untested.
- The Ethernet controller can read and write all of the board's memory, including the kernel's. A fault in the driver or the controller can therefore corrupt any memory or send its contents to the network, and the controller may report no error. The network service is part of the trusted base on this board.
- Recovery from a fault loses the frames in flight. A restart of the network service takes about 2 seconds, or up to 20 seconds together with the `rp1` service, and closes all TCP connections. After five failures within a minute, or if the transmitter does not stop, the network stays off until a reboot.
- A receiver that stops without an error is not detected.
- A change of the link is noticed within about a second. The DHCP address is kept when the cable moves to another network, until the lease is renewed.
