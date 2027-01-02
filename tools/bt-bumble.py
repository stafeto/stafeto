#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 Sergey Subbotin <ssubbotin@gmail.com>

"""A virtual Bluetooth chip for the host test of lib/bthci (stafeto#1929): a controller of
Bumble behind a TCP port of the loopback, and a second one that advertises to it over a link
in memory. Runs the command after `--` with STAFETO_BT_HCI set to the port, and exits with
its status. Runs under the Python of a virtual environment of
tools/bt-bumble-requirements.txt:

    DIR/bin/python3 -I tools/bt-bumble.py -- \\
        cargo test -p bthci --test bumble -- --ignored
"""

import asyncio
import os
import socket
import sys

from bumble.controller import Controller
from bumble.device import Device
from bumble.hci import Address, LeFeatureMask
from bumble.link import LocalLink
from bumble.transport.tcp_server import open_tcp_server_transport_with_socket

# The test looks for these bytes: the flags and the complete local name "stafeto-peer".
ADVERTISEMENT = b"\x02\x01\x06\x0d\x09stafeto-peer"


async def run(command):
    sock = socket.create_server(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    transport = await open_tcp_server_transport_with_socket(sock)
    link = LocalLink()
    chip = Controller("chip", host_source=transport.source, host_sink=transport.sink, link=link)
    # The chip of the Pi 5 has no extended advertising. With it, this controller answers a
    # legacy scan with extended reports.
    chip.le_features &= ~LeFeatureMask.LE_EXTENDED_ADVERTISING
    peer = Controller("peer", link=link)
    device = Device.with_hci("peer", Address("F0:F1:F2:F3:F4:F5"), peer, peer)
    await device.power_on()
    await device.start_advertising(advertising_data=ADVERTISEMENT, auto_restart=True)
    environment = dict(os.environ, STAFETO_BT_HCI=f"127.0.0.1:{port}")
    process = await asyncio.create_subprocess_exec(*command, env=environment)
    status = await process.wait()
    await transport.close()
    return status


def main():
    if len(sys.argv) < 3 or sys.argv[1] != "--":
        sys.exit(__doc__)
    sys.exit(asyncio.run(run(sys.argv[2:])))


if __name__ == "__main__":
    main()
