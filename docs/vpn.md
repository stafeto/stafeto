# The VPN image

stafeto has an image for AWS that is a WireGuard server and nothing else. You start an EC2 instance from it, hand it the public keys of your devices in the user data, and point the devices at it. The image has no SSH, no shell and no package manager. Its root disk is read at boot, and no program opens a disk after that.

The public image starts with release 0.12.0. The image is named `stafeto-vpn-<version>`, and the [notes of each release](https://github.com/stafeto/stafeto/releases) that has it give the AMI id and the Region. Take the image id from those notes only, never from a search by name: anyone may give a public image any name.

The releases of the project on GitHub are also where faults and newer images are announced, so watch them. Only the newest release series gets fixes ([SECURITY.md](../SECURITY.md)).

It is slower than Linux. On a c6g.medium (one vCPU) Linux carried 37 % more through a WireGuard tunnel: the medians of 4 boots of each system were 1470 against 1073 Mbit/s up and 1473 against 1079 Mbit/s down ([the measurement and its limits](releases/0.11.0.md#the-vpn-tunnel-beside-linux), and [what one session saw](vpn-bench.md)). It was measured on 26 December 2026 on a build of 0.11.0 before its release.

## What has been tried

Private builds of the image ran on AWS in December 2026, all of them earlier than the public release.

| What | Where it was tried |
|---|---|
| Instance types `t4g.small` (Graviton2, 2 vCPUs, the tunnel uses one) and `c6g.medium` (Graviton2, 1 vCPU) | AWS |
| A tunnel with a client set up by `wg-quick` and with the WireGuard of the Linux kernel, with chosen destinations in `AllowedIPs` | AWS |
| The same server key after a reboot and after a stop and a start | AWS, `t4g.small` |
| A change of the peers by stopping, editing the user data and starting | AWS, `t4g.small` |

Other instance types, the phone and Windows applications of WireGuard, and a client that sends all of its traffic through the tunnel have not been tried. The image needs an arm64 instance type with NitroTPM and the ENA network adapter.

## What you need

- A WireGuard key pair on each device. Keep the private key on the device: `wg genkey | tee client.key | wg pubkey`.
- A security group that allows inbound **UDP 51820** and no other inbound traffic. The network stack of the server answers a ping, and only the security group hides it. Leave the outbound rules open (the default of a new group): the server forwards your traffic from its own address.
- An Elastic IP, so that the address your devices use stays the same over a stop and a start. AWS charges for a public IPv4 address and for the traffic the instance sends to the Internet, besides the instance itself; see its pricing pages.
- No IAM role. The image asks AWS for nothing that a role would give.

## The user data

The user data names your devices, one line for each:

```
# phone
peer <public key of the phone> 10.8.0.2
# laptop
peer <public key of the laptop> 10.8.0.3
```

- A key is the 44 characters of base64 that `wg pubkey` prints.
- The address is the one the device has inside the tunnel. Give each device its own. `10.8.0.2` and up are good choices.
- Up to 8 devices, up to 16 KiB of user data, up to 200 bytes in a line that is no comment. Blank lines and lines that start with `#` are ignored.
- `identity boot`, on a line of its own, gives the server a new key at every boot. Every device then needs the new public key after every boot.
- The network of the instance's own subnet and the private address ranges are closed to your devices in every case (see [What a device can reach](#what-a-device-can-reach)). `vpc <network>/<bits>`, one line at most, closes one more network. Add it when your VPC uses a range outside the private ones: without the line only the instance's own subnet of that VPC is closed.

Do not put a private key or a preshared key into the user data: anyone who may read the instance's attributes can read it. The server refuses a line with either and tells you to replace the key.

One wrong line refuses the whole user data, and no tunnel starts. The serial console names the line by its number and never repeats its content.

## Start the server

```
REGION=<Region of the image>
aws ec2 create-security-group --region $REGION --group-name stafeto-vpn --description "stafeto VPN"
aws ec2 authorize-security-group-ingress --region $REGION --group-name stafeto-vpn --protocol udp --port 51820 --cidr 0.0.0.0/0
aws ec2 run-instances --region $REGION --image-id <AMI id> --instance-type t4g.small \
  --security-groups stafeto-vpn --metadata-options HttpTokens=required \
  --user-data file://peers.txt
aws ec2 wait instance-running --region $REGION --instance-ids <instance id>
aws ec2 allocate-address --region $REGION --domain vpc
aws ec2 associate-address --region $REGION --instance-id <instance id> --allocation-id <allocation id>
```

These commands use the default VPC. The server reads its user data once at boot through the instance metadata service with IMDSv2, so the metadata service must stay enabled. You may add `HttpPutResponseHopLimit=1` to the metadata options; the image has not been tried with it.

`t4g` is a burstable type: see the pages of AWS on CPU credits and their charges.

## Get the server's public key

```
aws ec2 get-console-output --region $REGION --instance-id <instance id> --latest --output text | grep 'wgd: generation'
```

The line looks like `wgd: generation 1 public key <key>`. Use the last one. The console output of EC2 arrives a few minutes late, and it is not recorded while an EC2 serial console session is open. The server repeats the line every hour. The line `efi-loader: identity: public key` shows the key the loader got from the TPM; with `identity boot` the server's key is a different one, so take the `wgd` line.

A good boot also prints `vpn: the server key comes from the TPM of this instance`, `vpn: user data read, N peers` and `wgd: ready`.

The key is what lets a device tell your server from an impostor, and you read it through your AWS account. Trust it as far as you trust the account.

## Configure a device

```
[Interface]
PrivateKey = <private key of the device>
Address = 10.8.0.2/32, fd00:8::2/128
DNS = 1.1.1.1

[Peer]
PublicKey = <public key of the server>
Endpoint = <Elastic IP>:51820
AllowedIPs = 0.0.0.0/0, ::/0
PersistentKeepalive = 25
```

- The first `Address` is the address of this device in the user data. The second is a private IPv6 address, different on each device, so that the client has IPv6 on the tunnel for `::/0` to take.
- `DNS` must be a resolver with a public address. The resolver of your VPC is closed to the tunnel.
- The tunnel carries IPv4 only. `::/0` sends the device's IPv6 traffic into the tunnel, where the server drops it, so that it does not leave around the tunnel. Neither `::/0` nor the IPv6 address has been tried on a client: check on yours that no IPv6 traffic goes around the tunnel. A program that connects to a literal IPv6 address gets no answer and waits for its own timeout.
- `wg-quick` on a Linux host with IPv6 disabled cannot add the IPv6 address: remove that address and `::/0` there. The tunnel then takes no IPv6 traffic, so make sure IPv6 is off on every interface of the host: on an interface that still has it, IPv6 traffic goes around the tunnel and shows the address of the device.
- Set no `PresharedKey`: the server has none, and the handshake would fail.
- The server never starts a handshake. `PersistentKeepalive` keeps the path through your router open and is optional.

## What a device can reach

- Public IPv4 addresses, with TCP, UDP and ICMP echo (ping). Traffic leaves with the public address of the instance.
- Closed: the instance metadata service and every link-local address, `10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`, loopback, multicast, the server itself, the network of the instance's subnet, the network of the `vpc` line, and the other devices of the tunnel.
- Your devices arrive everywhere else from the public address of the server, at your own AWS resources too when they have public addresses. Do not put that address on any allow list (a security group, a firewall, a database).
- No fragments and no IP options: a large UDP datagram that the device would fragment is lost. TCP segments are limited to fit the tunnel's MTU of 1420.
- No connection starts from the Internet towards a device.
- All devices share 512 translated connections, with no share kept for each device: one busy device can use them all. When they are all in use, new ones are dropped. An idle UDP flow is forgotten after 60 seconds, an idle TCP connection after 2 hours.

## Change the devices

The server reads the user data only at boot, and AWS lets you edit it only while the instance is stopped:

```
aws ec2 stop-instances --region $REGION --instance-ids <instance id>
aws ec2 wait instance-stopped --region $REGION --instance-ids <instance id>
base64 < peers.txt | tr -d '\n' > peers.b64
aws ec2 modify-instance-attribute --region $REGION --instance-id <instance id> --attribute userData --value file://peers.b64
aws ec2 start-instances --region $REGION --instance-ids <instance id>
```

The server keeps its key, so devices that stay in the list need no change.

## Reboot, stop, replace

| Event | Server key | What a device does |
|---|---|---|
| Reboot, from AWS or from you | the same | connects again by itself |
| Stop and start | the same | connects again by itself, at the same Elastic IP |
| A new instance, from the same or a newer AMI | **new** | needs the new public key |
| `identity boot` in the user data, any boot | **new** | needs the new public key |

The key comes from the NitroTPM of the instance. No file holds it, and no API of the image gives it out. It is gone when the instance is terminated.

The key belongs to the NitroTPM of one instance. AWS states that EBS snapshots do not include the state of the NitroTPM ("Requirements for using NitroTPM with Amazon EC2 instances"), so a copy of the volume gets a new key. An AMI made from the instance should get a new key too; this has not been tried.

A reboot or a stop ends every connection that went through the tunnel. A device with traffic to send notices the silence and starts a new handshake.

A server that is restarted again and again waits longer before each start: starts less than 10 minutes apart are counted, the fourth waits 30 seconds, the fifth 60, and each later one 120 ([Starts in a row](debugging.md#starts-in-a-row)).

Do not enable hibernation: it writes the memory of the machine to the root disk. The image has not been tried with it.

## When there is no tunnel

The status checks of EC2 pass even when the server refused its user data, so read the console (`get-console-output`, or "Get system log" in the EC2 console). The lines that start with `vpn:` say what to do, for example:

- `vpn: user data line 3: the key must be 44 characters of base64`
- `vpn: no user data: add one line "peer <public key> 10.8.0.2" and start the instance again`
- `vpn: the metadata service refused the request: allow IMDSv2 on the instance and start it again`
- `vpn: no tunnel: the TPM gave no identity (...)`, with the way out in the same line
- `vpn: no tunnel: a peer line has the address of this server: ...`, when a device was given the address the instance has in its subnet

A device that was connected may also stop getting a handshake after its clock ran ahead and was set back: the server refuses a handshake that is not newer than the last one it saw from that device. It waits until the device's clock passes that time, or forgets it at a reboot of the server.

On an instance with no TPM the server still starts, with a new key at every boot, and the console says so.

## A lost or stolen device

Whoever holds the private key of a device can use the tunnel as that device. Stopping the instance cuts the thief off at once. Then delete the device's line from the user data and start the instance again, as described in [Change the devices](#change-the-devices). Give a replacement device a new key pair.

## Update to a newer image

The image does not update itself and nothing can be installed into it. To move to a newer release, start a second instance from the new AMI with the same user data and security group, read its public key, move the Elastic IP to it, put the new key into every device, and terminate the old instance. Replacing the root volume of an existing instance has not been tried.

## Threats and limits

### What the image protects

- The traffic between a device and the server is encrypted and authenticated by WireGuard, so the network in between (a public Wi-Fi, an Internet provider) sees encrypted UDP between the device and your Elastic IP, and no destinations.
- Only the devices in the user data get a tunnel. A handshake from someone who does not know the server's public key gets no answer on UDP 51820.
- Each handshake makes new session keys that are thrown away later, so a key stolen afterwards does not open traffic that was recorded before (forward secrecy).
- A device cannot reach the instance metadata service, the private address ranges, the instance's subnet or the server itself through the tunnel.
- The machine runs few programs: the kernel, init, the console driver, a RAM file service, the entropy service, the network service, the tunnel service and the power button's service. There is no login to attack.

### What it does not protect from

- **AWS and whoever controls your AWS account.** They can read the user data (public keys and tunnel addresses of your devices) and the console, replace the image or the root disk, and reach the memory of the machine through the hypervisor.
- **A replaced root volume.** Whoever can replace the root volume of the instance can boot another system on it, compute the same permanent server key from the NitroTPM and run an impostor elsewhere: the key has no password and is not bound to what the machine booted. Putting the old disk back leaves the key as it was. If you suspect this, start a new instance, give your devices its public key and terminate the old one.
- **The network after the server.** Traffic leaves the instance as your devices sent it. Use TLS and other end-to-end encryption as you would without a VPN. Destinations see the address of the instance, which is yours alone and can identify you.
- **Traffic analysis.** Anyone who sees the network on both sides of the server can match the sizes and times of packets. AWS records metrics of the instance and, if you turn them on, flow logs, which record the destinations your devices reach.
- **Denial of service.** A flood of packets can use up the one vCPU or the bandwidth of the instance. The server answers handshakes under load with cookies and limits the work it spends on them, and gives no guarantee beyond that.
- **A fault in the programs.** The WireGuard protocol code is new code of this project and has had no independent audit. The network service gives physical addresses to the network card, so a program that took it over could reach all memory of the machine.
- **A recorded handshake after a restart.** The server forgets the handshakes it has seen when it restarts, so a recorded first message of a device is answered once more. The sender learns that the server is there and gets no tunnel.
- **Randomness.** The server takes one seed at boot from the TPM and from the random sources the firmware and the processor of the instance offer, and no device adds to it while the machine runs. The line `efi-loader: boot seed` on the console names the sources of that boot.
- **Recorded traffic and future computers.** WireGuard's key exchange is not post-quantum, and this version has no preshared keys.

### "Writes no state to disk"

No program of the image drives a block device, there is no data volume, and the root disk is read by the firmware and the loader before the kernel starts. What shows it:

- The build of the image checks the list of programs and the table of init, and refuses a program that serves or keeps files on a disk.
- `cargo xtask vpn-writes` boots the image in QEMU with the disk on an NVMe controller, sends traffic through the tunnel, restarts the tunnel service and stops the system. The host counts every command to the disk: reads and flushes only, none after the kernel started, and the file is unchanged.
- On AWS, private builds left the disk with the content of the image after traffic, reboots and stops. The write requests of the volume have not been counted there in full.

The words cover the disks of the instance. Other things are written:

- The loader keeps the number and time of recent starts in a UEFI variable, which the platform stores.
- The NitroTPM of the instance holds the secret the server key is derived from.
- AWS stores the user data, the console output and its own records of the instance.

### "Keeps no logs"

This is about the image: what AWS records about your instance (flow logs, metrics) is up to AWS and your settings. The image has no log file and no place to keep one. It records no connections, no destinations and no times of use. What the server knows about a device while it runs (the address it last came from, the translated connections, the handshake timestamps) is in memory only and is gone at a reboot or a stop.

The serial console is the one thing that leaves the machine, and AWS keeps its recent output for anyone with the right `ec2:GetConsoleOutput`. It holds:

- the boot lines: the server's public key, the instance's private address, gateway, resolver and MAC address, and the number of devices;
- errors of the user data by line number;
- the build of the tunnel service;
- when a program fails, the line `process fault: ...` of the kernel with the kind of fault and its addresses, and the line of init that says which service ended and when it restarts;
- counters of the network adapter and of the rings between the network and tunnel services (interrupts, drops, queue waits), which say something about how busy the server was.

It holds no public key of a device, no address of a device inside or outside the tunnel and no destination. This comes from reading the lines the programs can print; `cargo xtask vpn-writes` also searches the console of its run for the device's key, its tunnel address and the destination it connected to. The programs send no metrics and no telemetry.

One exception: if init faults, or the processor reports a system error, the kernel prints the registers of the program that was running and the machine stops. Registers can hold pieces of whatever that program worked on, a key or an address among them.

### Where to report a problem

See [SECURITY.md](../SECURITY.md).
