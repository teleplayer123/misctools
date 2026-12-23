# usbdev_check.py

A pre-flight security check for a USB serial device on macOS, used before
trusting it enough to write a configuration tool against it (as was done
here for the tinySA Ultra spectrum analyzer in `tinysa_tool.py`).

The goal is to answer one question: **could this device, or something on
the host talking to it, reach out to an external server?** A USB
instrument that only ever showed up as a plain serial port shouldn't be
able to - but "shouldn't" is worth checking before you plug untrusted
hardware into your machine and start sending it commands.

Run it with:

```
uv run wifi_tools/usbdev_check.py --device /dev/cu.usbmodem4001 --match tinysa
```

`--device` is the serial path to check; `--match` is a substring (vendor or
product name) used to find the right entry in `ioreg`'s full USB tree and
in any LaunchAgent/LaunchDaemon plist contents.

## What it checks, and why

### 1. USB descriptor (`ioreg -p IOUSB -l -w0`)

Every USB device declares a **device class** and a **number of
configurations** as part of its descriptor. A legitimate USB-serial
instrument declares `bDeviceClass = 2` (CDC, i.e. a virtual COM port) and
exposes exactly one configuration.

This matters because of how USB "BadUSB" attacks work: a malicious USB
device can present *multiple* interfaces at once - for example, looking
like a serial port **and** a USB keyboard (HID, class 3), so it can type
commands into whatever machine it's plugged into, or **and** a mass
storage device (class 8) carrying an autorun payload. A single clean CDC
configuration rules that out. The script flags class 3 or 8, or more than
one configuration, as worth a closer look.

### 2. Processes holding the device open, cross-checked against network sockets

A device file by itself has no way to reach the network - it's not a
process. The actual risk is host-side software: something that reads from
the serial port and then phones data home over the network. The script
uses `lsof` twice:

1. Find every process with the device file open.
2. For each of those PIDs, separately ask `lsof` whether that same process
   also has any open network socket.

A process that legitimately only talks to the instrument has no reason to
also hold a network connection open *while* it's holding the device open.
If one does, that's flagged for review - it's the most direct evidence
you could have of something bridging the device to the network.

### 3. Loaded kernel extensions

`kextstat` is filtered for anything matching `usb.cdc`, `usbmodem`, or
`usb.serial`. On a stock Mac this should only ever be Apple's own
`com.apple.driver.usb.cdc` / `usb.serial` / `usb.cdc.acm` kexts, which ship
with the OS. A third-party kext claiming to handle this device would be
unusual and is flagged - vendor-supplied kernel drivers run with much more
privilege than a userspace serial client and are a far bigger trust
decision.

### 4. LaunchAgents / LaunchDaemons

`/Library/LaunchDaemons`, `/Library/LaunchAgents`, and
`~/Library/LaunchAgents` are scanned for any `.plist` whose contents
mention the device (via `--match`) or the generic `usbmodem` pattern. A
legitimate one-off USB instrument has no business having an
auto-starting background service tied to it; if one exists, it's worth
knowing what it does before continuing.

### 5. Network interfaces / hardware ports

`ifconfig -l` and `networksetup -listallhardwareports` are checked for
anything USB-related. This catches a different kind of BadUSB device: one
that also enumerates as a USB-Ethernet or RNDIS adapter, which would show
up as a brand new network interface the moment it's plugged in. A plain
serial instrument should never cause a new network interface to appear.

## What it does *not* do

This only inspects the state of the host - it never sends anything to the
device itself. It's a point-in-time check, not continuous monitoring: for
a device that might behave differently over time (e.g., only phoning home
after some trigger), you'd want to re-run it periodically or watch `lsof`
output live while using the device. It's also macOS-specific (`ioreg`,
`kextstat`, `networksetup` are all Darwin tools) and will refuse to run on
other platforms.
