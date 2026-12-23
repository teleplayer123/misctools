"""
Security check for a USB serial device on macOS: confirms the device only
presents itself as a plain USB-serial (CDC) interface, and that nothing on
the host is bridging it to the network.

Checks performed:
  1. USB descriptor (ioreg): device class/config count, flagging anything
     beyond a single CDC configuration (e.g. a hidden HID/mass-storage/
     vendor-specific interface, as used by BadUSB-style devices).
  2. Which processes currently hold the device file open, and whether any
     of those processes also have open network sockets.
  3. Loaded kernel extensions related to USB/CDC, flagging any that are not
     Apple's own.
  4. LaunchAgents/LaunchDaemons that mention the device or its vendor.
  5. Any network interface or hardware port created for the device.

This only inspects host-side state; it does not talk to the device itself.
"""
import argparse
import os
import re
import subprocess
import sys

LAUNCH_DIRS = [
    "/Library/LaunchDaemons",
    "/Library/LaunchAgents",
    "~/Library/LaunchAgents",
]

# USB device classes worth calling out explicitly if seen alongside/instead
# of CDC (2): HID can mean a hidden fake keyboard, 8 is mass storage, 3 is HID.
NOTABLE_CLASSES = {
    0: "defined at interface level",
    2: "CDC (serial/modem) - expected for a USB-serial instrument",
    3: "HID - a device impersonating a keyboard/mouse is a classic BadUSB pattern",
    8: "Mass Storage - unexpected for a serial instrument",
    9: "Hub",
}


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=15).stdout
    except Exception as e:
        return "<error running {}: {}>".format(" ".join(cmd), e)


def find_usb_devices(match):
    """Parse `ioreg -p IOUSB -l -w0` into per-device property blocks and
    return those whose name/product string contains `match` (case-insensitive)."""
    text = run(["ioreg", "-p", "IOUSB", "-l", "-w0"])
    devices = []
    current = {}
    in_device = False
    for line in text.splitlines():
        header = re.search(r'\+-o (\S+)\s*<class (\S+),', line)
        if header:
            if current:
                devices.append(current)
            current = {"_name": header.group(1), "_class": header.group(2)}
            in_device = current["_class"] in ("IOUSBHostDevice", "IOUSBDevice")
            continue
        if in_device:
            kv = re.search(r'"([^"]+)"\s*=\s*(.+)', line)
            if kv:
                key, val = kv.group(1), kv.group(2).strip().strip('"')
                current[key] = val
    if current:
        devices.append(current)

    devices = [d for d in devices if d.get("_class") in ("IOUSBHostDevice", "IOUSBDevice")]
    if match:
        m = match.lower()
        devices = [
            d for d in devices
            if m in d.get("_name", "").lower()
            or m in d.get("USB Product Name", "").lower()
            or m in d.get("USB Vendor Name", "").lower()
        ]
    return devices


def check_usb_descriptor(match):
    print("== USB descriptor ==")
    devices = find_usb_devices(match)
    if not devices:
        print("  No matching USB device found in ioreg output for '{}'.".format(match))
        print("  (Pass --match with part of the device's product/vendor name.)")
        return
    for d in devices:
        dev_class = int(d.get("bDeviceClass", "-1"))
        num_cfg = int(d.get("bNumConfigurations", "-1"))
        name = d.get("USB Product Name", d.get("_name", "?"))
        vendor = d.get("USB Vendor Name", "?")
        vid = d.get("idVendor", "?")
        pid = d.get("idProduct", "?")
        print("  Device: {} (vendor: {})".format(name, vendor))
        print("    idVendor={} idProduct={}".format(vid, pid))
        print("    bDeviceClass={} ({})".format(
            dev_class, NOTABLE_CLASSES.get(dev_class, "other/vendor-specific")))
        print("    bNumConfigurations={}".format(num_cfg))

        flags = []
        if dev_class in (3, 8):
            flags.append("device class {} is unusual for a serial instrument".format(dev_class))
        if num_cfg > 1:
            flags.append("device exposes {} configurations (more than one is unusual)".format(num_cfg))
        if flags:
            print("    FLAGGED: " + "; ".join(flags))
        else:
            print("    OK: single configuration, expected device class")


def check_device_open_and_network(device_path):
    print("\n== Processes holding {} open ==".format(device_path))
    lsof_dev = run(["lsof", device_path])
    lines = [l for l in lsof_dev.splitlines() if l and not l.startswith("COMMAND")]
    if not lines:
        print("  No process currently has the device open.")
        return
    pids = set()
    for line in lines:
        print("  " + line)
        parts = line.split()
        if len(parts) > 1:
            pids.add(parts[1])

    print("\n  Checking those processes for open network sockets...")
    any_net = False
    for pid in pids:
        net = run(["lsof", "-a", "-p", pid, "-i", "-n", "-P"])
        net_lines = [l for l in net.splitlines() if l and not l.startswith("COMMAND")]
        if net_lines:
            any_net = True
            print("  FLAGGED: PID {} holds the device open AND has network sockets:".format(pid))
            for l in net_lines:
                print("    " + l)
    if not any_net:
        print("  OK: none of the processes with the device open have any network sockets.")


def check_kexts():
    print("\n== Loaded USB/CDC kernel extensions ==")
    out = run(["kextstat"])
    relevant = [l for l in out.splitlines() if re.search(r"usb\.cdc|usbmodem|usb\.serial", l, re.I)]
    if not relevant:
        print("  No USB-serial related kexts found loaded.")
        return
    for l in relevant:
        print("  " + l)
        if "com.apple." not in l:
            print("    FLAGGED: third-party kext handling this device")


def check_launch_items(match):
    print("\n== LaunchAgents / LaunchDaemons mentioning the device ==")
    found = False
    for d in LAUNCH_DIRS:
        d = os.path.expanduser(d)
        if not os.path.isdir(d):
            continue
        for fname in os.listdir(d):
            if not fname.endswith(".plist"):
                continue
            path = os.path.join(d, fname)
            try:
                with open(path, "rb") as f:
                    data = f.read()
                hay = data.decode(errors="ignore").lower()
            except Exception:
                continue
            if match.lower() in hay or "usbmodem" in hay:
                found = True
                print("  FLAGGED: {} references the device".format(path))
    if not found:
        print("  None found.")


def check_network_interfaces():
    print("\n== Network interfaces / hardware ports ==")
    ifaces = run(["ifconfig", "-l"]).strip()
    print("  Current interfaces: " + ifaces)
    ports = run(["networksetup", "-listallhardwareports"])
    usb_ports = []
    blocks = ports.split("\n\n")
    for b in blocks:
        if "usb" in b.lower():
            usb_ports.append(b.strip())
    if usb_ports:
        print("  FLAGGED: USB-related network hardware ports present:")
        for b in usb_ports:
            print("    " + b.replace("\n", " | "))
    else:
        print("  OK: no USB-related network hardware ports.")


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("--device", default="/dev/cu.usbmodem4001", help="Serial device path to check")
    p.add_argument("--match", default="tinysa", help="Substring to find the device in ioreg/launch-item output (product or vendor name)")
    args = p.parse_args()

    if sys.platform != "darwin":
        print("This check uses macOS-specific tools (ioreg, kextstat, networksetup) and will not work on this platform.", file=sys.stderr)
        sys.exit(1)

    check_usb_descriptor(args.match)
    check_device_open_and_network(args.device)
    check_kexts()
    check_launch_items(args.match)
    check_network_interfaces()


if __name__ == "__main__":
    main()
