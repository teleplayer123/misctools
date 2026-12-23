# /// script
# requires-python = ">=3.9"
# dependencies = ["pyserial", "pillow"]
# ///
"""
Configure a tinySA Ultra (ZS407, firmware tinySA4_v1.4-201) over its USB
serial console: tune it to a Wi-Fi band/channel/width and turn on the
waterfall display.

Run with uv, which handles the virtual environment and dependencies:
    uv run tinysa_tool.py --band 5 --channel 100 --width 80
"""
import argparse
import sys
import time

import serial
from PIL import Image

DEFAULT_PORT = "/dev/cu.usbmodem4001"
BAUD = 115200

# Capture resolution for the tinySA Ultra's screen.
CAPTURE_W, CAPTURE_H = 480, 320

# Pixel patch inside the DISPLAY submenu where the WATER FALL checkbox is
# drawn, empirically located on this firmware/resolution: solid black when
# checked (ON), light gray (~224,228,224) when empty (OFF).
WATERFALL_CHECKBOX_PATCH = (405, 44, 411, 50)  # x0, y0, x1, y1 (inclusive-ish)

VALID_WIDTHS = {
    "2.4": {20, 40},
    "5": {20, 40, 80, 160},
    "6": {20, 40, 80, 160, 320},
}


def band_2g_center_freq_mhz(channel, width):
    if not (1 <= channel <= 13):
        raise ValueError("2.4GHz channel must be 1-13, got {}".format(channel))
    freq = 2407 + 5 * channel
    if width == 20:
        return freq
    # 40MHz: bond with the secondary channel above for 1-7, below for 8-13.
    if channel <= 7:
        return freq + 10
    return freq - 10


# Contiguous 20MHz-channel segments of the 5GHz band (start, end, step 4).
# The band has real gaps (64->100, 144->149), so wide channels can only be
# formed from channels within the same segment.
SEGMENTS_5G = [(36, 64), (100, 144), (149, 177)]


def band_5g_center_freq_mhz(channel, width):
    freq = 5000 + 5 * channel
    if width == 20:
        if not any(seg_start <= channel <= seg_end and (channel - seg_start) % 4 == 0
                   for seg_start, seg_end in SEGMENTS_5G):
            raise ValueError("Invalid 5GHz channel: {}".format(channel))
        return freq

    group_size = width // 20  # number of 20MHz channels bonded together
    for seg_start, seg_end in SEGMENTS_5G:
        if seg_start <= channel <= seg_end and (channel - seg_start) % 4 == 0:
            seg_channel_count = (seg_end - seg_start) // 4 + 1
            local_idx = (channel - seg_start) // 4
            group_index = local_idx // group_size
            if (group_index + 1) * group_size > seg_channel_count:
                raise ValueError(
                    "Channel {} cannot form a {}MHz-wide block in its 5GHz segment"
                    .format(channel, width))
            group_start_local = group_index * group_size
            center_local = group_start_local + (group_size - 1) / 2
            center_channel = seg_start + center_local * 4
            return int(5000 + 5 * center_channel)
    raise ValueError("Invalid 5GHz channel: {}".format(channel))


# The 6GHz band is a single contiguous run of channels 1..233 (step 4), so
# center frequencies follow a clean formula with no gap table needed.
def band_6g_center_freq_mhz(channel, width):
    if not (1 <= channel <= 233 and (channel - 1) % 4 == 0):
        raise ValueError("Invalid 6GHz channel: {}".format(channel))
    group_size = width // 20
    local_idx = (channel - 1) // 4
    group_index = local_idx // group_size
    group_start_local = group_index * group_size
    center_local = group_start_local + (group_size - 1) / 2
    center_channel = 1 + center_local * 4
    if center_channel + (group_size - 1) * 2 > 233:
        raise ValueError(
            "Channel {} cannot form a {}MHz-wide block within the 6GHz band"
            .format(channel, width))
    return int(5950 + 5 * center_channel)


def compute_center_and_span(band, channel, width):
    if width not in VALID_WIDTHS[band]:
        raise ValueError(
            "Invalid width {}MHz for {}GHz band. Valid widths: {}"
            .format(width, band, sorted(VALID_WIDTHS[band])))
    if band == "2.4":
        center = band_2g_center_freq_mhz(channel, width)
    elif band == "5":
        center = band_5g_center_freq_mhz(channel, width)
    elif band == "6":
        center = band_6g_center_freq_mhz(channel, width)
    else:
        raise ValueError("Unknown band: {}".format(band))
    return center, width


class TinySA:
    def __init__(self, port, baud=BAUD, timeout=2):
        self.ser = serial.Serial(port, baud, timeout=timeout)
        time.sleep(0.2)
        self.ser.read(self.ser.in_waiting or 1)  # drain any startup banner

    def close(self):
        self.ser.close()

    def send(self, cmd, wait=0.4):
        self.ser.reset_input_buffer()
        self.ser.write((cmd + "\r").encode())
        time.sleep(wait)
        return self.ser.read(self.ser.in_waiting or 1).decode(errors="replace")

    def capture(self):
        self.ser.reset_input_buffer()
        self.ser.write(b"capture\r")
        time.sleep(0.3)
        raw = self.ser.read(self.ser.in_waiting or 1)
        nl = raw.find(b"\n")
        buf = raw[nl + 1:] if nl != -1 else b""
        needed = CAPTURE_W * CAPTURE_H * 2
        while len(buf) < needed:
            chunk = self.ser.read(needed - len(buf))
            if not chunk:
                break
            buf += chunk
        if len(buf) < needed:
            raise RuntimeError(
                "Short screen capture: got {} of {} bytes".format(len(buf), needed))
        img = Image.new("RGB", (CAPTURE_W, CAPTURE_H))
        px = img.load()
        for i in range(CAPTURE_W * CAPTURE_H):
            hi, lo = buf[i * 2], buf[i * 2 + 1]
            val = (hi << 8) | lo
            r, g, b = (val >> 11) & 0x1F, (val >> 5) & 0x3F, val & 0x1F
            px[i % CAPTURE_W, i // CAPTURE_W] = (r << 3, g << 2, b << 3)
        time.sleep(0.1)
        self.ser.read(self.ser.in_waiting or 1)
        return img

    def waterfall_is_checked(self):
        """Open the DISPLAY menu (item 6), read the WATER FALL checkbox, then
        close the menu again (BACK, item 10) so the device is back at the
        live view and the next `menu` command starts fresh from the root."""
        self.send("menu 6", wait=0.8)
        img = self.capture()
        x0, y0, x1, y1 = WATERFALL_CHECKBOX_PATCH
        pixels = [img.getpixel((x, y)) for x in range(x0, x1) for y in range(y0, y1)]
        # The checkmark is a thin dark stroke inside an otherwise light box, so
        # look for any sufficiently dark pixel rather than averaging the patch.
        checked = any(sum(p) < 150 for p in pixels)
        self.send("menu 6 10", wait=0.8)  # DISPLAY -> BACK, close menu cleanly
        return checked

    def ensure_waterfall_on(self, max_attempts=5):
        for attempt in range(1, max_attempts + 1):
            if self.waterfall_is_checked():
                return True
            self.send("menu 6 2", wait=0.8)  # DISPLAY -> WATER FALL: toggle
            self.send("menu 6 10", wait=0.8)  # DISPLAY -> BACK, close menu cleanly
        return self.waterfall_is_checked()


def parse_args():
    p = argparse.ArgumentParser(description="Configure a tinySA Ultra to a Wi-Fi band/channel/width with waterfall on.")
    p.add_argument("--band", required=True, choices=["2.4", "5", "6"], help="Wi-Fi band")
    p.add_argument("--channel", required=True, type=int, help="Wi-Fi channel number")
    p.add_argument("--width", required=True, type=int, help="Channel width in MHz")
    p.add_argument("--port", default=DEFAULT_PORT, help="Serial device path (default: {})".format(DEFAULT_PORT))
    return p.parse_args()


def main():
    args = parse_args()

    try:
        center_mhz, span_mhz = compute_center_and_span(args.band, args.channel, args.width)
    except ValueError as e:
        print("Error: {}".format(e), file=sys.stderr)
        sys.exit(1)

    print("Band {}GHz channel {} width {}MHz -> center {}MHz, span {}MHz"
          .format(args.band, args.channel, args.width, center_mhz, span_mhz))

    tsa = TinySA(args.port)
    try:
        print(tsa.send("sweep center {}M".format(center_mhz)).strip())
        print(tsa.send("sweep span {}M".format(span_mhz)).strip())

        if tsa.ensure_waterfall_on():
            print("Waterfall display: ON")
        else:
            print("Warning: could not confirm waterfall was enabled after several attempts", file=sys.stderr)
            sys.exit(2)
    finally:
        tsa.close()


if __name__ == "__main__":
    main()
