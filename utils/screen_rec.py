#!/usr/bin/env python3
"""Cross-platform screen recorder (macOS, Linux, Windows).

Dependencies (not in the standard library):
    pip install mss opencv-python numpy

Usage:
    python screen_rec.py                       # record until Ctrl+C
    python screen_rec.py --duration 30          # record for 30 seconds
    python screen_rec.py -o out.mp4 --fps 30    # custom output / fps
    python screen_rec.py --monitor 2            # record a specific monitor

Platform notes:
    - macOS: the process running this script (Terminal, iTerm, your IDE, ...)
      must be granted "Screen Recording" permission in
      System Settings -> Privacy & Security -> Screen Recording, otherwise
      captured frames will be black.
    - Linux: requires an active X11 display (Wayland support in `mss`
      depends on your compositor/session). Make sure $DISPLAY is set.
    - Windows: no extra setup needed.
"""

import argparse
import datetime
import sys
import time

try:
    import numpy as np
except ImportError:
    np = None

try:
    import cv2
except ImportError:
    cv2 = None

try:
    import mss
except ImportError:
    mss = None


def check_dependencies():
    missing = [name for name, mod in (("mss", mss), ("opencv-python", cv2), ("numpy", np)) if mod is None]
    if missing:
        print(f"Missing required package(s): {', '.join(missing)}", file=sys.stderr)
        print("Install them with: pip install mss opencv-python numpy", file=sys.stderr)
        sys.exit(1)


def parse_args():
    parser = argparse.ArgumentParser(description="Record the screen to a video file.")
    default_name = datetime.datetime.now().strftime("screen_rec_%Y%m%d_%H%M%S.mp4")
    parser.add_argument("-o", "--output", default=default_name, help="Output video file path (default: %(default)s)")
    parser.add_argument("--fps", type=float, default=15.0, help="Target frames per second (default: 15)")
    parser.add_argument(
        "--monitor",
        type=int,
        default=1,
        help="Monitor index to capture (1 = primary monitor, 0 = all monitors combined). Default: 1",
    )
    parser.add_argument(
        "--duration",
        type=float,
        default=None,
        help="Recording duration in seconds. If omitted, records until Ctrl+C.",
    )
    return parser.parse_args()


def main():
    check_dependencies()
    args = parse_args()

    if args.fps <= 0:
        print("--fps must be greater than 0", file=sys.stderr)
        sys.exit(1)

    with mss.mss() as sct:
        if args.monitor < 0 or args.monitor >= len(sct.monitors):
            print(
                f"--monitor {args.monitor} is out of range (0-{len(sct.monitors) - 1} available)",
                file=sys.stderr,
            )
            sys.exit(1)
        monitor = sct.monitors[args.monitor]
        width, height = monitor["width"], monitor["height"]

        fourcc = cv2.VideoWriter_fourcc(*"mp4v")
        writer = cv2.VideoWriter(args.output, fourcc, args.fps, (width, height))
        if not writer.isOpened():
            print(f"Failed to open output file for writing: {args.output}", file=sys.stderr)
            sys.exit(1)

        print(f"Recording monitor {args.monitor} ({width}x{height}) at {args.fps} fps to '{args.output}'")
        print("Press Ctrl+C to stop." if args.duration is None else f"Recording for {args.duration} seconds...")

        frame_interval = 1.0 / args.fps
        start_time = time.monotonic()
        next_frame_time = start_time
        frame_count = 0

        try:
            while True:
                now = time.monotonic()
                if args.duration is not None and (now - start_time) >= args.duration:
                    break

                frame = sct.grab(monitor)
                image = np.array(frame)
                bgr_image = cv2.cvtColor(image, cv2.COLOR_BGRA2BGR)
                writer.write(bgr_image)
                frame_count += 1

                next_frame_time += frame_interval
                sleep_time = next_frame_time - time.monotonic()
                if sleep_time > 0:
                    time.sleep(sleep_time)
                else:
                    next_frame_time = time.monotonic()
        except KeyboardInterrupt:
            print("\nStopping recording...")
        finally:
            writer.release()

        elapsed = time.monotonic() - start_time
        print(f"Saved {frame_count} frames ({elapsed:.1f}s) to '{args.output}'")


if __name__ == "__main__":
    main()
