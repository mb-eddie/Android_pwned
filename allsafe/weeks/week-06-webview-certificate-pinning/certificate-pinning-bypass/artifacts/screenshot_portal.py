#!/usr/bin/env python3
"""Capture the current desktop via the GNOME/XDG Screenshot portal.

The Waydroid Android window is rendered inside the host Wayland session; in this
environment `adb exec-out screencap` returns an empty file, so screenshots are
taken with the freedesktop portal and (optionally) cropped to the Waydroid
window below the GNOME top panel.

Usage:
    # Capture live desktop to a PNG (optionally crop the top panel)
    ./screenshot_portal.py OUT.png [--crop-top 29]

    # Crop an already captured desktop image to the device area
    ./screenshot_portal.py --from-file IN.png OUT.png --crop-top 29
"""
from __future__ import annotations

import argparse
import os
import shutil
import sys
import urllib.parse

import dbus
from dbus.mainloop.glib import DBusGMainLoop
from gi.repository import GLib


def capture_portal(destination: str, timeout_ms: int = 10000) -> None:
    DBusGMainLoop(set_as_default=True)
    bus = dbus.SessionBus()
    loop = GLib.MainLoop()
    result: dict = {}

    def on_signal(*args, **kwargs):
        if len(args) >= 2 and isinstance(args[0], dbus.UInt32):
            result["resp"] = args
            loop.quit()

    bus.add_signal_receiver(
        on_signal,
        dbus_interface="org.freedesktop.portal.Request",
        signal_name="Response",
    )
    obj = bus.get_object("org.freedesktop.portal.Desktop", "/org/freedesktop/portal/desktop")
    iface = dbus.Interface(obj, "org.freedesktop.portal.Screenshot")
    iface.Screenshot("", {"interactive": dbus.Boolean(False)})
    GLib.timeout_add(timeout_ms, lambda: (loop.quit(), False)[1])
    loop.run()
    if "resp" not in result:
        raise SystemExit("no response from xdg-desktop-portal Screenshot")
    _resp_code, results = result["resp"]
    uri = str(results.get("uri", ""))
    if not uri:
        raise SystemExit("portal returned no screenshot URI")
    src = urllib.parse.unquote(urllib.parse.urlparse(uri).path)
    shutil.copyfile(src, destination)
    print(f"{destination} {os.path.getsize(destination)}")


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("output", help="Output PNG path")
    parser.add_argument("--from-file", help="Crop existing PNG instead of capturing")
    parser.add_argument("--crop-top", type=int, default=0, help="Pixels to remove from top")
    args = parser.parse_args()

    if args.from_file:
        source = args.from_file
    else:
        capture_portal(args.output)
        source = args.output

    if args.crop_top > 0:
        from PIL import Image

        image = Image.open(source)
        width, height = image.size
        if args.crop_top >= height:
            raise SystemExit(f"invalid --crop-top {args.crop_top} for height {height}")
        cropped = image.crop((0, args.crop_top, width, height))
        cropped.save(args.output)
        print(f"cropped {args.output} {cropped.size[0]}x{cropped.size[1]}")


if __name__ == "__main__":
    main()
