#!/usr/bin/env python3
"""Render a QR code PNG from text read on stdin.

Used for LINE QR login from a phone: Muse sends the PNG in chat, the user
saves it to the photo library and reads it from LINE's QR reader library.
The text (a login URL with a secret) comes via stdin, never argv, and the
caller deletes the PNG as soon as login finishes or expires.
Usage: qr_png.py <output.png> < url.txt
"""
import json
import subprocess
import sys
from pathlib import Path

from PIL import Image, ImageDraw

APP = Path(__file__).resolve().parent.parent / "app"
UQR = APP / "node_modules" / "uqr" / "dist" / "index.mjs"


def matrix(text: str):
    code = (
        f"import {{ encode }} from {json.dumps(str(UQR))};"
        "let s='';process.stdin.on('data',d=>s+=d).on('end',()=>{"
        "const {data,size}=encode(s.trim(),{ecc:'M',border:2});"
        "process.stdout.write(JSON.stringify({data,size}));});"
    )
    out = subprocess.run(
        ["node", "--input-type=module", "-e", code],
        input=text, capture_output=True, text=True, check=True,
    )
    return json.loads(out.stdout)


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: qr_png.py <output.png> < url.txt", file=sys.stderr)
        return 2
    text = sys.stdin.read().strip()
    if not text:
        print("empty input", file=sys.stderr)
        return 2
    m = matrix(text)
    data, size = m["data"], m["size"]
    scale = 12
    img = Image.new("RGB", (size * scale, size * scale), "white")
    draw = ImageDraw.Draw(img)
    for y, row in enumerate(data):
        for x, filled in enumerate(row):
            if filled:
                draw.rectangle(
                    [x * scale, y * scale, (x + 1) * scale - 1, (y + 1) * scale - 1],
                    fill="black",
                )
    img.save(sys.argv[1])
    print(f"{sys.argv[1]} {img.width}x{img.height}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
