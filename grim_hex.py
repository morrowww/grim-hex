#!/usr/bin/env python3
"""
GRIM-HEX // Read-Only Binary Hex Inspector, Magic-Signature Decoder,
Byte-Class Heatmap & Sliding-Window Shannon Entropy Visualizer.
"""

from __future__ import annotations

import argparse
import http.server
import json
import math
import os
import socketserver
from collections import Counter
from typing import Any, Dict, List, Optional


SIGNATURES = [
    (b"\x89PNG\r\n\x1a\n", "PNG Image"),
    (b"\xff\xd8\xff", "JPEG Image"),
    (b"%PDF-", "PDF Document"),
    (b"PK\x03\x04", "ZIP Archive"),
    (b"SQLite format 3\x00", "SQLite 3 Database"),
    (b"\x7fELF", "ELF Binary"),
    (b"\xcf\xfa\xed\xfe", "Mach-O 64-bit Binary"),
    (b"MZ", "PE/COFF Executable"),
]


def entropy(block: bytes) -> float:
    if not block:
        return 0.0
    c = Counter(block)
    n = len(block)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def detect_magic(data: bytes) -> str:
    for sig, name in SIGNATURES:
        if data.startswith(sig):
            return name
    return "Unknown / Custom Binary"


def format_hexdump(data: bytes, max_bytes: int = 256) -> List[Dict[str, str]]:
    rows = []
    sliced = data[:max_bytes]
    for off in range(0, len(sliced), 16):
        chunk = sliced[off : off + 16]
        hex_part = " ".join(f"{b:02x}" for b in chunk)
        asc_part = "".join(chr(b) if 32 <= b <= 126 else "." for b in chunk)
        rows.append({"offset": f"0x{off:08x}", "hex": hex_part, "ascii": asc_part})
    return rows


def inspect_bytes(data: bytes, name: str = "sample.bin") -> Dict[str, Any]:
    win = max(16, len(data) // 24) if data else 16
    curve = [round(entropy(data[i : i + win]), 3) for i in range(0, len(data), win)][:24]
    null_bytes = data.count(0)
    printable = sum(1 for b in data if 32 <= b <= 126)
    high_bytes = sum(1 for b in data if b >= 128)
    return {
        "file": name,
        "size": len(data),
        "signature": detect_magic(data),
        "entropy": round(entropy(data), 4),
        "entropy_curve": curve,
        "byte_classes": {
            "null": null_bytes,
            "printable_ascii": printable,
            "control": len(data) - null_bytes - printable - high_bytes,
            "high_bit_0x80_0xff": high_bytes,
        },
        "hexdump": format_hexdump(data, 256),
    }


def serve_ui(report: Dict[str, Any], port: int) -> None:
    web_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "web")
    payload = json.dumps(report).encode("utf-8")

    class Handler(http.server.SimpleHTTPRequestHandler):
        def __init__(self, *args, **kwargs):
            super().__init__(*args, directory=web_dir, **kwargs)

        def do_GET(self):
            if self.path == "/api/inspect":
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(payload)))
                self.end_headers()
                self.wfile.write(payload)
                return
            super().do_GET()

    print(f"\033[38;2;0;255;120m[GRIM-HEX] Matrix Binary Workbench live at http://127.0.0.1:{port}\033[0m")
    with socketserver.TCPServer(("127.0.0.1", port), Handler) as httpd:
        httpd.serve_forever()


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Grim-Hex — Binary Hex, Magic Signature & Entropy Workbench")
    parser.add_argument("file", nargs="?", help="Local file to inspect (omit for demo sample)")
    parser.add_argument("--ui", action="store_true")
    parser.add_argument("--port", type=int, default=8446)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args(argv)

    if args.file:
        with open(args.file, "rb") as f:
            rep = inspect_bytes(f.read(), os.path.basename(args.file))
    else:
        demo = b"\x89PNG\r\n\x1a\n" + b"GRIM-HEX-DEMO-HEADER\x00\x00\x00\x00" + bytes((i * 59 + 17) & 0xFF for i in range(384))
        rep = inspect_bytes(demo, "demo-artifact.png")

    if args.ui:
        serve_ui(rep, args.port)
    elif args.json:
        print(json.dumps(rep, indent=2))
    else:
        print(f"\033[38;2;0;255;120mGRIM-HEX v1.1 // BINARY HEX & ENTROPY PROFILER\033[0m")
        print(f"File: {rep['file']} ({rep['size']} bytes) | Magic: {rep['signature']} | Entropy: {rep['entropy']} bits/byte")
        for row in rep["hexdump"][:10]:
            print(f"  \033[38;2;0;240;255m{row['offset']}\033[0m  {row['hex']:47s}  |{row['ascii']}|")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
