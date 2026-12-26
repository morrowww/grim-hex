# GRIM-HEX

> **Read-Only Binary Hex Inspector, Magic-Byte Signature Decoder & Sliding-Window Shannon Entropy Visualizer** — Matrix Web Workbench + CLI.

## Capabilities

- **Magic-Byte Fingerprinting**: Identifies PNG, JPEG, PDF, ZIP, SQLite 3, ELF, Mach-O, and PE/COFF containers.
- **Sliding-Window Entropy Curve**: Plots 0–8 bits/byte entropy across binary offsets to distinguish headers, code, and encrypted/compressed payloads.
- **Byte-Class Breakdown & Hex/ASCII View**: Summarizes null, control, printable ASCII, and high-bit byte ratios alongside a phosphor hex dump.

## Quick Start

```bash
python3 grim_hex.py
python3 grim_hex.py /path/to/file --ui --port 8446
python3 -m unittest -v
```

## License

MIT
