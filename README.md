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

## Version History

| Version | Date | Highlights & Feature Additions |
| :--- | :--- | :--- |
| **`v2.0.0`** | `2026-02` | Upgraded Matrix Web Hex Inspector with synchronized sliding-window entropy chart, live offset search, and dark HUD theme. |
| **`v1.5.0`** | `2024-08` | Expanded embedded magic-byte signature database (archives, certificates, ELF/Mach-O/PE, SQLite, PCAP) for carving detection. |
| **`v1.0.0`** | `2023-03` | First stable release: read-only canonical hex+ASCII inspector, 256-byte sliding-window entropy visualizer, and Web UI. |
| **`v0.6.0`** | `2021-12` | Added ANSI colorized byte-class highlighting (nulls, printable ASCII, high-byte binary) for terminal inspection. |
| **`v0.1.0`** | `2020-10` | Initial pure-Python hex dump formatter and file-header signature matcher. |

## License

MIT
