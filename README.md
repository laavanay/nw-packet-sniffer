# Packet Sniffer

Two implementations of the same packet sniffer — one in Python, one in C++. Both capture packets at the kernel level, parse protocol headers, and display real-time statistics.

## Implementations

| Implementation | Stack | Highlights |
|---|---|---|
| [**C++**](./packet-sniffer-cpp) | C++20 • libpcap • FTXUI | Interactive TUI, polymorphic IP parser, mutex-protected stats engine |
| [**Python**](./packet-sniffer-python) | Python 3.14 • Scapy • Rich | Producer-consumer threading, BPF filter builder, Matplotlib chart export |

## Quick Start

**C++ — high-performance interactive TUI:**

```bash
cd packet-sniffer-cpp
./install.sh
sudo ./build/release/packet-sniffer -i en0
```

**Python — scriptable with chart export:**

```bash
cd packet-sniffer-python
sudo .venv/bin/python3.14 -m packet_sniffer.main capture -i en0
```

Both require root or `CAP_NET_RAW` capability for packet capture.
