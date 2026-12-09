# NetGuard C++ — High-Performance Network Intrusion & Packet Analyzer

[![C++20](https://img.shields.io/badge/C%2B%2B-20-blue.svg)](https://en.cppreference.com/w/cpp/20)
[![CMake](https://img.shields.io/badge/CMake-3.20%2B-064F8C.svg)](https://cmake.org/)
[![Sanitizers](https://img.shields.io/badge/ASan%20%2B%20UBSan-Enabled-brightgreen.svg)]()

**NetGuard C++** is a lightweight, zero-dependency **C++20 Network Intrusion Detection System (NIDS)** and PCAP packet analyzer. Built for deterministic memory safety and low-latency inspection, it parses raw Ethernet II / IPv4 / TCP / UDP / ARP frames and detects active reconnaissance and denial-of-service patterns in real time.

---

## Key Features

- **Zero-Copy Frame Parsing (`std::span`)**: Safe bounds-checked parsing of Ethernet II, ARP, IPv4, TCP, and UDP headers without external `libpcap` dependencies.
- **Stateful Sliding-Window Detection Engine**:
  - **TCP SYN Flood Detection**: Tracks half-open `SYN` rates per source IP over configurable sliding time windows.
  - **Vertical & Horizontal Port Scan Detection**: Identifies rapid enumeration of distinct destination ports.
  - **Stealth TCP Scan Detection**: Flags malformed `Xmas` (`FIN+PSH+URG`) and `Null` (`0x00`) reconnaissance packets.
  - **ARP Spoofing / MITM Detection**: Monitors dynamic `IP -> MAC` bindings and triggers critical alerts on MAC address conflicts.
- **Thread-Safe Structured Alerting**: Outputs human-readable CLI alerts alongside machine-parsable JSON Lines (`alerts.jsonl`) for SIEM ingestion.
- **Memory-Safe CI Pipeline**: Verified with **AddressSanitizer (ASan)** and **UndefinedBehaviorSanitizer (UBSan)** via GitHub Actions.

---

## Architecture

```text
+-------------------+      +-------------------+      +---------------------+
|  PCAP Reader /    | ---> |   PacketParser    | ---> |   DetectorEngine    |
|  Synthetic Stream |      | (std::span L2-L4) |      | (Sliding Windows &  |
+-------------------+      +-------------------+      |  ARP State Table)   |
                                                      +----------+----------+
                                                                 |
                                                                 v
                                                      +---------------------+
                                                      |     AlertLogger     |
                                                      |  (CLI + JSONL SIEM) |
                                                      +---------------------+
```

---

## Quickstart

### Build & Run Locally
```bash
cmake -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build -j

# Run built-in synthetic attack simulation
./build/netguard --json alerts.jsonl

# Analyze an existing PCAP capture file
./build/netguard --pcap capture.pcap --json alerts.jsonl
```

### Run Unit Tests (with ASan & UBSan)
```bash
cmake -B build-debug -DNETGUARD_ENABLE_ASAN=ON
cmake --build build-debug -j
ctest --test-dir build-debug --output-on-failure
```

### Run via Docker
```bash
docker build -t netguard-cpp .
docker run --rm netguard-cpp
```

---

## Example Output

```text
[ALERT][HIGH] TCP_PORT_SCAN | 10.0.0.99 -> 192.168.1.10 | Probed 15 distinct ports in 5s window
[ALERT][CRITICAL] TCP_SYN_FLOOD | 10.0.0.99 -> 192.168.1.10 | 100 half-open SYNs in 5s window
[ALERT][HIGH] TCP_XMAS_SCAN | 10.0.0.99 -> 192.168.1.10 | Stealth TCP flag combination detected targeting port 443
```

---

## Future Roadmap
- [ ] Live Linux `AF_PACKET` raw socket capture mode
- [ ] IPv6 header & ICMPv6 neighbor discovery spoofing rules
- [ ] Lock-free ring buffer (`SPSC`) for multi-gigabit multi-core packet ingestion

## Author
**Stephanus Darren Hendarmin** — M.Sc. Informatics @ TU München | [GitHub](https://github.com/DarrenHendarmin)
