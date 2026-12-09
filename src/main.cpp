#include "netguard/alert_logger.hpp"
#include "netguard/detector_engine.hpp"
#include "netguard/packet_parser.hpp"
#include "netguard/pcap_reader.hpp"

#include <chrono>
#include <iostream>
#include <string>
#include <vector>

namespace {

std::vector<uint8_t> build_tcp_frame(uint32_t src_ip, uint32_t dst_ip,
                                     uint16_t src_port, uint16_t dst_port, uint8_t flags) {
    std::vector<uint8_t> f(54, 0);
    f[12] = 0x08; f[13] = 0x00;
    f[14] = 0x45;
    f[16] = 0x00; f[17] = 40;
    f[22] = 64;
    f[23] = 6;
    f[26] = (src_ip >> 24) & 0xFF; f[27] = (src_ip >> 16) & 0xFF;
    f[28] = (src_ip >> 8) & 0xFF;  f[29] = src_ip & 0xFF;
    f[30] = (dst_ip >> 24) & 0xFF; f[31] = (dst_ip >> 16) & 0xFF;
    f[32] = (dst_ip >> 8) & 0xFF;  f[33] = dst_ip & 0xFF;
    f[34] = (src_port >> 8) & 0xFF; f[35] = src_port & 0xFF;
    f[36] = (dst_port >> 8) & 0xFF; f[37] = dst_port & 0xFF;
    f[46] = 0x50;
    f[47] = flags;
    return f;
}

void run_demo(netguard::DetectorEngine& engine, netguard::AlertLogger& logger) {
    std::cout << "Running built-in synthetic attack simulation...\n";
    auto now = std::chrono::system_clock::now();
    uint32_t attacker = (10u << 24) | (0u << 16) | (0u << 8) | 99u;
    uint32_t victim   = (192u << 24) | (168u << 16) | (1u << 8) | 10u;

    for (uint16_t p = 1; p <= 120; ++p) {
        auto frame = build_tcp_frame(attacker, victim, 40000 + p, static_cast<uint16_t>(20 + (p % 30)), netguard::TCP_SYN);
        if (auto meta = netguard::PacketParser::parse_ethernet_frame(frame, now)) {
            for (const auto& alert : engine.inspect(*meta)) {
                logger.log(alert);
            }
        }
    }

    auto xmas = build_tcp_frame(attacker, victim, 55555, 443,
                                netguard::TCP_FIN | netguard::TCP_PSH | netguard::TCP_URG);
    if (auto meta = netguard::PacketParser::parse_ethernet_frame(xmas, now)) {
        for (const auto& alert : engine.inspect(*meta)) {
            logger.log(alert);
        }
    }
}

} // namespace

int main(int argc, char* argv[]) {
    std::string pcap_path;
    std::string json_out = "alerts.jsonl";

    for (int i = 1; i < argc; ++i) {
        std::string arg = argv[i];
        if (arg == "--pcap" && i + 1 < argc) {
            pcap_path = argv[++i];
        } else if (arg == "--json" && i + 1 < argc) {
            json_out = argv[++i];
        } else if (arg == "--help") {
            std::cout << "Usage: netguard [--pcap <file.pcap>] [--json <alerts.jsonl>]\n"
                      << "If --pcap is omitted, runs built-in synthetic intrusion simulation.\n";
            return 0;
        }
    }

    netguard::DetectorEngine engine;
    netguard::AlertLogger logger(json_out);

    auto start = std::chrono::steady_clock::now();

    if (pcap_path.empty()) {
        run_demo(engine, logger);
    } else {
        netguard::PcapReader reader(pcap_path);
        if (!reader.is_valid()) {
            std::cerr << "Error: Could not open valid PCAP file: " << pcap_path << "\n";
            return 1;
        }
        while (auto raw = reader.next_packet()) {
            if (auto meta = netguard::PacketParser::parse_ethernet_frame(raw->data, raw->timestamp)) {
                for (const auto& alert : engine.inspect(*meta)) {
                    logger.log(alert);
                }
            }
        }
    }

    auto elapsed = std::chrono::duration_cast<std::chrono::microseconds>(
                       std::chrono::steady_clock::now() - start).count();

    std::cout << "\n--- Summary ---\n"
              << "Packets inspected : " << engine.total_packets_inspected() << "\n"
              << "Alerts triggered  : " << engine.total_alerts_triggered() << "\n"
              << "Processing time   : " << elapsed << " us\n"
              << "JSON alert log    : " << json_out << "\n";
    return 0;
}
