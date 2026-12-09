#include "netguard/detector_engine.hpp"
#include "netguard/packet_parser.hpp"
#include <cassert>
#include <iostream>
#include <vector>

using namespace netguard;

namespace {

std::vector<uint8_t> make_arp_reply(const uint8_t mac[6], uint32_t ip) {
    std::vector<uint8_t> f(42, 0);
    f[12] = 0x08; f[13] = 0x06;
    f[20] = 0x00; f[21] = 0x02;
    for (int i = 0; i < 6; ++i) f[22 + i] = mac[i];
    f[28] = (ip >> 24) & 0xFF; f[29] = (ip >> 16) & 0xFF;
    f[30] = (ip >> 8) & 0xFF;  f[31] = ip & 0xFF;
    return f;
}

} // namespace

int main() {
    DetectionConfig cfg;
    cfg.port_scan_threshold = 5;
    cfg.syn_flood_threshold = 10;
    DetectorEngine engine(cfg);

    auto t0 = std::chrono::system_clock::now();

    uint8_t legit_mac[6] = {0xaa, 0xbb, 0xcc, 0x00, 0x00, 0x01};
    uint8_t rogue_mac[6] = {0xde, 0xad, 0xbe, 0xef, 0x00, 0x02};
    uint32_t gateway_ip = (192u << 24) | (168u << 16) | (1u << 8) | 1u;

    auto p1 = PacketParser::parse_ethernet_frame(make_arp_reply(legit_mac, gateway_ip), t0);
    assert(p1.has_value());
    assert(engine.inspect(*p1).empty());

    auto p2 = PacketParser::parse_ethernet_frame(make_arp_reply(rogue_mac, gateway_ip), t0);
    assert(p2.has_value());
    auto arp_alerts = engine.inspect(*p2);
    assert(arp_alerts.size() == 1);
    assert(arp_alerts[0].rule_name == "ARP_SPOOFING_DETECTED");

    bool scan_detected = false;
    for (uint16_t port = 100; port < 106; ++port) {
        PacketMetadata syn;
        syn.timestamp = t0;
        syn.protocol = Protocol::TCP;
        syn.src_ip = "10.10.10.5";
        syn.dst_ip = "10.10.10.20";
        syn.dst_port = port;
        syn.tcp_flags = TCP_SYN;
        for (const auto& a : engine.inspect(syn)) {
            if (a.rule_name == "TCP_PORT_SCAN") scan_detected = true;
        }
    }
    assert(scan_detected);

    std::cout << "All NetGuard unit tests passed!\n";
    return 0;
}
