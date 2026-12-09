#include "netguard/packet_parser.hpp"
#include <cstdio>

namespace netguard {

namespace {
uint16_t read_be16(const uint8_t* p) {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | p[1]);
}

uint32_t read_be32(const uint8_t* p) {
    return (static_cast<uint32_t>(p[0]) << 24) |
           (static_cast<uint32_t>(p[1]) << 16) |
           (static_cast<uint32_t>(p[2]) << 8)  |
           static_cast<uint32_t>(p[3]);
}
} // namespace

std::string PacketParser::format_mac(std::span<const uint8_t, 6> mac) {
    char buf[18];
    std::snprintf(buf, sizeof(buf), "%02x:%02x:%02x:%02x:%02x:%02x",
                  mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
    return std::string(buf);
}

std::string PacketParser::format_ipv4(uint32_t ip) {
    char buf[16];
    std::snprintf(buf, sizeof(buf), "%u.%u.%u.%u",
                  (ip >> 24) & 0xFF, (ip >> 16) & 0xFF,
                  (ip >> 8) & 0xFF, ip & 0xFF);
    return std::string(buf);
}

std::optional<PacketMetadata> PacketParser::parse_ethernet_frame(
    std::span<const uint8_t> frame,
    std::chrono::system_clock::time_point ts) {
    // Minimum Ethernet II header is 14 bytes
    if (frame.size() < 14) {
        return std::nullopt;
    }

    PacketMetadata meta;
    meta.timestamp = ts;
    meta.dst_mac = format_mac(frame.subspan<0, 6>());
    meta.src_mac = format_mac(frame.subspan<6, 6>());

    uint16_t ethertype = read_be16(frame.data() + 12);
    auto payload = frame.subspan(14);

    // ARP (0x0806)
    if (ethertype == 0x0806) {
        if (payload.size() < 28) return std::nullopt;
        meta.protocol = Protocol::ARP;
        meta.arp_opcode = read_be16(payload.data() + 6);
        meta.src_mac = format_mac(payload.subspan<8, 6>());
        meta.src_ip = format_ipv4(read_be32(payload.data() + 14));
        meta.dst_ip = format_ipv4(read_be32(payload.data() + 24));
        return meta;
    }

    // IPv4 (0x0800)
    if (ethertype != 0x0800 || payload.size() < 20) {
        return std::nullopt;
    }

    uint8_t ihl = (payload[0] & 0x0F) * 4;
    if (ihl < 20 || payload.size() < ihl) {
        return std::nullopt;
    }

    uint8_t proto = payload[9];
    meta.src_ip = format_ipv4(read_be32(payload.data() + 12));
    meta.dst_ip = format_ipv4(read_be32(payload.data() + 16));

    auto l4 = payload.subspan(ihl);

    if (proto == 6) { // TCP
        if (l4.size() < 20) return std::nullopt;
        meta.protocol = Protocol::TCP;
        meta.src_port = read_be16(l4.data());
        meta.dst_port = read_be16(l4.data() + 2);
        uint8_t data_offset = ((l4[12] >> 4) & 0x0F) * 4;
        meta.tcp_flags = l4[13];
        meta.payload_size = (l4.size() > data_offset) ? (l4.size() - data_offset) : 0;
        return meta;
    }

    if (proto == 17) { // UDP
        if (l4.size() < 8) return std::nullopt;
        meta.protocol = Protocol::UDP;
        meta.src_port = read_be16(l4.data());
        meta.dst_port = read_be16(l4.data() + 2);
        meta.payload_size = l4.size() - 8;
        return meta;
    }

    if (proto == 1) { // ICMP
        meta.protocol = Protocol::ICMP;
        meta.payload_size = l4.size();
        return meta;
    }

    return meta;
}

} // namespace netguard
