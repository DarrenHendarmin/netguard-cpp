#pragma once

#include "netguard/types.hpp"
#include <cstdint>
#include <optional>
#include <span>

namespace netguard {

class PacketParser {
public:
    // Parses raw Ethernet II frame bytes into structured PacketMetadata
    static std::optional<PacketMetadata> parse_ethernet_frame(
        std::span<const uint8_t> frame,
        std::chrono::system_clock::time_point ts = std::chrono::system_clock::now());

private:
    static std::string format_mac(std::span<const uint8_t, 6> mac);
    static std::string format_ipv4(uint32_t ip_net_order);
};

} // namespace netguard
