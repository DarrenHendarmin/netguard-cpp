#pragma once

#include <chrono>
#include <cstdint>
#include <string>

namespace netguard {

enum class Protocol : uint8_t {
    UNKNOWN = 0,
    TCP = 6,
    UDP = 17,
    ICMP = 1,
    ARP = 254
};

enum class Severity {
    LOW,
    MEDIUM,
    HIGH,
    CRITICAL
};

struct PacketMetadata {
    std::chrono::system_clock::time_point timestamp;
    std::string src_mac;
    std::string dst_mac;
    std::string src_ip;
    std::string dst_ip;
    uint16_t src_port{0};
    uint16_t dst_port{0};
    Protocol protocol{Protocol::UNKNOWN};
    uint8_t tcp_flags{0};
    uint16_t arp_opcode{0}; // 1 = Request, 2 = Reply
    size_t payload_size{0};
};

struct SecurityAlert {
    std::chrono::system_clock::time_point timestamp;
    Severity severity;
    std::string rule_name;
    std::string src_ip;
    std::string dst_ip;
    std::string details;
};

constexpr uint8_t TCP_FIN = 0x01;
constexpr uint8_t TCP_SYN = 0x02;
constexpr uint8_t TCP_RST = 0x04;
constexpr uint8_t TCP_PSH = 0x08;
constexpr uint8_t TCP_ACK = 0x10;
constexpr uint8_t TCP_URG = 0x20;

} // namespace netguard
