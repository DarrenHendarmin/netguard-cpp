#pragma once

#include "netguard/types.hpp"
#include <chrono>
#include <deque>
#include <mutex>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace netguard {

struct DetectionConfig {
    std::chrono::seconds window{5};
    size_t syn_flood_threshold{100};      // SYN packets without ACK per window
    size_t port_scan_threshold{15};       // Distinct destination ports per window
};

class DetectorEngine {
public:
    explicit DetectorEngine(DetectionConfig config = {});

    // Thread-safe packet inspection returning any triggered alerts
    std::vector<SecurityAlert> inspect(const PacketMetadata& pkt);

    size_t total_packets_inspected() const;
    size_t total_alerts_triggered() const;

private:
    struct SynEvent {
        std::chrono::system_clock::time_point ts;
        uint16_t dst_port;
        std::string dst_ip;
    };

    DetectionConfig config_;
    mutable std::mutex mtx_;

    std::unordered_map<std::string, std::deque<SynEvent>> syn_history_;
    std::unordered_map<std::string, std::string> arp_table_; // IP -> MAC
    std::unordered_map<std::string, std::chrono::system_clock::time_point> alert_cooldown_;

    size_t packet_count_{0};
    size_t alert_count_{0};

    bool should_emit(const std::string& key, std::chrono::system_clock::time_point now);
};

} // namespace netguard
