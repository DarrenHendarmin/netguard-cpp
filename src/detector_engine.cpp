#include "netguard/detector_engine.hpp"

namespace netguard {

DetectorEngine::DetectorEngine(DetectionConfig config) : config_(config) {}

bool DetectorEngine::should_emit(const std::string& key, std::chrono::system_clock::time_point now) {
    auto it = alert_cooldown_.find(key);
    if (it != alert_cooldown_.end() && (now - it->second) < config_.window) {
        return false;
    }
    alert_cooldown_[key] = now;
    return true;
}

std::vector<SecurityAlert> DetectorEngine::inspect(const PacketMetadata& pkt) {
    std::lock_guard<std::mutex> lock(mtx_);
    ++packet_count_;
    std::vector<SecurityAlert> alerts;

    // 1. ARP Spoofing Detection (IP -> MAC binding conflict)
    if (pkt.protocol == Protocol::ARP && pkt.arp_opcode == 2 && !pkt.src_ip.empty()) {
        auto it = arp_table_.find(pkt.src_ip);
        if (it == arp_table_.end()) {
            arp_table_[pkt.src_ip] = pkt.src_mac;
        } else if (it->second != pkt.src_mac) {
            std::string key = "ARP:" + pkt.src_ip + ":" + pkt.src_mac;
            if (should_emit(key, pkt.timestamp)) {
                alerts.push_back(SecurityAlert{
                    pkt.timestamp,
                    Severity::CRITICAL,
                    "ARP_SPOOFING_DETECTED",
                    pkt.src_ip,
                    pkt.dst_ip,
                    "MAC conflict for " + pkt.src_ip + ": expected " + it->second + ", saw " + pkt.src_mac
                });
            }
        }
    }

    // 2. TCP Anomaly Checks (Xmas/Null Scans, SYN Flood, Vertical/Horizontal Port Scan)
    if (pkt.protocol == Protocol::TCP) {
        // Stealth Xmas scan (FIN + PSH + URG) or Null scan (flags == 0)
        constexpr uint8_t XMAS_MASK = TCP_FIN | TCP_PSH | TCP_URG;
        if ((pkt.tcp_flags & XMAS_MASK) == XMAS_MASK || pkt.tcp_flags == 0) {
            std::string scan_type = (pkt.tcp_flags == 0) ? "TCP_NULL_SCAN" : "TCP_XMAS_SCAN";
            std::string key = scan_type + ":" + pkt.src_ip;
            if (should_emit(key, pkt.timestamp)) {
                alerts.push_back(SecurityAlert{
                    pkt.timestamp,
                    Severity::HIGH,
                    scan_type,
                    pkt.src_ip,
                    pkt.dst_ip,
                    "Stealth TCP flag combination detected targeting port " + std::to_string(pkt.dst_port)
                });
            }
        }

        // Pure SYN packet (SYN set, ACK not set)
        if ((pkt.tcp_flags & TCP_SYN) && !(pkt.tcp_flags & TCP_ACK)) {
            auto& events = syn_history_[pkt.src_ip];
            events.push_back(SynEvent{pkt.timestamp, pkt.dst_port, pkt.dst_ip});

            // Evict expired events outside sliding window
            while (!events.empty() && (pkt.timestamp - events.front().ts) > config_.window) {
                events.pop_front();
            }

            // Check SYN Flood threshold
            if (events.size() >= config_.syn_flood_threshold) {
                std::string key = "SYN_FLOOD:" + pkt.src_ip;
                if (should_emit(key, pkt.timestamp)) {
                    alerts.push_back(SecurityAlert{
                        pkt.timestamp,
                        Severity::CRITICAL,
                        "TCP_SYN_FLOOD",
                        pkt.src_ip,
                        pkt.dst_ip,
                        std::to_string(events.size()) + " half-open SYNs in " +
                            std::to_string(config_.window.count()) + "s window"
                    });
                }
            }

            // Check Port Scan threshold (unique destination ports probed)
            std::unordered_set<uint16_t> unique_ports;
            unique_ports.reserve(events.size());
            for (const auto& ev : events) {
                unique_ports.insert(ev.dst_port);
            }
            if (unique_ports.size() >= config_.port_scan_threshold) {
                std::string key = "PORT_SCAN:" + pkt.src_ip;
                if (should_emit(key, pkt.timestamp)) {
                    alerts.push_back(SecurityAlert{
                        pkt.timestamp,
                        Severity::HIGH,
                        "TCP_PORT_SCAN",
                        pkt.src_ip,
                        pkt.dst_ip,
                        "Probed " + std::to_string(unique_ports.size()) + " distinct ports in " +
                            std::to_string(config_.window.count()) + "s window"
                    });
                }
            }
        }
    }

    alert_count_ += alerts.size();
    return alerts;
}

size_t DetectorEngine::total_packets_inspected() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return packet_count_;
}

size_t DetectorEngine::total_alerts_triggered() const {
    std::lock_guard<std::mutex> lock(mtx_);
    return alert_count_;
}

} // namespace netguard
