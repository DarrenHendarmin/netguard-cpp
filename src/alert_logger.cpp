#include "netguard/alert_logger.hpp"
#include <iomanip>
#include <iostream>
#include <sstream>

namespace netguard {

AlertLogger::AlertLogger(const std::string& json_output_path) {
    if (!json_output_path.empty()) {
        json_file_.open(json_output_path, std::ios::out | std::ios::trunc);
    }
}

std::string AlertLogger::severity_to_string(Severity s) {
    switch (s) {
        case Severity::LOW:      return "LOW";
        case Severity::MEDIUM:   return "MEDIUM";
        case Severity::HIGH:     return "HIGH";
        case Severity::CRITICAL: return "CRITICAL";
    }
    return "UNKNOWN";
}

std::string AlertLogger::escape_json(const std::string& s) {
    std::ostringstream oss;
    for (char c : s) {
        switch (c) {
            case '"':  oss << "\\\""; break;
            case '\\': oss << "\\\\"; break;
            case '\n': oss << "\\n"; break;
            default:   oss << c; break;
        }
    }
    return oss.str();
}

void AlertLogger::log(const SecurityAlert& alert) {
    std::lock_guard<std::mutex> lock(mtx_);
    std::string sev = severity_to_string(alert.severity);

    std::cout << "[ALERT][" << sev << "] " << alert.rule_name
              << " | " << alert.src_ip << " -> " << alert.dst_ip
              << " | " << alert.details << "\n";

    if (json_file_.is_open()) {
        auto epoch_ms = std::chrono::duration_cast<std::chrono::milliseconds>(
                            alert.timestamp.time_since_epoch()).count();
        json_file_ << "{\"timestamp_ms\":" << epoch_ms
                   << ",\"severity\":\"" << sev << "\""
                   << ",\"rule\":\"" << escape_json(alert.rule_name) << "\""
                   << ",\"src_ip\":\"" << escape_json(alert.src_ip) << "\""
                   << ",\"dst_ip\":\"" << escape_json(alert.dst_ip) << "\""
                   << ",\"details\":\"" << escape_json(alert.details) << "\"}\n";
        json_file_.flush();
    }
}

} // namespace netguard
