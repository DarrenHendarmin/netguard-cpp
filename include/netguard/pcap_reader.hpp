#pragma once

#include <chrono>
#include <cstdint>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

namespace netguard {

struct RawPcapPacket {
    std::chrono::system_clock::time_point timestamp;
    std::vector<uint8_t> data;
};

// Zero-dependency standard PCAP (magic 0xa1b2c3d4 / 0xd4c3b2a1) file reader
class PcapReader {
public:
    explicit PcapReader(const std::string& filepath);
    bool is_valid() const { return valid_; }
    std::optional<RawPcapPacket> next_packet();

private:
    std::ifstream file_;
    bool valid_{false};
    bool swapped_{false};
};

} // namespace netguard
