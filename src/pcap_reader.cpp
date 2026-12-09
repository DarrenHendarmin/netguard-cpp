#include "netguard/pcap_reader.hpp"

namespace netguard {

namespace {
uint32_t swap32(uint32_t v) {
    return ((v & 0xFF000000u) >> 24) |
           ((v & 0x00FF0000u) >> 8)  |
           ((v & 0x0000FF00u) << 8)  |
           ((v & 0x000000FFu) << 24);
}
} // namespace

PcapReader::PcapReader(const std::string& filepath) : file_(filepath, std::ios::binary) {
    if (!file_) return;

    uint32_t magic = 0;
    file_.read(reinterpret_cast<char*>(&magic), sizeof(magic));
    if (!file_) return;

    if (magic == 0xa1b2c3d4u) {
        swapped_ = false;
        valid_ = true;
    } else if (magic == 0xd4c3b2a1u) {
        swapped_ = true;
        valid_ = true;
    } else {
        return;
    }

    // Skip remaining 20 bytes of the 24-byte global PCAP header
    file_.seekg(20, std::ios::cur);
    if (!file_) valid_ = false;
}

std::optional<RawPcapPacket> PcapReader::next_packet() {
    if (!valid_ || !file_) return std::nullopt;

    uint32_t hdr[4]; // ts_sec, ts_usec, incl_len, orig_len
    file_.read(reinterpret_cast<char*>(hdr), sizeof(hdr));
    if (file_.gcount() != sizeof(hdr)) return std::nullopt;

    uint32_t ts_sec   = swapped_ ? swap32(hdr[0]) : hdr[0];
    uint32_t ts_usec  = swapped_ ? swap32(hdr[1]) : hdr[1];
    uint32_t incl_len = swapped_ ? swap32(hdr[2]) : hdr[2];

    if (incl_len > 65535) return std::nullopt;

    RawPcapPacket pkt;
    auto dur = std::chrono::seconds(ts_sec) + std::chrono::microseconds(ts_usec);
    pkt.timestamp = std::chrono::system_clock::time_point(
        std::chrono::duration_cast<std::chrono::system_clock::duration>(dur));

    pkt.data.resize(incl_len);
    file_.read(reinterpret_cast<char*>(pkt.data.data()), incl_len);
    if (static_cast<uint32_t>(file_.gcount()) != incl_len) return std::nullopt;

    return pkt;
}

} // namespace netguard
