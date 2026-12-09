#pragma once

#include "netguard/types.hpp"
#include <fstream>
#include <mutex>
#include <string>

namespace netguard {

class AlertLogger {
public:
    explicit AlertLogger(const std::string& json_output_path = "");
    void log(const SecurityAlert& alert);

private:
    std::ofstream json_file_;
    std::mutex mtx_;
    static std::string severity_to_string(Severity s);
    static std::string escape_json(const std::string& s);
};

} // namespace netguard
