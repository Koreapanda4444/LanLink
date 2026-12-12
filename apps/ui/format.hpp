#pragma once
#include <cstddef>
#include <cstdint>
#include <cstdio>
#include <span>
#include <string>

namespace lanlink::ui {
inline std::string hex_id(const std::span<const std::byte> id) {
    constexpr char digits[] = "0123456789abcdef";
    std::string text;
    text.reserve(id.size() * 2);
    for (const auto byte : id) {
        const auto value = std::to_integer<unsigned>(byte);
        text += digits[value >> 4];
        text += digits[value & 15];
    }
    return text;
}

inline std::string format_ipv4(std::uint32_t address) {
    return std::to_string(address >> 24) + "." + std::to_string((address >> 16) & 255) + "." +
           std::to_string((address >> 8) & 255) + "." + std::to_string(address & 255);
}

inline std::string format_bytes(const std::uint64_t bytes) {
    if (bytes < 1024)
        return std::to_string(bytes) + " B";
    double size = static_cast<double>(bytes);
    const char* suffix = "KiB";
    for (const auto* unit : {"KiB", "MiB", "GiB", "TiB"}) {
        size /= 1024.0;
        suffix = unit;
        if (size < 1024.0)
            break;
    }
    char text[64]{};
    std::snprintf(text, sizeof(text), "%.1f %s", size, suffix);
    return text;
}

} // namespace lanlink::ui
