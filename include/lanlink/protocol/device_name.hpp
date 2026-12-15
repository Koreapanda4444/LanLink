#pragma once
#include <cstdint>
#include <stdexcept>
#include <string_view>
namespace lanlink::protocol {
inline void validate_device_name(std::string_view text) {
    if (text.empty() || text.size() > 128)
        throw std::invalid_argument("Device name must contain 1 to 128 UTF-8 bytes.");
    bool visible = false;
    for (std::size_t i = 0; i < text.size();) {
        const auto first = static_cast<unsigned char>(text[i++]);
        std::uint32_t code = first;
        unsigned tail = 0;
        std::uint32_t minimum = 0;
        if (first >= 0xc2 && first <= 0xdf) {
            code = first & 31;
            tail = 1;
            minimum = 0x80;
        } else if (first >= 0xe0 && first <= 0xef) {
            code = first & 15;
            tail = 2;
            minimum = 0x800;
        } else if (first >= 0xf0 && first <= 0xf4) {
            code = first & 7;
            tail = 3;
            minimum = 0x10000;
        } else if (first >= 0x80)
            throw std::invalid_argument("Invalid UTF-8 device name.");
        if (i + tail > text.size())
            throw std::invalid_argument("Invalid UTF-8 device name.");
        while (tail--) {
            const auto next = static_cast<unsigned char>(text[i++]);
            if ((next & 0xc0) != 0x80)
                throw std::invalid_argument("Invalid UTF-8 device name.");
            code = (code << 6) | (next & 63);
        }
        if (code < minimum || code > 0x10ffff || (code >= 0xd800 && code <= 0xdfff) || code < 32 ||
            (code >= 127 && code <= 159) || code == 0x2028 || code == 0x2029)
            throw std::invalid_argument("Invalid UTF-8 device name.");
        if (code != 32 && code != 0xa0 && code != 0x3000)
            visible = true;
    }
    if (!visible)
        throw std::invalid_argument("Device name cannot be blank.");
}
} // namespace lanlink::protocol
