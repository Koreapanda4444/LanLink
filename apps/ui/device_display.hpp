#pragma once
#include "network_model.hpp"
#include "format.hpp"
#include "lanlink/protocol/device_name.hpp"
#include <imgui.h>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#else
#include <unistd.h>
#endif
namespace lanlink::ui {
inline std::string computer_name() {
    std::string name;
#ifdef _WIN32
    wchar_t value[256]{};
    DWORD size = 256;
    if (GetComputerNameW(value, &size)) {
        const auto bytes = WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, static_cast<int>(size),
                                               nullptr, 0, nullptr, nullptr);
        if (bytes > 0) {
            name.resize(bytes);
            WideCharToMultiByte(CP_UTF8, WC_ERR_INVALID_CHARS, value, static_cast<int>(size), name.data(),
                                bytes, nullptr, nullptr);
        }
    }
#else
    char value[256]{};
    if (gethostname(value, sizeof(value) - 1) == 0)
        name = value;
#endif
    if (name.size() > 128) {
        name.resize(128);
        for (;;) {
            try {
                protocol::validate_device_name(name);
                break;
            } catch (...) {
                if (name.empty())
                    break;
                name.pop_back();
            }
        }
    }
    try {
        protocol::validate_device_name(name);
    } catch (...) {
        name = "LanLink device";
    }
    return name;
}
inline const protocol::AccountDevice*
member_display(const NetworkSnapshot& state, const protocol::NetworkId& network, const auth::DeviceId& id) {
    if (state.member_directory && state.member_directory->network_id == network)
        for (const auto& d : state.member_directory->devices)
            if (d.device_id == id)
                return &d;
    return nullptr;
}
inline std::string device_display_name(const NetworkSnapshot& state, const protocol::NetworkId& network,
                                       const auth::DeviceId& id) {
    if (const auto* d = member_display(state, network, id); d && !d->label.empty())
        return d->label;
    if (id == state.activity.device_id && !state.device_name.empty())
        return state.device_name;
    return hex_id(id).substr(0, 10);
}
inline void device_tooltip(const NetworkSnapshot& state, const protocol::NetworkId& network,
                           const auth::DeviceId& id) {
    ImGui::BeginTooltip();
    ImGui::TextUnformatted(device_display_name(state, network, id).c_str());
    if (const auto* d = member_display(state, network, id); d && d->ipv4_address)
        ImGui::TextUnformatted(format_ipv4(d->ipv4_address).c_str());
    ImGui::TextUnformatted(hex_id(id).c_str());
    ImGui::EndTooltip();
}
inline bool clipped_member(const std::string& text, const char* id, bool selected = false,
                           ImGuiSelectableFlags flags = 0, float requested_width = 0) {
    const auto position = ImGui::GetCursorScreenPos();
    const auto width = requested_width > 0 ? requested_width : ImGui::GetContentRegionAvail().x;
    const bool clicked = ImGui::Selectable(id, selected, flags, ImVec2(width, 0));
    const ImVec4 clip(position.x, position.y, position.x + width, position.y + ImGui::GetTextLineHeight());
    ImGui::GetWindowDrawList()->AddText(ImGui::GetFont(), ImGui::GetFontSize(), position,
                                        ImGui::GetColorU32(ImGuiCol_Text), text.c_str(), nullptr, 0, &clip);
    return clicked;
}
} // namespace lanlink::ui
