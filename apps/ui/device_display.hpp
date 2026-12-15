#pragma once
#include "network_model.hpp"
#include "format.hpp"
#include "lanlink/protocol/device_name.hpp"
#include <imgui.h>
#include <algorithm>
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
    const auto width = (std::max)(120.f, (std::min)(ImGui::GetMainViewport()->WorkSize.x - 24.f,
                                                 ImGui::GetFontSize() * 28.f));
    ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + width);
    ImGui::TextUnformatted(device_display_name(state, network, id).c_str());
    if (const auto* d = member_display(state, network, id); d && d->ipv4_address)
        ImGui::TextUnformatted(format_ipv4(d->ipv4_address).c_str());
    ImGui::TextUnformatted(hex_id(id).c_str());
    ImGui::PopTextWrapPos();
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
// Device labels are rendered as data; ImGui must not interpret embedded ## as IDs.
inline bool member_combo(const char* id, const std::string& text) {
    const auto position = ImGui::GetCursorScreenPos();
    const auto width = ImGui::CalcItemWidth();
    auto* draw = ImGui::GetWindowDrawList();
    const auto padding = ImGui::GetStyle().FramePadding;
    const bool opened = ImGui::BeginCombo(id, "");
    const ImVec2 text_position(position.x + padding.x, position.y + padding.y);
    const ImVec4 clip(text_position.x, text_position.y, position.x + width - ImGui::GetFrameHeight(),
                      text_position.y + ImGui::GetTextLineHeight());
    draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), text_position, ImGui::GetColorU32(ImGuiCol_Text),
                  text.c_str(), nullptr, 0, &clip);
    return opened;
}
inline bool member_checkbox(const std::string& text, const char* id, bool* value) {
    bool changed = ImGui::Checkbox(id, value);
    ImGui::SameLine(0, ImGui::GetStyle().ItemInnerSpacing.x);
    const auto position = ImGui::GetCursorScreenPos();
    const auto width = ImGui::GetContentRegionAvail().x;
    ImGui::Dummy(ImVec2(width, ImGui::GetFrameHeight()));
    if (ImGui::IsItemClicked()) {
        *value = !*value;
        changed = true;
    }
    const ImVec2 text_position(position.x, position.y + ImGui::GetStyle().FramePadding.y);
    const ImVec4 clip(text_position.x, text_position.y, text_position.x + width,
                      text_position.y + ImGui::GetTextLineHeight());
    ImGui::GetWindowDrawList()->AddText(ImGui::GetFont(), ImGui::GetFontSize(), text_position,
                                        ImGui::GetColorU32(ImGuiCol_Text), text.c_str(), nullptr, 0, &clip);
    return changed;
}
} // namespace lanlink::ui
