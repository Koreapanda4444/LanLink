#include "design.hpp"
#include "desktop_view.hpp"
#include "device_display.hpp"
#include "format.hpp"
#include <algorithm>
namespace lanlink::ui {
void DesktopView::choose_network(std::optional<protocol::NetworkId> id) {
    if (selected_ == id)
        return;
    selected_ = id;
    networks_.select_network(id);
    next_diagnostics_ = {};
    diagnostic_peer_.reset();
    diagnostic_network_ = id.value_or(protocol::NetworkId{});
    invitations_target_ = {};
    invitations_visible_ = false;
    invitations_open_ = false;
    invitation_link_.clear();
    invitation_code_.clear();
    server_registration_code_.fill(0);
    revoke_invitation_.reset();
    revoke_all_invitations_ = false;
    close_confirmation_ = ImGui::IsPopupOpen(tr("Confirm network change"));
    confirm_dialog_ = false;
    confirmation_payload_.clear();
}
void DesktopView::render_network_list(const NetworkSnapshot &state,
                                      std::chrono::steady_clock::time_point now) {
    design::emphasis(tr("Networks"));
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const bool fresh = network_catalog_fresh(state, now);
    if (state.usage && !state.usage->store_error.empty()) {
        ImGui::TextWrapped("%s", tr(state.usage->store_error.c_str()));
        if (ImGui::SmallButton(tr("Reload network preferences")))
            attempt([&] {
                networks_.submit(protocol::LocalCommand::network_use,
                                 protocol::encode_network_use_request({protocol::NetworkUseAction::reload}));
            });
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Restore network backup"))) {
            confirmation_ = protocol::LocalCommand::network_use;
            confirmation_payload_ =
                protocol::encode_network_use_request({protocol::NetworkUseAction::restore_backup});
            confirmation_text_ = tr(
                "Restore the last valid network preferences? Device keys and server profiles are preserved.");
            confirm_dialog_ = true;
        }
    }
    if (!state.usage_error.empty())
        ImGui::TextWrapped("%s", tr(state.usage_error.c_str()));
    if (state.networks.empty())
        return;
    const auto height =
        design::px(static_cast<float>((std::min)(state.networks.size(), std::size_t{3})) * 62.f + 8.f);
    if (ImGui::BeginChild("network-list", ImVec2(0, height), ImGuiChildFlags_Borders)) {
        for (const auto &n : state.networks) {
            const auto id = hex_id(n.network_id);
            ImGui::PushID(id.c_str());
            const auto *usage = network_use_entry(state, n.network_id);
            const bool pending =
                usage && usage->info.membership == protocol::NetworkResultCode::pending_approval;
            const bool active = usage ? usage->state == protocol::NetworkUseState::active : connected;
            const bool control =
                state.usage && state.usage->supported && connected && fresh && !pending && !state.busy;
            const bool manager = n.role == protocol::NetworkRole::owner ||
                                 (usage && usage->info.access_role == protocol::AccessRole::administrator);
            const auto position = ImGui::GetCursorScreenPos();
            const auto width = (std::max)(1.f, ImGui::GetContentRegionAvail().x - design::px(92));
            if (ImGui::Selectable("##network", selected_ == n.network_id, 0, ImVec2(width, design::px(52))))
                choose_network(n.network_id);
            const bool hovered = ImGui::IsItemHovered();
            const auto title =
                n.name + (n.role == protocol::NetworkRole::owner ? " / " + std::string(tr("Owner"))
                          : manager                              ? " / " + std::string(tr("Administrator"))
                                                                 : "");
            const ImVec4 clip(position.x, position.y, position.x + width, position.y + design::px(52));
            auto *draw = ImGui::GetWindowDrawList();
            draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(), position, ImGui::GetColorU32(ImGuiCol_Text),
                          title.c_str(), nullptr, 0, &clip);
            std::string detail = usage
                                     ? std::string(tr(protocol::network_use_state_name(usage->state).data()))
                                     : std::string(tr(connected ? "Connected" : "Waiting for server"));
            if (pending && (!usage || usage->state != protocol::NetworkUseState::pending_approval))
                detail += " / " + std::string(tr("Waiting for approval"));
            detail += " / " + (fresh && usage ? std::to_string(usage->info.online_members) : "?") + "/" +
                      std::to_string(n.member_count);
            if (usage && usage->info.own_address)
                detail += " / " + format_ipv4(usage->info.own_address);
            draw->AddText(ImGui::GetFont(), ImGui::GetFontSize(),
                          ImVec2(position.x, position.y + ImGui::GetTextLineHeightWithSpacing()),
                          ImGui::GetColorU32(ImGuiCol_TextDisabled), detail.c_str(), nullptr, 0, &clip);
            if (hovered) {
                ImGui::BeginTooltip();
                ImGui::PushTextWrapPos(ImGui::GetFontSize() * 25);
                ImGui::TextUnformatted(n.name.c_str());
                ImGui::TextUnformatted(id.c_str());
                ImGui::TextUnformatted(detail.c_str());
                ImGui::PopTextWrapPos();
                ImGui::EndTooltip();
            }
            if (ImGui::BeginPopupContextItem("network-actions")) {
                const auto change = [&](protocol::NetworkUseAction action, bool value) {
                    attempt([&] {
                        networks_.submit(protocol::LocalCommand::network_use,
                                         protocol::encode_network_use_request({action, n.network_id, value}));
                        next_diagnostics_ = {};
                    });
                };
                if (ImGui::MenuItem(tr("Connect network"), nullptr, false, control && !active))
                    change(protocol::NetworkUseAction::set_enabled, true);
                if (ImGui::MenuItem(tr("Disconnect network"), nullptr, false,
                                    control && (active || (usage && usage->enabled))))
                    change(protocol::NetworkUseAction::set_enabled, false);
                if (ImGui::MenuItem(tr("Activate automatically"), nullptr, usage ? usage->automatic : true,
                                    control))
                    change(protocol::NetworkUseAction::set_automatic, usage ? !usage->automatic : false);
                if (!state.usage || !state.usage->supported)
                    ImGui::TextDisabled("%s", tr("Activation control unsupported"));
                ImGui::Separator();
                if (ImGui::MenuItem(tr("Network details")))
                    choose_network(n.network_id);
                if (ImGui::MenuItem(tr("Copy IP"), nullptr, false, usage && usage->info.own_address))
                    ImGui::SetClipboardText(format_ipv4(usage->info.own_address).c_str());
                if (ImGui::MenuItem(tr("Copy network ID")))
                    ImGui::SetClipboardText(id.c_str());
                if (ImGui::MenuItem(tr("Invitations"), nullptr, false, manager && connected && !pending)) {
                    choose_network(n.network_id);
                    invitations_target_ = n.network_id;
                    invitations_open_ = true;
                }
                if (ImGui::MenuItem(tr("Network management"), nullptr, false, connected && !pending)) {
                    choose_network(n.network_id);
                    force_management_ = true;
                }
                ImGui::Separator();
                ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, .45f, .43f, 1));
                if (ImGui::MenuItem(tr("Leave network"), nullptr, false,
                                    connected && !pending && !state.busy)) {
                    choose_network(n.network_id);
                    confirmation_ = protocol::LocalCommand::leave;
                    confirmation_payload_ = protocol::encode_network_selection_request({n.network_id});
                    confirmation_text_ = tr("Leave this network? You will need approval to join it again.");
                    confirm_dialog_ = true;
                }
                ImGui::PopStyleColor();
                ImGui::EndPopup();
            }
            ImGui::SameLine();
            ImGui::BeginDisabled(!control);
            if (ImGui::Button(tr(active ? "Disconnect" : "Connect"), design::size(80, 32)))
                attempt([&] {
                    networks_.submit(protocol::LocalCommand::network_use,
                                     protocol::encode_network_use_request(
                                         {protocol::NetworkUseAction::set_enabled, n.network_id, !active}));
                    next_diagnostics_ = {};
                });
            ImGui::EndDisabled();
            ImGui::PopID();
        }
    }
    ImGui::EndChild();
}
} // namespace lanlink::ui
