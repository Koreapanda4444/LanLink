#include "design.hpp"
#include "desktop_view.hpp"
#include "device_display.hpp"
#include "format.hpp"
#include "lanlink/protocol/network_overview.hpp"
#include "lanlink/protocol/network_workflow.hpp"
#include <algorithm>
#include <string_view>

namespace lanlink::ui {
namespace {
unsigned hex_digit(const char digit) {
    if (digit >= '0' && digit <= '9')
        return digit - '0';
    if (digit >= 'a' && digit <= 'f')
        return digit - 'a' + 10;
    if (digit >= 'A' && digit <= 'F')
        return digit - 'A' + 10;
    throw std::invalid_argument("IDs must contain hexadecimal digits");
}

template <std::size_t N> std::array<std::byte, N> parse_id(const std::string_view text) {
    if (text.size() != N * 2) {
        throw std::invalid_argument("The ID has the wrong length");
    }
    std::array<std::byte, N> id{};
    for (std::size_t i = 0; i < N; ++i) {
        id[i] = static_cast<std::byte>((hex_digit(text[i * 2]) << 4) | hex_digit(text[i * 2 + 1]));
    }
    return id;
}

} // namespace
void DesktopView::render_network(const NetworkSnapshot &state, const protocol::NetworkSummary *selected,
                                 std::chrono::steady_clock::time_point now) {
    const auto network_id = selected->network_id;
    const auto id = hex_id(network_id);
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const bool catalog_fresh = network_catalog_fresh(state, now);
    const auto *usage = network_use_entry(state, network_id);
    const auto *peers = state.peers && state.peers->network_id == network_id &&
                                now - state.peers_updated_at < std::chrono::seconds(6)
                            ? &*state.peers
                            : nullptr;
    const bool directory_matches = state.member_directory && state.member_directory->network_id == network_id;
    const bool directory_fresh =
        directory_matches && connected && now - state.directory_updated_at < std::chrono::seconds(6);
    const bool owner = selected->role == protocol::NetworkRole::owner;
    const bool administrator =
        owner || (usage && catalog_fresh && usage->info.access_role == protocol::AccessRole::administrator) ||
        (peers && peers->policy &&
         protocol::policy_role(*peers->policy, state.activity.device_id) ==
             protocol::AccessRole::administrator);
    const bool pending = usage && usage->info.membership == protocol::NetworkResultCode::pending_approval;
    const auto own_address = usage ? usage->info.own_address : peers ? peers->own_address : 0;
    design::emphasis(selected->name.c_str());
    if (usage)
        ImGui::TextWrapped("%s", tr(protocol::network_use_state_name(usage->state).data()));
    if (own_address) {
        ImGui::Text("%s: %s", tr("Assigned virtual IP"), ipv4(own_address).c_str());
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Copy IP")))
            ImGui::SetClipboardText(ipv4(own_address).c_str());
    }
    if (usage && !usage->error.empty())
        ImGui::TextWrapped("%s", tr(usage->error.c_str()));
    if (pending)
        ImGui::TextWrapped("%s", tr("Wait for the network administrator to approve this device."));
    if (!connected)
        ImGui::TextWrapped("%s", tr("Waiting for the server. Cached members are not current online status."));
    if (usage && (usage->state == protocol::NetworkUseState::inactive ||
                  usage->state == protocol::NetworkUseState::unsupported))
        ImGui::TextWrapped("%s",
                           tr("Network traffic is stopped. Membership and the assigned IP are retained."));
    std::vector<protocol::AccountDevice> members, pending_members;
    if (directory_matches)
        for (const auto &d : state.member_directory->devices)
            (d.pending ? pending_members : members).push_back(d);
    else if (peers) {
        protocol::AccountDevice own;
        own.device_id = state.activity.device_id;
        own.ipv4_address = peers->own_address;
        own.online = connected;
        members.push_back(own);
        for (const auto &p : peers->peers) {
            protocol::AccountDevice d;
            d.device_id = p.device_id;
            d.ipv4_address = p.ipv4_address;
            d.online = connected && p.signed_key.has_value();
            members.push_back(d);
        }
    }
    if (usage && !usage->enabled)
        for (auto &d : members)
            if (d.device_id == state.activity.device_id) {
                d.online = false;
                d.active = false;
            }
    const bool member_status_fresh = directory_matches ? directory_fresh : peers != nullptr && connected;
    if (!members.empty()) {
        ImGui::SeparatorText(tr("Devices"));
        if (!member_status_fresh)
            ImGui::TextDisabled("%s", tr("Last known members; current status unavailable."));
        const auto *paths =
            state.paths && now - state.paths_updated_at < std::chrono::seconds(6) ? &*state.paths : nullptr;
        if (ImGui::BeginTable("devices", 4,
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                  ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn(tr("Device"));
            ImGui::TableSetupColumn(tr("Virtual IP"), ImGuiTableColumnFlags_WidthFixed, design::px(106));
            ImGui::TableSetupColumn(tr("Status"), ImGuiTableColumnFlags_WidthFixed, design::px(72));
            ImGui::TableSetupColumn(tr("Path"), ImGuiTableColumnFlags_WidthFixed, design::px(80));
            ImGui::TableHeadersRow();
            for (const auto &d : members) {
                const auto device = hex_id(d.device_id);
                const bool own = d.device_id == state.activity.device_id;
                ImGui::PushID(device.c_str());
                const protocol::PeerPathStatus *path = nullptr;
                if (paths)
                    for (const auto &p : paths->peers)
                        if (p.network_id == network_id && p.device_id == d.device_id) {
                            path = &p;
                            break;
                        }
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                auto name = device_display_name(state, network_id, d.device_id);
                if (own)
                    name = std::string(tr("This device")) + " / " + name;
                if (clipped_member(name, "##member", false, ImGuiSelectableFlags_SpanAllColumns))
                    ImGui::SetClipboardText(ipv4(d.ipv4_address).c_str());
                if (ImGui::IsItemHovered())
                    device_tooltip(state, network_id, d.device_id);
                if (ImGui::BeginPopupContextItem("peer-actions")) {
                    if (ImGui::MenuItem(tr("Connection troubleshooting"))) {
                        diagnostic_network_ = network_id;
                        diagnostic_peer_ = d.device_id;
                        diagnostics_open_ = true;
                        next_diagnostics_ = {};
                    }
                    if (ImGui::MenuItem(tr("Copy device name")))
                        ImGui::SetClipboardText(device_display_name(state, network_id, d.device_id).c_str());
                    if (ImGui::MenuItem(tr("Copy IP")))
                        ImGui::SetClipboardText(ipv4(d.ipv4_address).c_str());
                    if (ImGui::MenuItem(tr("Copy device ID")))
                        ImGui::SetClipboardText(device.c_str());
                    ImGui::Separator();
                    const bool remove = administrator && connected && member_status_fresh && !own &&
                                        d.device_id != selected->owner_device_id && !state.busy &&
                                        (owner || !peers || !peers->policy ||
                                         protocol::policy_role(*peers->policy, d.device_id) !=
                                             protocol::AccessRole::administrator);
                    if (ImGui::MenuItem(tr("Remove"), nullptr, false, remove)) {
                        confirmation_ = protocol::LocalCommand::kick;
                        confirmation_payload_ =
                            protocol::encode_network_member_request({network_id, d.device_id});
                        confirmation_text_ =
                            device_display_name(state, network_id, d.device_id) + "\n" +
                            ipv4(d.ipv4_address) + "\n" + device + "\n" +
                            tr("Remove this device from the network? Its network access will be revoked.");
                        confirm_dialog_ = true;
                    }
                    ImGui::EndPopup();
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(d.ipv4_address ? ipv4(d.ipv4_address).c_str() : "-");
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(tr(!member_status_fresh ? "Unavailable"
                                          : !d.active          ? "Inactive"
                                          : d.online           ? "Online"
                                                               : "Offline"));
                ImGui::TableNextColumn();
                const bool blocked =
                    peers && peers->policy && !own &&
                    !protocol::policy_allows(*peers->policy, state.activity.device_id, d.device_id);
                const auto kind = path && path->path.lifecycle == protocol::PathLifecycle::authenticated
                                      ? path->path.kind
                                      : protocol::PathKind::none;
                const char *label = !member_status_fresh                      ? "Unavailable"
                                    : !d.active                               ? "Inactive"
                                    : !d.online                               ? "Offline"
                                    : own                                     ? "Local"
                                    : blocked                                 ? "Blocked"
                                    : kind == protocol::PathKind::direct_quic ? "Direct"
                                    : kind == protocol::PathKind::relay_quic  ? "Relay"
                                    : kind == protocol::PathKind::relay_tls   ? "Relay TCP"
                                                                              : "Waiting";
                ImGui::TextUnformatted(tr(label));
                ImGui::PopID();
            }
            ImGui::EndTable();
        }
    } else if (!pending)
        ImGui::TextWrapped("%s", tr("Waiting for network member information."));
    if (administrator && ImGui::CollapsingHeader(tr("Join requests"))) {
        if (pending_members.empty())
            for (const auto &event : state.activity.requests)
                if (event.network_id == network_id) {
                    protocol::AccountDevice d;
                    d.device_id = event.device_id;
                    d.pending = true;
                    pending_members.push_back(d);
                }
        for (const auto &d : pending_members) {
            ImGui::PushID(hex_id(d.device_id).c_str());
            clipped_member(device_display_name(state, network_id, d.device_id), "##pending", false, 0,
                           (std::max)(design::px(24), ImGui::GetContentRegionAvail().x - design::px(96)));
            if (ImGui::IsItemHovered())
                device_tooltip(state, network_id, d.device_id);
            ImGui::SameLine();
            ImGui::BeginDisabled(!connected || state.busy);
            if (ImGui::SmallButton(tr("Approve")))
                attempt([&] {
                    networks_.submit(protocol::LocalCommand::approve,
                                     protocol::encode_network_member_request({network_id, d.device_id}));
                    next_diagnostics_ = {};
                });
            ImGui::EndDisabled();
            ImGui::PopID();
        }
        if (pending_members.empty())
            ImGui::TextDisabled("%s", tr("No pending join requests."));
        if (ImGui::CollapsingHeader(tr("Manage a device by ID"))) {
            ImGui::SetNextItemWidth(-1);
            ImGui::InputTextWithHint("##device", tr("Device ID"), device_id_.data(), device_id_.size());
            ImGui::BeginDisabled(!connected || state.busy || device_id_[0] == 0);
            for (const auto &action : {std::pair{tr("Invite"), protocol::LocalCommand::invite},
                                       std::pair{tr("Approve"), protocol::LocalCommand::approve}}) {
                if (ImGui::Button(action.first))
                    attempt([&] {
                        networks_.submit(
                            action.second,
                            protocol::encode_network_member_request(
                                {network_id, parse_id<protocol::network_device_id_size>(device_id_.data())}));
                    });
                ImGui::SameLine();
            }
            ImGui::NewLine();
            ImGui::EndDisabled();
        }
    }
    if (ImGui::CollapsingHeader(tr("Network options"))) {
        ImGui::TextWrapped("%s", id.c_str());
        if (ImGui::Button(tr("Copy network ID")))
            ImGui::SetClipboardText(id.c_str());
        if (ImGui::Button(tr("Copy network overview"))) {
            const std::string report =
                std::string(tr("LanLink network: ")) + selected->name + "\n" + id + "\n" +
                tr("Assigned virtual IP") + ": " + (own_address ? ipv4(own_address) : "-") + "\n" +
                (usage ? std::string(tr(protocol::network_use_state_name(usage->state).data()))
                       : std::string(tr("Unavailable")));
            ImGui::SetClipboardText(report.c_str());
        }
        ImGui::BeginDisabled(!connected || state.busy || pending);
        if (administrator && ImGui::Button(tr("Invitations"))) {
            invitations_target_ = network_id;
            invitations_open_ = true;
        }
        ImGui::Separator();
        ImGui::PushStyleColor(ImGuiCol_Text, ImVec4(1, .45f, .43f, 1));
        if (ImGui::Button(tr("Leave network"))) {
            confirmation_ = protocol::LocalCommand::leave;
            confirmation_payload_ = protocol::encode_network_selection_request({network_id});
            confirmation_text_ = tr("Leave this network? You will need approval to join it again.");
            confirm_dialog_ = true;
        }
        ImGui::PopStyleColor();
        ImGui::EndDisabled();
    }
    if (!pending && (ImGui::CollapsingHeader(tr("Network management")) || force_management_))
        management_.draw(networks_, state, *selected, preferences_.language, force_management_);
}

std::string DesktopView::ipv4(std::uint32_t address) { return format_ipv4(address); }
} // namespace lanlink::ui
