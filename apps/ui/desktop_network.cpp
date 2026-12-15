#include "desktop_view.hpp"
#include "design.hpp"
#include "format.hpp"
#include "device_display.hpp"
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
void DesktopView::render_network(const NetworkSnapshot& state, const protocol::NetworkSummary* selected,
                                 std::chrono::steady_clock::time_point now) {
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const auto id = hex_id(selected->network_id);
    const bool owner = selected->role == protocol::NetworkRole::owner;
    const bool administrator =
        owner || (state.peers && state.peers->network_id == selected->network_id && state.peers->policy &&
                  protocol::policy_role(*state.peers->policy, state.activity.device_id) ==
                      protocol::AccessRole::administrator);
    if (state.peers && state.peers->network_id == selected->network_id &&
        now - state.peers_updated_at < std::chrono::seconds(6)) {
        const auto& peers = *state.peers;
        const auto own = ipv4(peers.own_address);
        const auto* current_paths =
            state.paths && now - state.paths_updated_at < std::chrono::seconds(6) ? &*state.paths : nullptr;
        const auto overview =
            protocol::network_overview(peers, current_paths, connected, state.activity.device_id);
        ImGui::AlignTextToFramePadding();
        ImGui::TextDisabled("%s", tr("My virtual IP"));
        ImGui::SameLine(0, design::px(12));
        design::emphasis(own.c_str());
        ImGui::SameLine(0, design::px(8));
        if (ImGui::SmallButton(tr("Copy IP")))
            ImGui::SetClipboardText(own.c_str());
        ImGui::Spacing();
        design::emphasis(tr("Devices"));
        ImGui::SameLine();
        ImGui::TextDisabled(tr("%u / %u online"), overview.online, overview.total);
        ImGui::Spacing();

        if (ImGui::BeginTable("devices", 4,
                              ImGuiTableFlags_RowBg | ImGuiTableFlags_BordersInnerH |
                                  ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn(tr("Device"));
            ImGui::TableSetupColumn(tr("Virtual IP"), ImGuiTableColumnFlags_WidthFixed, design::px(110));
            ImGui::TableSetupColumn(tr("Status"), ImGuiTableColumnFlags_WidthFixed, design::px(60));
            ImGui::TableSetupColumn(tr("Path"), ImGuiTableColumnFlags_WidthFixed, design::px(85));
            ImGui::TableHeadersRow();
            const auto row = [&](const protocol::NetworkDeviceId& device_id, std::uint32_t address,
                                 bool online, bool own_device) {
                const auto device_text = hex_id(device_id);
                const auto ip = ipv4(address);
                ImGui::PushID(device_text.c_str());
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                auto member_label=device_display_name(state,selected->network_id,device_id);
                if(own_device)member_label=std::string(tr("This device"))+" / "+member_label;
                if (clipped_member(member_label,"##member",false,ImGuiSelectableFlags_SpanAllColumns))
                    ImGui::SetClipboardText(ip.c_str());
                if (ImGui::IsItemHovered())
                    device_tooltip(state,selected->network_id,device_id);
                if (ImGui::BeginPopupContextItem("peer-actions")) {
                    if (ImGui::MenuItem(tr("Copy IP")))
                        ImGui::SetClipboardText(ip.c_str());
                    if(ImGui::MenuItem(tr("Copy device name")))ImGui::SetClipboardText(device_display_name(state,selected->network_id,device_id).c_str());
                    if (ImGui::MenuItem(tr("Copy device ID")))
                        ImGui::SetClipboardText(device_text.c_str());
                    ImGui::Separator();
                    const bool can_remove = administrator && !own_device &&
                                            device_id != selected->owner_device_id &&
                                            (owner || !peers.policy ||
                                             protocol::policy_role(*peers.policy, device_id) !=
                                                 protocol::AccessRole::administrator) &&
                                            connected && !state.busy;
                    if (ImGui::MenuItem(tr("Remove"), nullptr, false, can_remove)) {
                        confirmation_ = protocol::LocalCommand::kick;
                        confirmation_payload_ =
                            protocol::encode_network_member_request({selected->network_id, device_id});
                        confirmation_text_ =
                            device_display_name(state,selected->network_id,device_id)+"\n"+ip+"\n"+device_text+"\n"+tr("Remove this device from the network? Its network access will be revoked.");
                        confirm_dialog_ = true;
                    }
                    ImGui::EndPopup();
                }
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(ip.c_str());
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(online ? tr("Online") : tr("Offline"));
                ImGui::TableNextColumn();
                const protocol::PeerPathStatus* path = nullptr;
                if (current_paths)
                    for (const auto& peer : current_paths->peers)
                        if (peer.network_id == selected->network_id && peer.device_id == device_id) {
                            path = &peer;
                            break;
                        }
                const auto kind = path && path->path.lifecycle == protocol::PathLifecycle::authenticated
                                      ? path->path.kind
                                      : protocol::PathKind::none;
                const bool blocked =
                    !own_device && peers.policy &&
                    !protocol::policy_allows(*peers.policy, state.activity.device_id, device_id);
                const char* label = blocked                                   ? tr("Blocked")
                                    : own_device                              ? tr("Local")
                                    : !online                                 ? tr("Offline")
                                    : kind == protocol::PathKind::direct_quic ? tr("Direct")
                                    : kind == protocol::PathKind::relay_tls   ? tr("Relay (TCP)")
                                    : kind == protocol::PathKind::relay_quic  ? tr("Relay")
                                                                              : tr("Connecting");
                ImGui::TextColored(kind == protocol::PathKind::direct_quic ? design::green : design::muted,
                                   "%s", label);
                if (blocked && ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s", tr("Blocked by policy"));
                if (!blocked && path && ImGui::IsItemHovered()) {
                    ImGui::BeginTooltip();
                    ImGui::TextUnformatted(device_display_name(state,selected->network_id,device_id).c_str());
                    ImGui::TextUnformatted(ip.c_str());ImGui::TextUnformatted(device_text.c_str());
                    ImGui::TextUnformatted(tr(protocol::path_reason_name(path->path.reason).data()));
                    if (path->path.rtt_us)
                        ImGui::Text("RTT: %.1f ms", *path->path.rtt_us / 1000.0);
                    ImGui::Text(tr("Packets: %llu sent / %llu received"),
                                static_cast<unsigned long long>(path->path.sent_packets),
                                static_cast<unsigned long long>(path->path.received_packets));
                    if (path->path.lost_packets)
                        ImGui::Text(tr("Lost transport packets: %llu"),
                                    static_cast<unsigned long long>(*path->path.lost_packets));
                    ImGui::EndTooltip();
                }
                ImGui::PopID();
            };
            row(state.activity.device_id, peers.own_address, connected, true);
            for (const auto& peer : peers.peers)
                row(peer.device_id, peer.ipv4_address, connected && peer.signed_key.has_value(), false);
            ImGui::EndTable();
        }
        const auto request_count =
            std::count_if(state.activity.requests.begin(), state.activity.requests.end(),
                          [&](const auto& request) { return request.network_id == selected->network_id; });
        const auto requests_label =
            std::string(tr("Join requests")) + " (" + std::to_string(request_count) + ")###join-requests";
        if (administrator && ImGui::CollapsingHeader(requests_label.c_str())) {
            bool any_requests = false;
            for (const auto& request : state.activity.requests) {
                if (request.network_id != selected->network_id)
                    continue;
                any_requests = true;
                const auto device_text = hex_id(request.device_id);
                ImGui::PushID(device_text.c_str());
                clipped_member(device_display_name(state,selected->network_id,request.device_id),"##pending-member",false,0,(std::max)(design::px(60),ImGui::GetContentRegionAvail().x-design::px(100)));
                if(ImGui::IsItemHovered())device_tooltip(state,selected->network_id,request.device_id);
                ImGui::SameLine();
                ImGui::BeginDisabled(!connected || state.busy);
                if (ImGui::SmallButton(tr("Approve")))
                    attempt([&] {
                        networks_.submit(protocol::LocalCommand::approve,
                                         protocol::encode_network_member_request(
                                             {selected->network_id, request.device_id}));
                    });
                ImGui::EndDisabled();
                ImGui::PopID();
            }
            if (!any_requests)
                ImGui::TextDisabled("%s", tr("No new requests in this service session."));
            if (ImGui::CollapsingHeader(tr("Manage a device by ID"))) {
                ImGui::SetNextItemWidth(-1);
                ImGui::InputTextWithHint("##device", tr("Device ID"), device_id_.data(), device_id_.size());
                ImGui::BeginDisabled(!connected || state.busy || device_id_[0] == 0);
                for (const auto& action : {std::pair{tr("Invite"), protocol::LocalCommand::invite},
                                           std::pair{tr("Approve"), protocol::LocalCommand::approve}}) {
                    if (ImGui::Button(action.first))
                        attempt([&] {
                            networks_.submit(
                                action.second,
                                protocol::encode_network_member_request(
                                    {selected->network_id,
                                     parse_id<protocol::network_device_id_size>(device_id_.data())}));
                        });
                    ImGui::SameLine();
                }
                ImGui::NewLine();
                ImGui::EndDisabled();
            }
        }
    } else
        ImGui::TextWrapped(
            "%s",
            tr("Waiting for an active network address. The owner may still need to approve this device."));

    if (ImGui::CollapsingHeader(tr("Network options"))) {
        if (ImGui::Button(tr("Copy network ID")))
            ImGui::SetClipboardText(id.c_str());
        ImGui::SameLine();
        ImGui::BeginDisabled(!state.peers || state.peers->network_id != selected->network_id);
        if (ImGui::Button(tr("Copy network overview")) && state.peers) {
            const auto& peers = *state.peers;
            const auto* paths = state.paths && now - state.paths_updated_at < std::chrono::seconds(6)
                                    ? &*state.paths
                                    : nullptr;
            const auto overview =
                protocol::network_overview(peers, paths, connected, state.activity.device_id);
            const std::string report =
                std::string(tr("LanLink network: ")) + selected->name + tr("\nNetwork ID: ") + id +
                tr("\nVirtual IP: ") + ipv4(peers.own_address) + tr("\nOnline: ") +
                std::to_string(overview.online) + "/" + std::to_string(overview.total) + tr("\nDirect: ") +
                std::to_string(overview.direct) + tr(" Relay: ") + std::to_string(overview.relayed) +
                tr("\nKey epoch: ") + std::to_string(peers.key_epoch);
            ImGui::SetClipboardText(report.c_str());
        }
        ImGui::EndDisabled();
        ImGui::BeginDisabled(!connected || state.busy);
        if (administrator && ImGui::Button(tr("Create invitation")))
            attempt([&] {
                protocol::AccessRequest r;
                r.action = protocol::AccessAction::invite_issue;
                r.network_id = selected->network_id;
                r.lifetime_seconds = 900;
                r.max_uses = 1;
                networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(r));
            });
        if (administrator)
            ImGui::SameLine();
        if (ImGui::Button(tr("Leave network"))) {
            confirmation_ = protocol::LocalCommand::leave;
            confirmation_payload_ = protocol::encode_network_selection_request({selected->network_id});
            confirmation_text_ = tr("Leave this network? You will need approval to join it again.");
            confirm_dialog_ = true;
        }
        ImGui::EndDisabled();
        if (administrator && invitation_network_ == selected->network_id && !invitation_link_.empty()) {
            ImGui::TextWrapped("%s", tr("Invitation: one use, expires in 15 minutes. Share it privately."));
            if (ImGui::Button(tr("Copy invitation link")))
                ImGui::SetClipboardText(invitation_link_.c_str());
            if (state.servers) {
                ImGui::TextUnformatted(tr("Server registration code (optional)"));
                ImGui::SetNextItemWidth(-1);
                ImGui::InputText("##server-registration-code", server_registration_code_.data(),
                                 server_registration_code_.size(), ImGuiInputTextFlags_Password);
                if (ImGui::Button(tr("Copy server and network invitation")))
                    attempt([&] {
                        const auto& s = *state.servers;
                        auto p = std::find_if(s.profiles.begin(), s.profiles.end(),
                                              [&](const auto& p) { return p.id == s.selected_id; });
                        if (p == s.profiles.end())
                            throw std::runtime_error("Connect to a server first");
                        protocol::ServerInvitation invite;
                        invite.server = *p;
                        invite.server.id.clear();
                        invite.server.has_credential = false;
                        invite.registration_code = server_registration_code_.data();
                        invite.network_id = invitation_network_;
                        invite.network_invitation = protocol::parse_join_target(invitation_link_).invitation;
                        ImGui::SetClipboardText(protocol::make_server_invitation(invite).c_str());
                        server_registration_code_.fill(0);
                    });
            }
            ImGui::SameLine();
            if (ImGui::Button(tr("Copy invitation code")))
                ImGui::SetClipboardText(invitation_code_.c_str());
        }
        ImGui::BeginDisabled(!connected || state.busy);
        if (administrator && ImGui::SmallButton(tr("Revoke invitation links"))) {
            protocol::AccessRequest r;
            r.action = protocol::AccessAction::invite_revoke;
            r.network_id = selected->network_id;
            confirmation_ = protocol::LocalCommand::user_access;
            confirmation_payload_ = protocol::encode_access_request(r);
            confirmation_text_ = tr("Revoke all unused invitation links for this network?");
            confirm_dialog_ = true;
        }
        ImGui::EndDisabled();
    }
    if (ImGui::CollapsingHeader(tr("Network management")) || force_management_)
        management_.draw(networks_, state, *selected, preferences_.language, force_management_);
}

std::string DesktopView::ipv4(std::uint32_t address) {
    return format_ipv4(address);
}
} // namespace lanlink::ui
