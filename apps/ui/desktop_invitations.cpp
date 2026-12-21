#include "design.hpp"
#include "desktop_view.hpp"
#include "device_display.hpp"
#include "lanlink/protocol/join_target.hpp"
#include <algorithm>
#include <ctime>
namespace lanlink::ui {
namespace {
std::string invitation_time(std::int64_t milliseconds) {
    const auto value = static_cast<std::time_t>(milliseconds / 1000);
    std::tm tm{};
#ifdef _WIN32
    localtime_s(&tm, &value);
#else
    localtime_r(&value, &tm);
#endif
    char text[32]{};
    std::strftime(text, sizeof(text), "%m-%d %H:%M", &tm);
    return text;
}
} // namespace
void DesktopView::render_invitations(const NetworkSnapshot &state) {
    if (invitations_open_) {
        ImGui::OpenPopup(tr("Invitations"));
        invitations_open_ = false;
        invitations_visible_ = true;
        revoke_invitation_.reset();
        revoke_all_invitations_ = false;
        if (state.invitations_supported)
            attempt([&] {
                protocol::AccessRequest q;
                q.action = protocol::AccessAction::invitation_list;
                q.network_id = invitations_target_;
                networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(q));
            });
    }
    design::prepare_popup(460);
    bool visible = true;
    if (!ImGui::BeginPopupModal(tr("Invitations"), &visible,
                                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        invitations_visible_ = false;
        return;
    }
    invitations_visible_ = true;
    if (!selected_ || *selected_ != invitations_target_) {
        ImGui::CloseCurrentPopup();
        invitations_visible_ = false;
        ImGui::EndPopup();
        return;
    }
    auto target = std::find_if(state.networks.begin(), state.networks.end(),
                               [&](const auto &n) { return n.network_id == invitations_target_; });
    if (target == state.networks.end()) {
        ImGui::CloseCurrentPopup();
        invitations_visible_ = false;
        ImGui::EndPopup();
        return;
    }
    const auto now = std::chrono::steady_clock::now();
    const auto *usage = network_use_entry(state, invitations_target_);
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const bool manager = target->role == protocol::NetworkRole::owner ||
                         (usage && network_catalog_fresh(state, now) &&
                          usage->info.access_role == protocol::AccessRole::administrator) ||
                         (state.peers && state.peers->network_id == invitations_target_ &&
                          state.peers->policy && now - state.peers_updated_at < std::chrono::seconds(6) &&
                          protocol::policy_role(*state.peers->policy, state.activity.device_id) ==
                              protocol::AccessRole::administrator);
    ImGui::TextUnformatted(tr("Target network"));
    ImGui::SetNextItemWidth(-1);
    if (member_combo("##invitation-network", target->name)) {
        for (const auto &n : state.networks) {
            const auto *e = network_use_entry(state, n.network_id);
            if (n.role != protocol::NetworkRole::owner &&
                (!e || e->info.access_role != protocol::AccessRole::administrator))
                continue;
            if (clipped_member(n.name, ("##target-" + hex_id(n.network_id)).c_str(),
                               n.network_id == invitations_target_)) {
                choose_network(n.network_id);
                invitations_target_ = n.network_id;
                invitations_visible_ = true;
                next_diagnostics_ = {};
            }
        }
        ImGui::EndCombo();
    }
    ImGui::TextDisabled("%s", hex_id(invitations_target_).c_str());
    ImGui::Separator();
    static constexpr const char *choices[] = {"5 minutes", "15 minutes", "1 hour",
                                              "6 hours",   "24 hours",   "Custom duration"};
    ImGui::TextUnformatted(tr("Invitation validity"));
    ImGui::SetNextItemWidth(-1);
    if (ImGui::BeginCombo("##invitation-duration", tr(choices[invitation_duration_]))) {
        for (int i = 0; i < 6; ++i)
            if (ImGui::Selectable(tr(choices[i]), invitation_duration_ == i))
                invitation_duration_ = i;
        ImGui::EndCombo();
    }
    if (invitation_duration_ == 5) {
        ImGui::TextUnformatted(tr("Seconds"));
        ImGui::SetNextItemWidth(-1);
        ImGui::InputInt("##seconds", &invitation_seconds_);
    }
    ImGui::TextUnformatted(tr("Maximum uses"));
    ImGui::SetNextItemWidth(-1);
    ImGui::InputInt("##uses", &invitation_uses_);
    static constexpr int durations[] = {300, 900, 3600, 21600, 86400};
    const int lifetime = invitation_duration_ < 5 ? durations[invitation_duration_] : invitation_seconds_;
    const bool valid =
        lifetime >= 60 && lifetime <= 86400 && invitation_uses_ >= 1 && invitation_uses_ <= 100;
    if (!valid)
        ImGui::TextWrapped("%s", tr("Validity must be 60–86400 seconds and uses must be 1–100."));
    ImGui::BeginDisabled(!connected || !manager || state.busy || !valid);
    if (design::button(tr("Create invitation"), ImVec2(-1, 32), true))
        attempt([&] {
            protocol::AccessRequest q;
            q.action = protocol::AccessAction::invite_issue;
            q.network_id = invitations_target_;
            q.lifetime_seconds = static_cast<std::uint32_t>(lifetime);
            q.max_uses = static_cast<std::uint16_t>(invitation_uses_);
            networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(q));
            next_diagnostics_ = {};
        });
    ImGui::EndDisabled();
    if (invitation_network_ == invitations_target_ && !invitation_link_.empty()) {
        ImGui::TextWrapped(
            "%s", tr("Copy the new invitation now. Previous invitation secrets cannot be retrieved."));
        if (ImGui::Button(tr("Copy invitation link")))
            ImGui::SetClipboardText(invitation_link_.c_str());
        ImGui::SameLine();
        if (ImGui::Button(tr("Copy invitation code")))
            ImGui::SetClipboardText(invitation_code_.c_str());
        if (state.servers) {
            ImGui::SetNextItemWidth(-1);
            ImGui::InputTextWithHint("##registration", tr("Operator registration code (optional)"),
                                     server_registration_code_.data(), server_registration_code_.size(),
                                     ImGuiInputTextFlags_Password);
            if (ImGui::Button(tr("Copy server and network invitation")))
                attempt([&] {
                    const auto &s = *state.servers;
                    const auto p = std::find_if(s.profiles.begin(), s.profiles.end(),
                                                [&](const auto &p) { return p.id == s.selected_id; });
                    if (p == s.profiles.end())
                        throw std::runtime_error("Connect to a server first");
                    protocol::ServerInvitation invite;
                    invite.server = *p;
                    invite.server.id.clear();
                    invite.server.has_credential = false;
                    invite.registration_code = server_registration_code_.data();
                    invite.network_id = invitations_target_;
                    invite.network_invitation = protocol::parse_join_target(invitation_link_).invitation;
                    ImGui::SetClipboardText(protocol::make_server_invitation(invite).c_str());
                    server_registration_code_.fill(0);
                });
        }
    }
    ImGui::SeparatorText(tr("Issued invitations"));
    if (!state.invitations_supported)
        ImGui::TextWrapped("%s",
                           tr("This Relay does not support invitation history or individual revocation."));
    if (!state.invitations_error.empty())
        ImGui::TextWrapped("%s", tr(state.invitations_error.c_str()));
    const auto *list = state.invitations && state.invitations->network_id == invitations_target_ &&
                               state.invitations->code == protocol::NetworkResultCode::success
                           ? &*state.invitations
                           : nullptr;
    const auto age =
        std::chrono::duration_cast<std::chrono::seconds>(now - state.invitations_updated_at).count();
    const bool fresh = list && connected && age < 6;
    if (list)
        ImGui::Text("%s: %lld s", tr("Last refresh"), static_cast<long long>(age));
    if (list && !fresh)
        ImGui::TextWrapped("%s", tr("Invitation state is stale. Refresh before changing it."));
    const auto time =
        list ? list->server_time_ms +
                   (std::max)(std::int64_t{0}, std::chrono::duration_cast<std::chrono::milliseconds>(
                                                   now - state.invitations_updated_at)
                                                   .count())
             : 0;
    const auto height = (std::min)(design::px(190), ImGui::GetMainViewport()->WorkSize.y * .25f);
    if (ImGui::BeginChild("invitation-list", ImVec2(0, height), ImGuiChildFlags_Borders)) {
        if (list &&
            ImGui::BeginTable("invitations", 4, ImGuiTableFlags_RowBg | ImGuiTableFlags_SizingStretchProp)) {
            ImGui::TableSetupColumn(tr("Invitation / issued"));
            ImGui::TableSetupColumn(tr("Expires"));
            ImGui::TableSetupColumn(tr("Uses"));
            ImGui::TableSetupColumn(tr("Status"));
            ImGui::TableHeadersRow();
            for (const auto &i : list->invitations) {
                const auto id = hex_id(i.id);
                ImGui::PushID(id.c_str());
                ImGui::TableNextRow();
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(id.substr(0, 8).c_str());
                if (ImGui::IsItemHovered())
                    ImGui::SetTooltip("%s", id.c_str());
                ImGui::TextDisabled("%s", i.created_at_ms ? invitation_time(*i.created_at_ms).c_str()
                                                          : tr("Not recorded"));
                ImGui::TableNextColumn();
                ImGui::TextUnformatted(invitation_time(i.expires_at_ms).c_str());
                ImGui::TableNextColumn();
                if (i.maximum_uses)
                    ImGui::Text("%u / %u", static_cast<unsigned>(*i.maximum_uses - i.remaining_uses),
                                static_cast<unsigned>(*i.maximum_uses));
                else
                    ImGui::Text("%s: %u", tr("Remaining"), static_cast<unsigned>(i.remaining_uses));
                ImGui::TableNextColumn();
                const char *status = !fresh                    ? "Unavailable"
                                     : i.revoked               ? "Revoked"
                                     : i.expires_at_ms <= time ? "Expired"
                                     : !i.remaining_uses       ? "Used up"
                                                               : "Active";
                ImGui::TextUnformatted(tr(status));
                ImGui::BeginDisabled(!fresh || !manager || state.busy || i.revoked || !i.remaining_uses ||
                                     i.expires_at_ms <= time);
                if (ImGui::SmallButton(tr("Revoke"))) {
                    revoke_invitation_ = i.id;
                    revoke_all_invitations_ = false;
                }
                ImGui::EndDisabled();
                ImGui::PopID();
            }
            ImGui::EndTable();
        } else if (!list)
            ImGui::TextWrapped("%s", tr("Waiting for invitation information."));
        if (list && list->invitations.empty())
            ImGui::TextUnformatted(tr("No issued invitations."));
    }
    ImGui::EndChild();
    ImGui::BeginDisabled(!connected || !manager || state.busy);
    if (ImGui::Button(tr("Revoke all active invitations"))) {
        revoke_all_invitations_ = true;
        revoke_invitation_.reset();
    }
    ImGui::EndDisabled();
    if (revoke_all_invitations_ || revoke_invitation_) {
        ImGui::TextWrapped("%s",
                           tr("Revoke the selected invitation access? Existing members remain joined."));
        if (revoke_invitation_)
            ImGui::TextWrapped("%s", hex_id(*revoke_invitation_).c_str());
        ImGui::BeginDisabled(!connected || !manager || state.busy ||
                             (revoke_invitation_ && !state.invitations_supported));
        if (ImGui::Button(tr("Confirm")))
            attempt([&] {
                protocol::AccessRequest q;
                q.network_id = invitations_target_;
                q.action = revoke_all_invitations_ ? protocol::AccessAction::invite_revoke
                                                   : protocol::AccessAction::invitation_revoke_one;
                if (revoke_invitation_)
                    q.invitation_id = *revoke_invitation_;
                networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(q));
                revoke_invitation_.reset();
                revoke_all_invitations_ = false;
                next_diagnostics_ = {};
            });
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel"))) {
            revoke_invitation_.reset();
            revoke_all_invitations_ = false;
        }
    }
    if (ImGui::Button(tr("Refresh")) && state.invitations_supported)
        attempt([&] {
            protocol::AccessRequest q;
            q.action = protocol::AccessAction::invitation_list;
            q.network_id = invitations_target_;
            networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(q));
        });
    ImGui::SameLine();
    if (ImGui::Button(tr("Close"))) {
        ImGui::CloseCurrentPopup();
        visible = false;
    }
    invitations_visible_ = visible;
    ImGui::EndPopup();
}
} // namespace lanlink::ui
