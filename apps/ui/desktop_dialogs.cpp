#include "desktop_view.hpp"
#include "design.hpp"
#include "format.hpp"
#include "device_display.hpp"
#include "lanlink/core/component.hpp"
#include "lanlink/protocol/game_profiles.hpp"
#include "lanlink/protocol/network_workflow.hpp"
#include "lanlink/protocol/network_overview.hpp"
#include <algorithm>
#include <cstdio>

namespace lanlink::ui {
void DesktopView::render_settings(const NetworkSnapshot& state) {
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    if (settings_open_) {
        ImGui::OpenPopup(tr("Settings"));
        settings_open_ = false;
    }
    design::prepare_popup();
    bool settings_visible = true;
    if (ImGui::BeginPopupModal(tr("Settings"), &settings_visible,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        int language = preferences_.language == lanlink::core::UiLanguage::korean ? 1 : 0;
        const char* languages[]{"English", "한국어"};
        ImGui::TextUnformatted(tr("Language"));
        ImGui::SetNextItemWidth(-1);
        if (ImGui::Combo("##language", &language, languages, 2)) {
            preferences_.language = language == 1 ? core::UiLanguage::korean : core::UiLanguage::english;
            attempt([&] { save_preferences(preferences_); });
            ImGui::CloseCurrentPopup();
            settings_open_ = true;
        }
        const auto& installed=updates_.installed();ImGui::Text("LanLink %s  /  %s %llu",installed.version.c_str(),tr("Build"),static_cast<unsigned long long>(installed.build));
        bool automatic_updates=preferences_.automatic_updates;
        if(ImGui::Checkbox(tr("Automatically check for updates"),&automatic_updates))attempt([&]{preferences_.automatic_updates=automatic_updates;save_update_preferences(preferences_);});
        if(design::button(tr("Check for updates"))){updates_open_=true;begin_update_check();ImGui::CloseCurrentPopup();}
        if (design::button(tr("Diagnostics"))) {
            diagnostics_open_ = true;
            ImGui::CloseCurrentPopup();
        }
#ifdef _WIN32
        bool close_to_tray = preferences_.close_to_tray, ui_autostart = preferences_.ui_autostart;
        if (ImGui::Checkbox(tr("Keep the UI in the tray when closing the window"), &close_to_tray))
            attempt([&] {
                auto next = preferences_;
                next.close_to_tray = close_to_tray;
                save_preferences(next);
                preferences_ = next;
            });
        if (ImGui::Checkbox(tr("Start the UI at Windows sign-in"), &ui_autostart))
            attempt([&] {
                auto next = preferences_;
                next.ui_autostart = ui_autostart;
                save_preferences(next);
                preferences_ = next;
            });
        ImGui::TextWrapped(
            "%s",
            tr("Service startup is managed separately in Windows Services. Exiting the UI keeps the service and connection running."));
#endif
        if (state.servers && state.servers->store_error.empty()) {
            bool automatic = state.servers->auto_connect;
            ImGui::BeginDisabled(state.busy);
            if (ImGui::Checkbox(tr("Connect the selected server when the service starts"), &automatic))
                attempt([&] {
                    protocol::ServerRequest r;
                    r.action = protocol::ServerAction::set_auto_connect;
                    r.auto_connect = automatic;
                    networks_.submit(protocol::LocalCommand::server_profiles,
                                     protocol::encode_server_request(r));
                });
            ImGui::EndDisabled();
        }
        ImGui::SeparatorText(tr("This device"));
        ImGui::TextWrapped("%s",state.device_name.empty()?tr("Device name unavailable"):state.device_name.c_str());
        ImGui::SetNextItemWidth(-1);ImGui::InputTextWithHint("##rename-device",tr("Device name"),device_name_input_.data(),device_name_input_.size());
        ImGui::BeginDisabled(!connected || state.busy || !state.device_names_supported || !device_name_input_[0]);
        if(ImGui::Button(tr("Save device name")))attempt([&]{protocol::AccessRequest request;request.action=protocol::AccessAction::device_rename;request.text=device_name_input_.data();protocol::validate_device_name(request.text);networks_.submit(protocol::LocalCommand::user_access,protocol::encode_access_request(request));device_name_input_.fill(0);next_diagnostics_={};});
        ImGui::EndDisabled();
        if(!state.device_name_error.empty())ImGui::TextWrapped("%s",tr(state.device_name_error.c_str()));
        const auto device = hex_id(state.activity.device_id);
        const bool has_identity =
            std::any_of(state.activity.device_id.begin(), state.activity.device_id.end(),
                        [](std::byte value) { return value != std::byte{0}; });
        ImGui::BeginDisabled(!has_identity);
        if (ImGui::Button(tr("Copy device ID")))
            ImGui::SetClipboardText(device.c_str());
        ImGui::EndDisabled();
        if (!state.service_online && ImGui::Button(tr(start_label_.c_str())))
            attempt([&] {
                start_service_();
                next_diagnostics_ = {};
            });
        if (ImGui::CollapsingHeader(tr("Account (optional)"))) {
            ImGui::TextWrapped("%s", tr("Group your devices. Server registration works without an account."));
            ImGui::BeginDisabled(!connected || state.busy);
            if (ImGui::Button(tr("Refresh account")))
                attempt([&] {
                    protocol::AccessRequest r;
                    r.action = protocol::AccessAction::account_status;
                    networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(r));
                });
            ImGui::SetNextItemWidth(-1);
            ImGui::InputTextWithHint("##accountname", tr("Account or device name"), account_name_.data(),
                                     account_name_.size());
            if (ImGui::Button(tr("Create optional account")))
                attempt([&] {
                    protocol::AccessRequest r;
                    r.action = protocol::AccessAction::account_create;
                    r.text = account_name_.data();
                    networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(r));
                });
            ImGui::SetNextItemWidth(-1);
            ImGui::InputTextWithHint("##enrollment", tr("Enrollment code"), enrollment_input_.data(),
                                     enrollment_input_.size(), ImGuiInputTextFlags_Password);
            if (ImGui::Button(tr("Enroll this device")))
                attempt([&] {
                    protocol::AccessRequest r;
                    r.action = protocol::AccessAction::device_enroll;
                    r.text = account_name_.data();
                    r.secret = enrollment_input_.data();
                    networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(r));
                    std::fill(enrollment_input_.begin(), enrollment_input_.end(), 0);
                });
            if (account_ && account_->code == protocol::NetworkResultCode::success) {
                ImGui::TextWrapped("%s", account_->text.c_str());
                if (ImGui::Button(tr("Generate enrollment code")))
                    attempt([&] {
                        protocol::AccessRequest r;
                        r.action = protocol::AccessAction::enrollment_issue;
                        networks_.submit(protocol::LocalCommand::user_access,
                                         protocol::encode_access_request(r));
                    });
                if (!enrollment_code_.empty() && ImGui::Button(tr("Copy enrollment code")))
                    ImGui::SetClipboardText(enrollment_code_.c_str());
                if (!enrollment_code_.empty())
                    ImGui::TextWrapped("%s", tr("Enrollment expires after five minutes and one use."));
                for (const auto& enrolled : account_->devices) {
                    const auto enrolled_id = hex_id(enrolled.device_id);
                    ImGui::PushID(enrolled_id.c_str());
                    ImGui::TextWrapped("%s%s", enrolled.label.c_str(),
                                       enrolled.revoked ? tr(" (revoked)") : "");
                    if (!enrolled.revoked && enrolled.device_id != state.activity.device_id &&
                        ImGui::SmallButton(tr("Revoke device"))) {
                        protocol::AccessRequest r;
                        r.action = protocol::AccessAction::device_revoke;
                        r.device_id = enrolled.device_id;
                        confirmation_ = protocol::LocalCommand::user_access;
                        confirmation_payload_ = protocol::encode_access_request(r);
                        confirmation_text_ = enrolled.label+"\n"+enrolled_id+"\n"+tr("Revoke this enrolled device and remove its network access?");
                        confirm_dialog_ = true;
                    }
                    ImGui::PopID();
                }
            }
            ImGui::EndDisabled();
        }
        ImGui::Separator();
        ImGui::TextDisabled("LanLink %s", core::project_version().data());
        if (ImGui::Button(tr("Close")))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void DesktopView::render_diagnostics(const NetworkSnapshot& state) {
    const bool unconfigured =
        state.service_online && state.diagnostics &&
        state.diagnostics->configuration == protocol::ClientConfigurationState::unconfigured;
    if (diagnostics_open_) {
        ImGui::OpenPopup(tr("Diagnostics"));
        diagnostics_open_ = false;
    }
    design::prepare_popup(600);
    bool diagnostics_visible = true;
    if (ImGui::BeginPopupModal(tr("Diagnostics"), &diagnostics_visible,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        render_peer_diagnostics(state);
        if (!state.error.empty())
            ImGui::TextWrapped("%s", state.error.c_str());
        if (!state.service_error.empty())
            ImGui::TextWrapped("%s", tr(state.service_error.c_str()));
        if (!state.server_error.empty())
            ImGui::TextWrapped("%s", tr(state.server_error.c_str()));
        if (state.servers && !state.servers->notice.empty())
            ImGui::TextWrapped("%s", tr(state.servers->notice.c_str()));
        if (ImGui::CollapsingHeader(tr("Game network diagnostics"), ImGuiTreeNodeFlags_DefaultOpen)) {
            if (state.games) {
                const auto& metrics = *state.games;
                ImGui::Text(tr("Virtual adapter MTU: %u  /  Rejected packets: %llu"),
                            static_cast<unsigned>(metrics.mtu),
                            static_cast<unsigned long long>(metrics.rejected_packets));
                if (metrics.adapter_failed)
                    ImGui::TextColored(ImVec4(1, .5f, .4f, 1), "%s",
                                       tr("The virtual adapter failed. Restart the LanLink service."));
                const auto current =
                    std::find_if(metrics.networks.begin(), metrics.networks.end(), [&](const auto& item) {
                        return selected_ && item.network_id == *selected_;
                    });
                if (current != metrics.networks.end()) {
                    ImGui::Text(tr("Virtual subnet: %s/%u  /  Online peers: %u"),
                                ipv4(current->subnet).c_str(), static_cast<unsigned>(current->prefix_length),
                                current->online_peers);
                    ImGui::Text(tr("Discovery: %llu sent / %llu received"),
                                static_cast<unsigned long long>(current->discovery_sent),
                                static_cast<unsigned long long>(current->discovery_received));
                    ImGui::TextDisabled(
                        tr("Suppressed: %llu rate limited / %llu duplicates / %llu reflections"),
                        static_cast<unsigned long long>(current->rate_limited),
                        static_cast<unsigned long long>(current->duplicates),
                        static_cast<unsigned long long>(current->reflections));
                    if (!current->online_peers)
                        ImGui::TextWrapped(
                            "%s",
                            tr("No other authenticated device is online. Check that the host joined this network and was approved."));
                    else if (!current->discovery_received)
                        ImGui::TextWrapped(
                            "%s",
                            tr("No inbound discovery has been observed in this session. Refresh the game's LAN list and check the host's game server and firewall rules."));
                    if (ImGui::Button(tr("Copy game diagnostics"))) {
                        const auto report =
                            std::string(tr("LanLink game diagnostics\nVirtual IP: ")) +
                            ipv4(current->address) + tr("\nSubnet: ") + ipv4(current->subnet) + "/" +
                            std::to_string(current->prefix_length) + "\nMTU: " + std::to_string(metrics.mtu) +
                            tr("\nOnline peers: ") + std::to_string(current->online_peers) +
                            tr("\nDiscovery sent/received: ") + std::to_string(current->discovery_sent) +
                            "/" + std::to_string(current->discovery_received) + tr("\nRate limited: ") +
                            std::to_string(current->rate_limited) +
                            tr("\nFirewall/game server status: not measured");
                        ImGui::SetClipboardText(report.c_str());
                    }
                } else
                    ImGui::TextWrapped("%s",
                                       tr("Select an approved network with an active virtual address."));
                if (metrics.truncated)
                    ImGui::TextDisabled("%s", tr("Showing a limited number of network diagnostics."));
            } else
                ImGui::TextWrapped(
                    "%s",
                    tr("Game telemetry is unavailable. Check the background service and use matching UI/service versions."));
            ImGui::TextWrapped(
                "%s",
                tr("If LAN search fails, connect to the host's virtual IPv4 and game port. Both devices must use the same game version and virtual network."));
            ImGui::TextWrapped(
                "%s",
                tr("Allow the game's required inbound ports on the LanLink adapter. Firewall and game-server rules are not measured automatically."));
            const auto profiles = protocol::game_profiles();
            const char* selection =
                game_profile_ >= 0 && static_cast<std::size_t>(game_profile_) < profiles.size()
                    ? profiles[static_cast<std::size_t>(game_profile_)].name.data()
                    : tr("General guidance");
            if (ImGui::BeginCombo(tr("Game profile"), selection)) {
                if (ImGui::Selectable(tr("General guidance"), game_profile_ == -1))
                    game_profile_ = -1;
                for (std::size_t index = 0; index < profiles.size(); ++index)
                    if (ImGui::Selectable(profiles[index].name.data(),
                                          game_profile_ == static_cast<int>(index)))
                        game_profile_ = static_cast<int>(index);
                ImGui::EndCombo();
            }
            if (game_profile_ >= 0 && static_cast<std::size_t>(game_profile_) < profiles.size()) {
                const auto& profile = profiles[static_cast<std::size_t>(game_profile_)];
                ImGui::Text(tr("Version %s / UDP %u-%u"), profile.version.data(),
                            static_cast<unsigned>(profile.first_port),
                            static_cast<unsigned>(profile.last_port));
                ImGui::TextWrapped("%s", tr(profile.guidance.data()));
            }
        }
        if (ImGui::CollapsingHeader(tr("Connection details"), ImGuiTreeNodeFlags_DefaultOpen)) {
            if (state.diagnostics) {
                const auto& d = *state.diagnostics;
                if (unconfigured)
                    ImGui::TextUnformatted(tr("No server configured"));
                else
                    ImGui::Text(tr("Relay transport: %s   /   Reconnects: %u"),
                                d.tcp_fallback ? tr("TLS over TCP") : tr("QUIC over UDP"), d.reconnects);
                if (d.rtt_us)
                    ImGui::Text(tr("Relay latency: %.1f ms"), *d.rtt_us / 1000.0);
                ImGui::Text(tr("Upload %.1f KiB/s   /   Download %.1f KiB/s"), send_rate_ / 1024.0,
                            receive_rate_ / 1024.0);
                ImGui::TextDisabled(tr("Sent %s   /   Received %s"), format_bytes(d.sent_bytes).c_str(),
                                    format_bytes(d.received_bytes).c_str());
                if (state.paths) {
                    unsigned direct = 0, relayed = 0;
                    for (const auto& peer : state.paths->peers) {
                        direct += peer.path.kind == protocol::PathKind::direct_quic;
                        relayed += peer.path.kind == protocol::PathKind::relay_quic ||
                                   peer.path.kind == protocol::PathKind::relay_tls;
                    }
                    ImGui::Text(tr("Peer paths: %u Direct / %u Relay"), direct, relayed);
                    if (state.paths->truncated)
                        ImGui::TextDisabled("%s", tr("Showing a limited number of peer paths."));
                }
                if (!d.last_error.empty())
                    ImGui::TextWrapped(tr("Last connection error: %s"), tr(d.last_error.c_str()));
            } else
                ImGui::TextWrapped(
                    "%s",
                    tr("The background service is unavailable. Start the service or repair the LanLink installation."));
        }
        if (ImGui::Button(tr("Close")))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

void DesktopView::render_network_dialogs(const NetworkSnapshot& state) {
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    if (create_dialog_) {
        close_create_ = false;
        ImGui::OpenPopup(tr("Create network"));
        create_dialog_ = false;
    }
    if (join_dialog_) {
        close_join_ = false;
        ImGui::OpenPopup(tr("Join network"));
        join_dialog_ = false;
    }
    if (confirm_dialog_) {
        ImGui::OpenPopup(tr("Confirm network change"));
        confirm_dialog_ = false;
    }
    design::prepare_popup(460);
    if (ImGui::BeginPopupModal(tr("Create network"), nullptr,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        const float action_width = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * .5f;
        ImGui::TextUnformatted(tr("Name your private network."));
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##name", tr("Network name"), name_.data(), name_.size());
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##createpassword", tr("Password (optional)"), create_password_.data(),
                                 create_password_.size(), ImGuiInputTextFlags_Password);
        if (create_password_[0])
            ImGui::Checkbox(tr("Require owner approval"), &require_approval_);
        ImGui::BeginDisabled(!connected || state.busy || name_[0] == 0);
        if (ImGui::Button(tr("Create"), ImVec2(action_width, 0))) {
            attempt([&] {
                const auto request = protocol::create_network_command(name_.data(), create_password_.data(),
                                                                      require_approval_);
                networks_.submit(request.command, request.payload);
            });
            if (local_error_.empty())
                std::fill(create_password_.begin(), create_password_.end(), 0);
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel"), ImVec2(action_width, 0))) {
            std::fill(create_password_.begin(), create_password_.end(), 0);
            ImGui::CloseCurrentPopup();
        }
        if (!state.error.empty())
            ImGui::TextWrapped("%s", tr(state.error.c_str()));
        if (!local_error_.empty())
            ImGui::TextWrapped("%s", tr(local_error_.c_str()));
        if (close_create_) {
            ImGui::CloseCurrentPopup();
            close_create_ = false;
        }
        ImGui::EndPopup();
    }
    design::prepare_popup(480);
    if (ImGui::BeginPopupModal(tr("Join network"), nullptr,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        const float action_width = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * .5f;
        ImGui::TextWrapped("%s", tr("Paste a network ID, invitation link or invitation code."));
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##network", tr("Network ID or invitation"), network_id_.data(),
                                 network_id_.size());
        ImGui::SetNextItemWidth(-1);
        ImGui::InputTextWithHint("##joinpassword", tr("Network password (if required)"),
                                 join_password_.data(), join_password_.size(), ImGuiInputTextFlags_Password);
        ImGui::BeginDisabled(!connected || state.busy || network_id_[0] == 0);
        if (ImGui::Button(tr("Send join request"), ImVec2(action_width, 0))) {
            attempt([&] {
                if (std::string_view(network_id_.data()).starts_with("lanlink://connect/")) {
                    open_invitation(network_id_.data());
                    return;
                }
                const auto request =
                    protocol::join_network_command(network_id_.data(), join_password_.data());
                networks_.submit(request.command, request.payload);
            });
            if (local_error_.empty())
                std::fill(join_password_.begin(), join_password_.end(), 0);
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel"), ImVec2(action_width, 0))) {
            std::fill(join_password_.begin(), join_password_.end(), 0);
            ImGui::CloseCurrentPopup();
        }
        if (close_join_) {
            ImGui::CloseCurrentPopup();
            close_join_ = false;
        }
        if (!state.error.empty())
            ImGui::TextWrapped("%s", tr(state.error.c_str()));
        if (!local_error_.empty())
            ImGui::TextWrapped("%s", tr(local_error_.c_str()));
        ImGui::EndPopup();
    }
    design::prepare_popup(460);
    if (ImGui::BeginPopupModal(tr("Confirm network change"), nullptr,
                               ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
        const float action_width = (ImGui::GetContentRegionAvail().x - ImGui::GetStyle().ItemSpacing.x) * .5f;
        if (close_confirmation_) {
            ImGui::CloseCurrentPopup();
            close_confirmation_ = false;
        }
        ImGui::TextWrapped("%s", tr(confirmation_text_.c_str()));
        ImGui::BeginDisabled(!connected || state.busy);
        if (ImGui::Button(tr("Confirm"), ImVec2(action_width, 0))) {
            attempt([&] { networks_.submit(confirmation_, confirmation_payload_); });
            if (local_error_.empty())
                ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel"), ImVec2(action_width, 0)))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
}

} // namespace lanlink::ui
