#include "desktop_view.hpp"
#include "device_display.hpp"
#include <algorithm>

namespace lanlink::ui {
const char* DesktopView::tr(const char* text) const {
    return lanlink::core::localized_text(preferences_.language, text).data();
}

void DesktopView::poll_background() {
    namespace protocol = lanlink::protocol;
    const auto now = std::chrono::steady_clock::now();
    if (now >= next_diagnostics_) {
        const auto current = networks_.snapshot();
        if (current.servers && !current.servers->selected_id.empty())
            preferred_server_ = current.servers->selected_id;
        attempt([&] {
            networks_.submit(protocol::LocalCommand::server_profiles, protocol::encode_server_request({}));
            networks_.submit(protocol::LocalCommand::diagnostics);
            networks_.submit(protocol::LocalCommand::path_diagnostics);
            networks_.submit(protocol::LocalCommand::game_diagnostics);
            networks_.submit(protocol::LocalCommand::activity);
            if(current.diagnostics && current.diagnostics->authenticated && current.device_names_supported) {
                protocol::AccessRequest names;names.action=protocol::AccessAction::device_name;
                networks_.submit(protocol::LocalCommand::user_access,protocol::encode_access_request(names));
                if (selected_) {
                    const auto *usage = network_use_entry(current, *selected_);
                    if (!usage || usage->info.membership == protocol::NetworkResultCode::success) {
                        names.action = current.usage && current.usage->supported
                                           ? protocol::AccessAction::member_activity
                                           : protocol::AccessAction::member_directory;
                        names.network_id = *selected_;
                        networks_.submit(protocol::LocalCommand::user_access,
                                         protocol::encode_access_request(names));
                    }
                }
            }
            const auto *selected_usage = selected_ ? network_use_entry(current, *selected_) : nullptr;
            if (selected_ && (!selected_usage || selected_usage->state == protocol::NetworkUseState::active))
                networks_.submit(protocol::LocalCommand::peers,
                                 protocol::encode_network_selection_request({*selected_}));
            networks_.submit(protocol::LocalCommand::list, protocol::encode_network_list_request());
            networks_.submit(protocol::LocalCommand::network_use, protocol::encode_network_use_request({}));
            if (invitations_visible_ && current.invitations_supported && current.diagnostics &&
                current.diagnostics->authenticated) {
                protocol::AccessRequest q;
                q.action = protocol::AccessAction::invitation_list;
                q.network_id = invitations_target_;
                networks_.submit(protocol::LocalCommand::user_access, protocol::encode_access_request(q));
            }
        });
        next_diagnostics_ = now + std::chrono::seconds{2};
    }
}

DesktopView::TrayState DesktopView::tray_state() const {
    const auto state = networks_.snapshot();
    const bool requested = state.servers && !state.servers->selected_id.empty();
    const protocol::ServerProfile* selected = nullptr;
    if (state.servers) {
        for (const auto& p : state.servers->profiles)
            if (p.id == preferred_server_)
                selected = &p;
        if (!selected && !state.servers->profiles.empty())
            selected = &state.servers->profiles.front();
    }
    const bool registered = selected && selected->has_credential;
    const bool fault = state.servers && !state.servers->store_error.empty();
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const bool error = requested && state.diagnostics && !state.diagnostics->last_error.empty();
    std::string status = tr(!state.service_online ? "Service unavailable"
                            : fault               ? "Profile recovery"
                            : connected           ? "Connected"
                            : error               ? "Connection error"
                            : requested           ? "Connecting"
                                                  : "Disconnected");
    if (requested)
        for (const auto& p : state.servers->profiles)
            if (p.id == state.servers->selected_id) {
                status += " - " + p.name;
                break;
            }
    return {std::move(status), state.service_online && !state.busy && !fault && registered && !requested,
            state.service_online && !state.busy && requested};
}

void DesktopView::tray_connection(bool connect) {
    attempt([&] {
        const auto state = networks_.snapshot();
        if (!state.servers || !state.servers->store_error.empty())
            return;
        protocol::ServerRequest request;
        request.action = connect ? protocol::ServerAction::connect : protocol::ServerAction::disconnect;
        if (connect) {
            auto chosen = std::find_if(state.servers->profiles.begin(), state.servers->profiles.end(),
                                       [&](const auto& p) { return p.id == preferred_server_; });
            if (chosen == state.servers->profiles.end() && !state.servers->profiles.empty())
                chosen = state.servers->profiles.begin();
            if (chosen == state.servers->profiles.end() || !chosen->has_credential)
                return;
            request.profile.id = chosen->id;
        }
        networks_.submit(protocol::LocalCommand::server_profiles, protocol::encode_server_request(request));
        next_diagnostics_ = {};
    });
}

bool DesktopView::close_to_tray() const noexcept {
    return preferences_.close_to_tray;
}

void DesktopView::apply_snapshot(const NetworkSnapshot& state, std::chrono::steady_clock::time_point now) {
    if (state.servers && server_epoch_ != state.servers->connection_epoch) {
        if (server_epoch_) {
            selected_.reset();
            selection_hint_.reset();
            account_.reset();
            device_name_input_.fill(0);
            enrollment_code_.clear();
            invitation_link_.clear();
            invitation_code_.clear();
            invitations_target_ = {};
            invitations_visible_ = false;
            diagnostic_peer_.reset();
            diagnostic_network_ = {};
            close_create_ = true;
            close_join_ = true;
            close_confirmation_ = true;
            confirmation_payload_.clear();
            create_password_.fill(0);
            join_password_.fill(0);
            network_id_.fill(0);
            enrollment_input_.fill(0);
            server_registration_code_.fill(0);
        }
        server_epoch_ = state.servers->connection_epoch;
    }
    if (state.operation_generation != operation_generation_ && state.last_operation) {
        operation_generation_ = state.operation_generation;
        const auto& operation = *state.last_operation;
        if (operation.code == protocol::NetworkResultCode::success ||
            operation.code == protocol::NetworkResultCode::pending_approval) {
            if (operation.operation == protocol::NetworkOperation::create)
                close_create_ = true;
            if (operation.operation == protocol::NetworkOperation::join)
                close_join_ = true;
            if (operation.code == protocol::NetworkResultCode::success)
                selection_hint_ = operation.network_id;
        }
    }
    if (selection_hint_ && std::any_of(state.networks.begin(), state.networks.end(),
                                       [&](const auto& n) { return n.network_id == *selection_hint_; })) {
        choose_network(selection_hint_);
        selection_hint_.reset();
    }
    if (state.access_generation != access_generation_ && state.access) {
        access_generation_ = state.access_generation;
        if (state.access->action <= protocol::AccessAction::device_revoke) {
            account_ = state.access;
            if (!state.access->secret.empty())
                enrollment_code_ = state.access->secret;
        }
        if (state.access->action == protocol::AccessAction::invite_issue &&
            state.access->code == protocol::NetworkResultCode::success) {
            invitation_link_ = state.access->secret;
            invitation_code_ = state.access->text;
            invitation_network_ = state.access->network_id;
        }
        if (state.access->action == protocol::AccessAction::invite_revoke &&
            state.access->code == protocol::NetworkResultCode::success) {
            invitation_link_.clear();
            invitation_code_.clear();
        }
    }
    if (selected_ && std::none_of(state.networks.begin(), state.networks.end(),
                                  [&](const auto& network) { return network.network_id == *selected_; }))
        choose_network(std::nullopt);
    if (!selected_ && !state.networks.empty()) {
        choose_network(state.networks.front().network_id);
    }
    if (state.diagnostics && state.diagnostics_generation != last_diagnostics_generation_) {
        const auto& current = *state.diagnostics;
        if (last_diagnostics_generation_ != 0 && last_connected_ && current.connected &&
            last_tcp_ == current.tcp_fallback && last_reconnects_ == current.reconnects &&
            current.sent_bytes >= last_sent_bytes_ && current.received_bytes >= last_received_bytes_) {
            const auto elapsed = std::chrono::duration<double>(now - last_diagnostics_time_).count();
            if (elapsed > 0) {
                send_rate_ = (current.sent_bytes - last_sent_bytes_) / elapsed;
                receive_rate_ = (current.received_bytes - last_received_bytes_) / elapsed;
            }
        } else {
            send_rate_ = 0;
            receive_rate_ = 0;
        }
        last_diagnostics_generation_ = state.diagnostics_generation;
        last_diagnostics_time_ = now;
        last_sent_bytes_ = current.sent_bytes;
        last_received_bytes_ = current.received_bytes;
        last_tcp_ = current.tcp_fallback;
        last_connected_ = current.connected;
        last_reconnects_ = current.reconnects;
    }
}

} // namespace lanlink::ui
