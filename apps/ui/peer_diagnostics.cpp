#include "peer_diagnostics.hpp"
#include "lanlink/core/component.hpp"
#include "lanlink/core/error.hpp"
#include "snapshot_helpers.hpp"
#include <iomanip>
#include <sstream>
namespace lanlink::ui {
const char *diagnostic_state_name(DiagnosticState s) noexcept {
    switch (s) {
    case DiagnosticState::normal:
        return "Normal";
    case DiagnosticState::error:
        return "Error";
    case DiagnosticState::waiting:
        return "Waiting";
    case DiagnosticState::unavailable:
        return "Unavailable";
    case DiagnosticState::not_applicable:
        return "Not applicable";
    }
    return "Unavailable";
}
PeerDiagnosis diagnose_peer(const NetworkSnapshot &s, const protocol::NetworkId &network,
                            const auth::DeviceId &device, core::UiLanguage language,
                            std::chrono::steady_clock::time_point now) {
    using D = DiagnosticState;
    PeerDiagnosis out;
    const auto tr = [&](const char *text) { return std::string(core::localized_text(language, text)); };
    const auto current = [&](auto time) {
        return time != std::chrono::steady_clock::time_point{} && now >= time &&
               now - time < std::chrono::seconds(6);
    };
    const auto add = [&](const char *label, D status, std::string detail) {
        out.findings.push_back({tr(label), std::move(detail), status});
    };
    const auto *usage = network_use_entry(s, network);
    const bool catalog = network_catalog_fresh(s, now);
    const bool local = current(s.service_updated_at) && s.service_online;
    const bool diagnostics = current(s.diagnostics_updated_at) && s.diagnostics.has_value();
    const bool relay = local && diagnostics && s.diagnostics->authenticated;
    const bool games = current(s.games_updated_at) && s.games.has_value();
    const auto *peers =
        s.peers && s.peers->network_id == network && current(s.peers_updated_at) ? &*s.peers : nullptr;
    const bool directory = current(s.directory_updated_at) && s.member_directory &&
                           s.member_directory->network_id == network &&
                           s.member_directory->code == protocol::NetworkResultCode::success;
    const auto *member = directory ? member_display(s, network, device) : nullptr;
    const bool own = device == s.activity.device_id;
    bool present = member && !member->pending, online = member && member->online,
         enabled = !member || member->active;
    if (!directory && peers) {
        if (own) {
            present = true;
            online = relay;
        } else
            for (const auto &p : peers->peers)
                if (p.device_id == device) {
                    present = true;
                    online = relay && p.signed_key.has_value();
                }
    }
    if (own && usage && !usage->enabled) {
        enabled = false;
        online = false;
    }
    const protocol::GameNetworkStatus *game = nullptr;
    if (games)
        for (const auto &n : s.games->networks)
            if (n.network_id == network) {
                game = &n;
                break;
            }
    const protocol::PeerPathStatus *path = nullptr;
    if (s.paths && current(s.paths_updated_at))
        for (const auto &p : s.paths->peers)
            if (p.network_id == network && p.device_id == device) {
                path = &p;
                break;
            }
    add("Local service",
        local              ? D::normal
        : s.service_online ? D::unavailable
                           : D::error,
        tr(local              ? "The local service is responding."
           : s.service_online ? "The service sample is stale. Refresh diagnostics."
                              : "Start the LanLink service, then refresh."));
    if (!games)
        add("Virtual adapter", D::unavailable, tr("Adapter state has not been sampled recently."));
    else if (s.games->adapter_failed)
        add("Virtual adapter", D::error,
            tr("The virtual adapter reported a failure. Check the local service."));
    else if (usage && usage->state == protocol::NetworkUseState::inactive)
        add("Virtual adapter", D::not_applicable,
            tr("This network has no active virtual address while disconnected."));
    else
        add("Virtual adapter", game ? D::normal : D::waiting,
            game ? tr("Configured virtual address") + ": " + format_ipv4(game->address)
                 : tr("Waiting for this network's virtual address."));
    if (!diagnostics)
        add("Relay authentication", D::unavailable,
            tr("Relay authentication state is stale or unavailable."));
    else if (relay)
        add("Relay authentication", D::normal,
            s.diagnostics->tcp_fallback ? "Relay TLS/TCP" : "Relay QUIC/UDP");
    else if (!s.diagnostics->last_error.empty())
        add("Relay authentication", D::error,
            tr(core::error_summary(core::classify_error(s.diagnostics->last_error)).data()));
    else
        add("Relay authentication", D::waiting, tr("Connect to the selected server and check its status."));
    if (usage && catalog) {
        const auto code = usage->info.membership;
        add("Network membership",
            code == protocol::NetworkResultCode::success            ? D::normal
            : code == protocol::NetworkResultCode::pending_approval ? D::waiting
                                                                    : D::error,
            tr(code == protocol::NetworkResultCode::success ? "Membership is confirmed by the current server."
               : code == protocol::NetworkResultCode::pending_approval
                   ? "Wait for the network administrator to approve this device."
                   : "Ask the network administrator to confirm access."));
    } else
        add("Network membership", peers ? D::normal : D::unavailable,
            tr(peers ? "Membership is confirmed by the current server."
                     : "Current membership could not be verified. Connect and refresh."));
    if (usage) {
        const auto state = usage->state;
        const auto status =
            state == protocol::NetworkUseState::inactive            ? D::error
            : state == protocol::NetworkUseState::active && catalog ? D::normal
            : state == protocol::NetworkUseState::forbidden || state == protocol::NetworkUseState::error
                ? D::error
            : state == protocol::NetworkUseState::unsupported ? D::unavailable
                                                              : D::waiting;
        add("Network activation", status,
            tr(protocol::network_use_state_name(state).data()) + ". " +
                tr(state == protocol::NetworkUseState::inactive
                       ? "Activate this network to use virtual LAN traffic."
                   : state == protocol::NetworkUseState::unsupported
                       ? "Update the Relay to use per-network activation controls."
                       : "Disconnecting a network retains its membership."));
    } else
        add("Network activation", peers && relay ? D::normal : D::unavailable,
            tr(peers && relay ? "Legacy network state is active; per-network controls are unavailable."
                              : "Current network activation state is unavailable."));
    if (!directory && !peers)
        add("Peer participation", D::unavailable, tr("Refresh the selected network's member list."));
    else if (!present)
        add("Peer participation", D::error,
            tr("The selected device is not a confirmed member of this network."));
    else if (!enabled)
        add("Peer participation", D::waiting, tr("Ask the peer to activate this network in LanLink."));
    else if (!online)
        add("Peer participation", D::waiting,
            tr("The peer is offline. Ask them to check their LanLink server connection."));
    else
        add("Peer participation", D::normal,
            tr(own ? "The selected device is this computer." : "The peer is online in this network."));
    const bool route = path && path->path.lifecycle == protocol::PathLifecycle::authenticated &&
                       path->path.kind != protocol::PathKind::none && present && online && enabled && relay &&
                       (!usage || usage->state == protocol::NetworkUseState::active);
    if (own)
        add("Connection path", D::not_applicable, tr("No remote path is needed for this computer."));
    else if (route) {
        const auto kind = path->path.kind;
        add("Connection path", D::normal,
            kind == protocol::PathKind::direct_quic ? "Direct QUIC"
            : kind == protocol::PathKind::relay_tls
                ? "Relay TLS/TCP. " + tr("Relay is a supported connection path.")
                : "Relay QUIC/UDP. " + tr(path->path.reason == protocol::PathReason::direct_unreachable
                                              ? "Direct is unavailable; the Relay path is active."
                                              : "Relay is a supported connection path."));
    } else
        add("Connection path",
            path && path->path.lifecycle == protocol::PathLifecycle::failed ? D::error : D::waiting,
            tr("No current authenticated path to this peer was confirmed."));
    if (own)
        add("Network access policy", D::not_applicable,
            tr("No remote access decision is needed for this computer."));
    else if (!present || !relay)
        add("Network access policy", D::unavailable,
            tr("Current membership and policy must be verified first."));
    else if (peers) {
        const bool allowed =
            !peers->policy || protocol::policy_allows(*peers->policy, s.activity.device_id, device);
        add("Network access policy", allowed ? D::normal : D::error,
            tr(allowed ? "Network policy permits this device pair. Game-port connectivity is untested."
                       : "Network policy blocks this device pair. Ask the administrator to review it."));
    } else if (usage && catalog && !usage->info.managed)
        add("Network access policy", D::normal,
            tr("Unmanaged mesh permits network members. Game-port connectivity is untested."));
    else
        add("Network access policy", D::unavailable,
            tr("Refresh the current managed policy before judging access."));
    if (own)
        add("Measured transport statistics", D::not_applicable,
            tr("No remote transport statistics apply to this computer."));
    else if (route) {
        const bool direct = path->path.kind == protocol::PathKind::direct_quic;
        const auto &metrics = direct ? path->path : s.paths->relay;
        std::ostringstream detail;
        detail << tr(direct ? "Peer transport statistics" : "Shared Relay session statistics") << ": ";
        detail << (direct ? "RTT" : tr("Relay RTT")) << "=";
        if (metrics.rtt_us)
            detail << std::fixed << std::setprecision(1) << *metrics.rtt_us / 1000.0 << " ms";
        else
            detail << tr("Unavailable");
        detail << "; " << tr("Packets") << "=" << metrics.sent_packets << "/" << metrics.received_packets
               << "; " << tr("Lost packets") << "=";
        if (metrics.lost_packets)
            detail << *metrics.lost_packets;
        else
            detail << tr("Unavailable");
        if (!direct)
            detail << ". " << tr("Peer-specific RTT and loss were not measured.");
        add("Measured transport statistics", D::normal, detail.str());
    } else
        add("Measured transport statistics", D::unavailable,
            tr("No current measurements for the selected peer path."));
    if (!games || !game)
        add("LAN discovery observations", D::unavailable,
            tr("No current discovery sample for this network."));
    else
        add("LAN discovery observations",
            game->discovery_sent || game->discovery_received ? D::normal : D::unavailable,
            tr("Observed discovery packets") + ": " + std::to_string(game->discovery_sent) + "/" +
                std::to_string(game->discovery_received) + ". " +
                tr("No observed discovery traffic does not prove a connection failure."));
    add("Game and firewall", D::unavailable,
        tr("Check that the game server is running and confirm its shared virtual IP and port. Application "
           "and firewall reachability were not tested."));
    std::ostringstream report;
    report << "LanLink " << core::project_version() << "\n" << tr("Network") << ": ";
    for (const auto &n : s.networks)
        if (n.network_id == network) {
            report << n.name << " / ";
            break;
        }
    report << hex_id(network) << "\n"
           << tr("Device") << ": " << device_display_name(s, network, device) << "\n"
           << tr("Device ID") << ": " << hex_id(device) << "\n";
    std::uint32_t address = member ? member->ipv4_address : 0;
    if (!address && peers) {
        if (own)
            address = peers->own_address;
        else
            for (const auto &p : peers->peers)
                if (p.device_id == device)
                    address = p.ipv4_address;
    }
    report << tr("Virtual IP") << ": " << (address ? format_ipv4(address) : tr("Unavailable")) << "\n";
    const auto age = [&](const char *label, auto time) {
        report << tr(label) << ": ";
        if (time == std::chrono::steady_clock::time_point{})
            report << tr("Unavailable");
        else
            report << (std::max)(std::int64_t{0},
                                 std::chrono::duration_cast<std::chrono::seconds>(now - time).count())
                   << " s";
        report << "\n";
    };
    age("Service sample age", s.service_updated_at);
    age("Member sample age", s.directory_updated_at);
    age("Path sample age", s.paths_updated_at);
    age("Discovery sample age", s.games_updated_at);
    for (const auto &f : out.findings)
        report << "\n[" << tr(diagnostic_state_name(f.state)) << "] " << f.label << "\n" << f.detail << "\n";
    out.report = report.str();
    return out;
}
} // namespace lanlink::ui
