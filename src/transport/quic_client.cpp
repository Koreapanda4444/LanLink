#include "lanlink/transport/quic.hpp"
#include "lanlink/transport/quic_version.hpp"
#include "lanlink/auth/handshake.hpp"
#include "lanlink/auth/identity.hpp"
#include "lanlink/core/logger.hpp"
#include "lanlink/protocol/codec.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/packet_messages.hpp"
#include "lanlink/protocol/stream_decoder.hpp"
#include "lanlink/transport/tls.hpp"
#include "quic_common.hpp"

#include "lanlink/protocol/ipv4_fanout.hpp"
#include "lanlink/transport/reconnect.hpp"
#include "lanlink/transport/relay_pool.hpp"
#include "server_certificate.hpp"
#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <cstdlib>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <set>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace lanlink::transport {
using namespace quic_detail;
namespace {
void validate_client_options(const QuicClientOptions& options) {
    if (options.relay_host.empty()) {
        throw std::invalid_argument("QUIC relay host is empty");
    }

    if (options.port == 0) {
        throw std::invalid_argument("QUIC relay port must be non-zero");
    }

    if (options.identity_file.empty() || options.auth_token_file.empty()) {
        throw std::invalid_argument("QUIC client identity and authentication token are required");
    }

    if (options.handshake_timeout <= std::chrono::milliseconds::zero() ||
        options.authentication_timeout <= std::chrono::milliseconds::zero() ||
        options.idle_timeout <= std::chrono::milliseconds::zero() ||
        options.keep_alive_interval_ms == 0 ||
        options.keep_alive_interval_ms >=
            static_cast<std::uint64_t>(options.idle_timeout.count())) {
        throw std::invalid_argument("invalid QUIC client timeout settings");
    }

    if (options.reconnect_initial_delay <= std::chrono::milliseconds::zero() ||
        options.reconnect_maximum_delay < options.reconnect_initial_delay ||
        options.tcp_probe_interval <= std::chrono::milliseconds::zero()) {
        throw std::invalid_argument("invalid QUIC reconnect settings");
    }
}

void clear_session_id(std::optional<auth::SessionId>& session_id) noexcept {
    if (session_id) {
        session_id->fill(std::byte{0});
        session_id.reset();
    }
}

}

class QuicRelayClient::Impl {
public:
    Impl(QuicClientOptions options, core::Logger& logger)
        : options_(std::move(options)),
          logger_(logger),
          reconnect_(options_.reconnect_initial_delay, options_.reconnect_maximum_delay) {
        validate_client_options(options_);
        if(options_.relay_probe_interval<std::chrono::seconds(1))throw std::invalid_argument("relay probe interval too short");
        if(!options_.relay_pool.empty())pool_=std::make_unique<RelayPool>(options_.relay_pool);
        selected_relay_={"manual",options_.relay_host,options_.port};

        try {
            identity_ = std::make_unique<auth::DeviceIdentity>(
                auth::DeviceIdentity::load_or_create(options_.identity_file));
            auth_token_ = std::make_unique<auth::AuthToken>(
                auth::AuthToken::load(options_.auth_token_file));
            initialize();
            policy_worker_=std::jthread([this](std::stop_token stop){renew_policy_leases(stop);});
            event_worker_ = std::thread([this] { dispatch_network_events(); });
        } catch (...) {
            policy_worker_.request_stop();if(policy_worker_.joinable())policy_worker_.join();
            release();
            throw;
        }
    }

    ~Impl() {
        stop();
        policy_worker_.request_stop();if(policy_worker_.joinable())policy_worker_.join();

        {
            std::unique_lock lock(run_mutex_);
            run_complete_.wait(lock, [this] { return !running_.load(); });
        }

        {
            std::lock_guard lock(event_queue_mutex_);
            event_worker_stopping_ = true;
            event_queue_.clear();
        }
        event_queue_wake_.notify_all();
        if (event_worker_.joinable()) {
            event_worker_.join();
        }
        release();
    }

    void run(const std::stop_token stop_token) {
        if(trust_rejected_.load())throw CertificateVerificationError("Server certificate, hostname or public key verification failed; connection blocked");
        bool expected = false;

        if (!running_.compare_exchange_strong(expected, true)) {
            throw std::logic_error("QUIC relay client is already running");
        }

        stop_requested_.store(false);
        connected_.store(false);
        authenticated_.store(false);
        reconnect_count_.store(0);
        {
            std::lock_guard lock(diagnostics_mutex_);
            last_error_.clear();
            last_error_code_ = core::ErrorCode::none;
        }
        clear_peer_states();
        std::stop_callback stop_callback(stop_token, [this] { stop(); });

        try {
            run_loop();
        } catch (...) {
            finish_run();
            throw;
        }

        const bool rejected=trust_rejected_.load();
        finish_run();
        if(rejected)throw CertificateVerificationError("Server certificate, hostname or public key verification failed; connection blocked");
    }

    void stop() noexcept {
        stop_requested_.store(true);
        delay_wake_.notify_all();

        std::shared_ptr<AttemptState> state;

        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }

        if (state) {
            std::lock_guard lock(state->mutex);
            state->authenticated = false;
            fail_pending(*state, "network control connection stopped");

            if (state->tcp) {
                state->tcp->stop();
            }
            if (state->connection != nullptr && !state->shutdown_requested) {
                state->shutdown_requested = true;
                api_->ConnectionShutdown(state->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         application_shutdown_code);
            }
        }
        clear_peer_states();
    }

    [[nodiscard]] bool running() const noexcept {
        return running_.load();
    }

    [[nodiscard]] bool connected() const noexcept {
        return connected_.load();
    }

    [[nodiscard]] bool authenticated() const noexcept {
        return authenticated_.load();
    }

    [[nodiscard]] std::optional<auth::SessionId> session_id() const noexcept {
        std::lock_guard lock(session_mutex_);
        return session_id_;
    }

    [[nodiscard]] std::uint16_t max_datagram_size() const noexcept {
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) {
            return 0;
        }
        std::lock_guard lock(attempt->mutex);
        return attempt->authenticated && !stop_requested_.load()
            ? attempt->max_datagram_send_length : 0;
    }

    [[nodiscard]] std::uint64_t received_datagram_count() const noexcept {
        return received_datagrams_.load();
    }

    [[nodiscard]] bool using_tcp_fallback() const noexcept {
        std::shared_ptr<AttemptState> state;
        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }
        if (!state) {
            return false;
        }
        std::lock_guard lock(state->mutex);
        return state->authenticated && static_cast<bool>(state->tcp);
    }

    [[nodiscard]] auth::RelayEndpoint selected_relay() const {
        std::lock_guard lock(selection_mutex_);return selected_relay_;
    }

    [[nodiscard]] ClientDiagnostics diagnostics() const {
        ClientDiagnostics result;
        result.connected = connected_.load();
        result.authenticated = authenticated_.load();
        result.reconnects = reconnect_count_.load();
        result.sent_packets = data_sent_.load();
        result.received_packets = data_received_.load();
        result.dropped_packets = data_dropped_.load();
        {
            std::lock_guard lock(diagnostics_mutex_);
            result.last_error = last_error_;
            result.error = last_error_code_;
        }
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) return result;
        std::shared_ptr<OwnedConnection> connection;
        {
            std::lock_guard lock(attempt->mutex);
            if(attempt->tcp) {
                result.tcp_fallback=attempt->authenticated;
                const auto traffic=attempt->tcp->traffic();result.sent_bytes=traffic.sent_bytes;result.received_bytes=traffic.received_bytes;
            }else connection=attempt->lifetime;
        }
        // GetParam can queue work on the connection worker, whose callbacks also lock state.
        // Keep only handle ownership while waiting, so neither the callback nor close waits on us.
        if(connection) {
            QUIC_STATISTICS_V2 stats{};std::uint32_t size=sizeof(stats);
            if(QUIC_SUCCEEDED(api_->GetParam(connection->handle,QUIC_PARAM_CONN_STATISTICS_V2,&size,&stats))) {
                if(stats.Rtt)result.rtt_us=stats.Rtt;
                result.sent_bytes=stats.SendTotalBytes;result.received_bytes=stats.RecvTotalBytes;
                result.lost_packets=stats.SendSuspectedLostPackets>stats.SendSpuriousLostPackets?stats.SendSuspectedLostPackets-stats.SendSpuriousLostPackets:0;
                result.retransmittable_packets=stats.SendRetransmittablePackets;
            }
        }
        return result;
    }

    [[nodiscard]] protocol::NegotiatedCapabilities capabilities() const {
        std::lock_guard lock(peer_state_mutex_);
        return negotiated_capabilities_;
    }

    bool await_capability(protocol::Capability required,std::chrono::milliseconds timeout) {
        std::unique_lock lock(peer_state_mutex_);
        if(options_.enable_capability_negotiation && authenticated_.load() && !capabilities_received_) {
            if(!capability_wake_.wait_for(lock,timeout,[&]{return capabilities_received_ || !authenticated_.load() || stop_requested_.load();}))
                throw std::runtime_error("Server capability negotiation timed out");
        }
        return negotiated_capabilities_.supports(required);
    }

    [[nodiscard]] protocol::ManagementResult manage_network(const protocol::ManagementRequest& request,const std::chrono::milliseconds timeout) {
        if(!await_capability(protocol::Capability::managed_networks,timeout))throw std::runtime_error("Relay does not support managed networks");
        const auto frame=request_control(protocol::MessageType::network_management_request,protocol::encode_management_request(request),protocol::NetworkOperation::list,timeout);
        const auto result=protocol::decode_management_result(frame.payload);
        if(result.action!=request.action || result.network_id!=request.network_id)throw std::runtime_error("management response mismatch");
        return result;
    }
    [[nodiscard]] protocol::AccessResult access_request(const protocol::AccessRequest& request,
        const std::chrono::milliseconds timeout) {
        const auto required = protocol::access_capability(request.action);
        if (!await_capability(required,timeout))
            throw std::runtime_error("This relay does not support the requested access feature.");
        const auto frame=request_control(protocol::MessageType::user_access_request,
            protocol::encode_access_request(request),protocol::NetworkOperation::list,timeout);
        const auto result=protocol::decode_access_result(frame.payload);
        if (result.action != request.action || (request.action >= protocol::AccessAction::member_directory &&
                                                request.action != protocol::AccessAction::network_catalog &&
                                                result.network_id != request.network_id))
            throw std::runtime_error("access response action mismatch");
        return result;
    }

    bool desired_network_locked(const protocol::NetworkId &id) const {
        if (options_.network_enabled) {
            try {
                return options_.network_enabled(id);
            } catch (...) {
                return false;
            }
        }
        const auto i = activation_preferences_.find(id);
        return i == activation_preferences_.end() || i->second;
    }
    bool network_enabled_locked(const protocol::NetworkId &id) const {
        if (!desired_network_locked(id))
            return false;
        if (options_.enable_capability_negotiation && !capabilities_received_)
            return !options_.network_enabled;
        return !negotiated_capabilities_.supports(protocol::Capability::network_activation) ||
               active_networks_.contains(id);
    }
    bool accept_network_state_locked(const protocol::NetworkId &id) const {
        return desired_network_locked(id) &&
               (!capabilities_received_ || network_enabled_locked(id) || activating_networks_.contains(id));
    }
    void discard_network_locked(const protocol::NetworkId &id) {
        active_networks_.erase(id);
        activating_networks_.erase(id);
        network_keys_.erase(id);
        peer_states_.erase(id);
        policy_leases_.erase(id);
        peer_revisions_.erase(id);
        std::erase_if(candidate_inbox_, [&](const auto &x) { return x.network_id == id; });
    }
    protocol::AccessResult set_network_active(const protocol::NetworkId &id, bool enabled,
                                              std::chrono::milliseconds timeout) {
        if (!options_.network_enabled) {
            std::lock_guard lock(peer_state_mutex_);
            activation_preferences_[id] = enabled;
        }
        return apply_network_activation(id, enabled, timeout);
    }
    protocol::AccessResult apply_network_activation(const protocol::NetworkId &id, bool enabled,
                                                    std::chrono::milliseconds timeout) {
        std::lock_guard operation(activation_mutex_);
        protocol::AccessResult result;
        result.action = protocol::AccessAction::network_activation;
        result.network_id = id;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (desired_network_locked(id) != enabled) {
                result.code = protocol::NetworkResultCode::conflict;
                return result;
            }
            if (!enabled)
                discard_network_locked(id);
            else
                activating_networks_.insert(id);
        }
        if (!enabled) {
            std::lock_guard lock(event_queue_mutex_);
            std::erase_if(event_queue_, [&](const auto &e) {
                const auto *p = std::get_if<protocol::ForwardedNetworkPacket>(&e.message);
                return p && p->packet.network_id == id;
            });
        }
        try {
            protocol::AccessRequest request;
            request.action = protocol::AccessAction::network_activation;
            request.network_id = id;
            request.active = enabled;
            result = access_request(request, timeout);
            if (result.code == protocol::NetworkResultCode::success && enabled) {
                const auto state = fetch_peer_state(id, timeout);
                if (state.code != protocol::NetworkResultCode::success)
                    result.code = state.code;
            }
            std::lock_guard lock(peer_state_mutex_);
            activating_networks_.erase(id);
            if (result.code == protocol::NetworkResultCode::success &&
                desired_network_locked(id) == enabled && authenticated_.load()) {
                if (enabled)
                    active_networks_.insert(id);
                activation_errors_.erase(id);
                for (auto &info : activation_catalog_)
                    if (info.network.network_id == id)
                        info.active = enabled;
            } else {
                discard_network_locked(id);
                activation_errors_[id] = result.code;
                if (result.code == protocol::NetworkResultCode::success)
                    result.code = protocol::NetworkResultCode::conflict;
            }
        } catch (...) {
            std::lock_guard lock(peer_state_mutex_);
            discard_network_locked(id);
            activation_errors_[id] = protocol::NetworkResultCode::internal_error;
            throw;
        }
        return result;
    }
    protocol::NetworkUseSnapshot network_usage() const {
        std::lock_guard lock(peer_state_mutex_);
        protocol::NetworkUseSnapshot out;
        out.supported = negotiated_capabilities_.supports(protocol::Capability::network_activation);
        const auto now = std::chrono::steady_clock::now();
        if (activation_refreshed_ != std::chrono::steady_clock::time_point{})
            out.age_ms = static_cast<std::uint64_t>(
                (std::max)(std::int64_t{0},
                           std::chrono::duration_cast<std::chrono::milliseconds>(now - activation_refreshed_)
                               .count()));
        out.fresh = authenticated_.load() && out.age_ms && *out.age_ms < 6000;
        for (const auto &info : activation_catalog_) {
            protocol::NetworkUseEntry e;
            e.info = info;
            e.enabled = desired_network_locked(info.network.network_id);
            const auto peers = peer_states_.find(info.network.network_id);
            const auto key = network_keys_.find(info.network.network_id);
            const auto error = activation_errors_.find(info.network.network_id);
            using S = protocol::NetworkUseState;
            if (error != activation_errors_.end() && authenticated_.load()) {
                e.state = error->second == protocol::NetworkResultCode::permission_denied ? S::forbidden
                          : error->second == protocol::NetworkResultCode::pending_approval
                              ? S::pending_approval
                              : S::error;
                e.error = std::string(protocol::network_result_code_name(error->second));
            } else if (!e.enabled)
                e.state = !authenticated_.load() ? S::inactive
                          : !out.supported       ? S::unsupported
                          : info.active          ? S::disconnecting
                                                 : S::inactive;
            else if (!authenticated_.load())
                e.state = S::awaiting_server;
            else if (!out.fresh)
                e.state = activation_catalog_failed_ ? S::error : S::connecting;
            else if (info.membership == protocol::NetworkResultCode::pending_approval)
                e.state = S::pending_approval;
            else if (info.membership != protocol::NetworkResultCode::success)
                e.state = S::forbidden;
            else if (network_enabled_locked(info.network.network_id) && peers != peer_states_.end() &&
                     policy_current_locked(peers->second) && key != network_keys_.end() &&
                     key->second.epoch == peers->second.key_epoch)
                e.state = S::active;
            else
                e.state = S::connecting;
            if (!out.fresh)
                e.info.active = false;
            out.networks.push_back(std::move(e));
        }
        return out;
    }
    void synchronize_network_activation() {
        const auto caps = capabilities();
        {
            std::lock_guard lock(peer_state_mutex_);
            if (options_.enable_capability_negotiation && !capabilities_received_)
                return;
        }
        std::vector<protocol::NetworkActivationInfo> catalog;
        if (caps.supports(protocol::Capability::network_activation)) {
            protocol::AccessRequest q;
            q.action = protocol::AccessAction::network_catalog;
            const auto result = access_request(q, std::chrono::milliseconds(500));
            if (result.code != protocol::NetworkResultCode::success)
                throw std::runtime_error("Cannot refresh network activation state");
            catalog = result.networks;
        } else {
            const auto result = list_networks(std::chrono::milliseconds(500));
            if (result.code != protocol::NetworkResultCode::success)
                throw std::runtime_error("Cannot refresh joined networks");
            std::lock_guard lock(peer_state_mutex_);
            for (const auto &summary : result.result.networks) {
                protocol::NetworkActivationInfo i;
                i.network = summary;
                i.active = true;
                i.access_role = summary.role == protocol::NetworkRole::owner
                                    ? protocol::AccessRole::administrator
                                    : protocol::AccessRole::member;
                if (const auto p = peer_states_.find(summary.network_id); p != peer_states_.end()) {
                    i.own_address = p->second.own_address;
                    i.managed = p->second.policy.has_value();
                    i.online_members = 1;
                    if (p->second.policy && summary.role != protocol::NetworkRole::owner)
                        i.access_role = protocol::policy_role(*p->second.policy, identity_->device_id());
                    for (const auto &peer : p->second.peers)
                        if (peer.signed_key)
                            ++i.online_members;
                }
                catalog.push_back(std::move(i));
            }
        }
        {
            std::lock_guard lock(peer_state_mutex_);
            activation_catalog_ = catalog;
            activation_refreshed_ = std::chrono::steady_clock::now();
            activation_catalog_failed_ = false;
        }
        unsigned budget = 4;
        for (const auto &info : catalog) {
            if (!authenticated_.load() || stop_requested_.load())
                return;
            if (info.membership != protocol::NetworkResultCode::success)
                continue;
            bool desired = false, ready = false, have_state = false;
            {
                std::lock_guard lock(peer_state_mutex_);
                desired = desired_network_locked(info.network.network_id);
                ready = active_networks_.contains(info.network.network_id);
                have_state = peer_states_.contains(info.network.network_id);
            }
            if (caps.supports(protocol::Capability::network_activation)) {
                if (info.active != desired || (desired && !ready)) {
                    if (!budget--)
                        break;
                    try {
                        static_cast<void>(apply_network_activation(info.network.network_id, desired,
                                                                   std::chrono::milliseconds(500)));
                    } catch (...) {
                    }
                }
            } else if (desired && !have_state && budget) {
                --budget;
                try {
                    static_cast<void>(
                        fetch_peer_state(info.network.network_id, std::chrono::milliseconds(500)));
                } catch (...) {
                }
            }
        }
    }

    [[nodiscard]] protocol::NetworkOperationResult create_network(
        std::string name, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::create,
                                 protocol::MessageType::network_create_request,
                                 protocol::encode_network_create_request({std::move(name)}),
                                 timeout);
    }

    [[nodiscard]] NetworkListReply list_networks(const std::chrono::milliseconds timeout) {
        const auto frame = request_control(protocol::MessageType::network_list_request,
                                           protocol::encode_network_list_request(),
                                           protocol::NetworkOperation::list,
                                           timeout);
        if (frame.type == protocol::MessageType::network_list_result) {
            return {protocol::NetworkResultCode::success,
                    protocol::decode_network_list_result(frame.payload)};
        }
        const auto result = protocol::decode_network_operation_result(frame.payload);
        return {result.code, {}};
    }

    [[nodiscard]] protocol::NetworkOperationResult join_network(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::join,
                                 protocol::MessageType::network_join_request,
                                 protocol::encode_network_selection_request({id}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult leave_network(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::leave,
                                 protocol::MessageType::network_leave_request,
                                 protocol::encode_network_selection_request({id}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult invite_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::invite,
                                 protocol::MessageType::network_invite_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult approve_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::approve,
                                 protocol::MessageType::network_approve_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult kick_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::kick,
                                 protocol::MessageType::network_kick_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] NetworkPeerStateReply fetch_peer_state(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        const auto requested=std::chrono::steady_clock::now();
        const auto frame = request_control(
            protocol::MessageType::network_peer_state_request,
            protocol::encode_network_selection_request({id}),
            protocol::NetworkOperation::peer_state, timeout, id);
        if (frame.type == protocol::MessageType::network_peer_state_result) {
            auto state = protocol::decode_network_peer_state(frame.payload);
            verify_peer_keys(state);
            {
                std::lock_guard lock(peer_state_mutex_);
                const auto cached=peer_states_.find(id);
                // Bind renewal to the exact cached policy and request send time. A queued,
                // delayed response or unsolicited duplicate cannot extend stale authority.
                if(cached!=peer_states_.end() && cached->second==state && state.policy)
                    policy_leases_[id]=(std::max)(policy_leases_[id],requested);
            }
            return {protocol::NetworkResultCode::success, std::move(state)};
        }
        return {protocol::decode_network_operation_result(frame.payload).code, std::nullopt};
    }

    [[nodiscard]] std::optional<protocol::NetworkPeerState> cached_peer_state(
        const protocol::NetworkId& id) const {
        std::lock_guard lock(peer_state_mutex_);
        const auto found = peer_states_.find(id);
        return found == peer_states_.end() || !network_enabled_locked(id) ||
                       !policy_current_locked(found->second)
                   ? std::nullopt
                   : std::optional{found->second};
    }

    [[nodiscard]] std::vector<protocol::NetworkPeerState> cached_peer_states() const {
        std::lock_guard lock(peer_state_mutex_);
        std::vector<protocol::NetworkPeerState> result;
        result.reserve(peer_states_.size());
        for (const auto& [id, state] : peer_states_) {
            static_cast<void>(id);
            if (network_enabled_locked(id) && policy_current_locked(state))
                result.push_back(state);
        }
        return result;
    }

    [[nodiscard]] std::optional<NetworkKeySnapshot> cached_network_key(
        const protocol::NetworkId& id) const {
        std::lock_guard lock(peer_state_mutex_);
        const auto found = network_keys_.find(id);
        const auto peers=peer_states_.find(id);
        if (!network_enabled_locked(id))
            return std::nullopt;
        if(peers!=peer_states_.end() && !policy_current_locked(peers->second))return std::nullopt;
        return found == network_keys_.end() ? std::nullopt
                                            : std::optional{found->second};
    }

    [[nodiscard]] std::optional<PacketIdentitySnapshot> cached_packet_identity() const {
        std::lock_guard lock(peer_state_mutex_);
        if (!own_signed_key_ || !authenticated_.load()) {
            return std::nullopt;
        }
        return PacketIdentitySnapshot{identity_->device_id(), *own_signed_key_};
    }

    bool publish_peer_candidates(const p2p::CandidateExchange& x) {
        if (!capabilities().supports(protocol::Capability::peer_candidates)) return false;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (!network_enabled_locked(x.network_id))
                return false;
        }
        auto payload=p2p::encode_candidates(x);
        std::shared_ptr<AttemptState> attempt;
        { std::lock_guard lock(active_mutex_); attempt=active_attempt_.lock(); }
        if (!attempt) return false;
        std::lock_guard lock(attempt->mutex);
        if (!attempt->authenticated || stop_requested_.load()) return false;
        protocol::Frame frame{protocol::MessageType::peer_candidates_send,0,std::move(payload)};
        return attempt->tcp ? attempt->tcp->enqueue(frame) : attempt->control_stream &&
            QUIC_SUCCEEDED(send_frame(api_,attempt->control_stream,frame,attempt->sends));
    }
    std::vector<p2p::CandidateExchange> take_peer_candidates() {
        std::lock_guard lock(peer_state_mutex_);
        auto result=std::move(candidate_inbox_); candidate_inbox_.clear(); return result;
    }

    void set_network_event_handler(
        std::function<void(const protocol::NetworkEvent&)> handler) {
        std::lock_guard lock(event_handler_mutex_);
        event_handler_ = std::move(handler);
    }

    void send_encrypted_packet(const protocol::EncryptedNetworkPacket& packet) {
        auto payload = protocol::encode_encrypted_network_packet(packet);
        {
            std::lock_guard lock(peer_state_mutex_);
            const auto state = peer_states_.find(packet.network_id);
            const auto key = network_keys_.find(packet.network_id);
            if (state == peer_states_.end() || !network_enabled_locked(packet.network_id) ||
                !policy_current_locked(state->second) || key == network_keys_.end() ||
                state->second.key_epoch != packet.key_epoch || key->second.epoch != packet.key_epoch ||
                state->second.own_address == packet.destination_ipv4) {
                throw std::runtime_error("encrypted packet has no active network key");
            }
        }
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) {
            throw std::runtime_error("encrypted packet connection is not authenticated");
        }
        std::lock_guard lock(attempt->mutex);
        if (!attempt->authenticated ||
            (attempt->control_stream == nullptr && !attempt->tcp) ||
            stop_requested_.load()) {
            throw std::runtime_error("encrypted packet connection is not authenticated");
        }
        const auto success = attempt->tcp
            ? attempt->tcp->enqueue(
                  {protocol::MessageType::network_packet_send, 0, std::move(payload)})
            : attempt->max_datagram_send_length != 0 &&
              payload.size() <= attempt->max_datagram_send_length
            ? QUIC_SUCCEEDED(send_datagram(api_, attempt->connection, std::move(payload), attempt->sends))
            : QUIC_SUCCEEDED(send_frame(api_, attempt->control_stream,
                  {protocol::MessageType::network_packet_send, 0, std::move(payload)}, attempt->sends));
        if (!success) {
            data_dropped_.fetch_add(1);
            record_error("encrypted packet send queue full");
            throw std::runtime_error("encrypted packet send failed");
        }
        data_sent_.fetch_add(1);
    }

    void set_encrypted_packet_handler(
        std::function<void(const protocol::ForwardedNetworkPacket&)> handler) {
        std::lock_guard lock(event_handler_mutex_);
        encrypted_packet_handler_ = std::move(handler);
    }

private:
    struct AttemptState;

    void record_error(std::string message) {
        const auto code = core::classify_error(message);
        std::lock_guard lock(diagnostics_mutex_);
        last_error_code_ = code;
        last_error_ = message.find("public key")!=message.npos ? "Server certificate or public key changed. Connection blocked." : std::string(core::error_summary(code));
    }

    static void verify_peer_keys(const protocol::NetworkPeerState& state) {
        for (const auto& peer : state.peers) {
            if (peer.signed_key &&
                !auth::verify_signed_device_key(*peer.signed_key, peer.device_id)) {
                throw std::runtime_error("network peer has an invalid signed device key");
            }
        }
    }

    void clear_peer_states() noexcept {
        if (options_.network_session_reset) {
            try {
                options_.network_session_reset();
            } catch (...) {
            }
        }
        std::lock_guard lock(peer_state_mutex_);
        active_networks_.clear();
        activating_networks_.clear();
        activation_errors_.clear();
        own_signed_key_.reset();
        negotiated_capabilities_ = {};
        capabilities_received_=false;capability_wake_.notify_all();
        candidate_inbox_.clear();
        network_keys_.clear();
        peer_states_.clear();
        policy_leases_.clear();
        peer_revisions_.clear();
    }

    void apply_peer_state(const std::shared_ptr<AttemptState>& attempt,
                          const auth::DeviceEncryptionKey& own_encryption_key,
                          protocol::NetworkPeerState state) {
        verify_peer_keys(state);
        if (state.key_epoch == 0 ||
            state.owner_device_id == auth::DeviceId{}) {
            throw std::runtime_error("network peer state has no key owner or epoch");
        }

        const auto owner = state.owner_device_id == identity_->device_id();
        std::optional<auth::NetworkKey> key;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (!authenticated_.load() || stop_requested_.load()) {
                return;
            }
            if (!accept_network_state_locked(state.network_id))
                return;
            const auto found = peer_revisions_.find(state.network_id);
            if (found != peer_revisions_.end() &&
                (state.revision < found->second ||
                 (state.revision == found->second &&
                  !peer_states_.contains(state.network_id)))) {
                return;
            }
            const auto current_key = network_keys_.find(state.network_id);
            if (current_key != network_keys_.end() &&
                current_key->second.epoch != state.key_epoch) {
                network_keys_.erase(current_key);
            }
            if (owner && !network_keys_.contains(state.network_id)) {
                network_keys_.emplace(state.network_id,
                                      NetworkKeySnapshot{state.key_epoch,
                                                         auth::NetworkKey::random()});
            }
            if (owner) {
                key = network_keys_.at(state.network_id).key;
            }
            const auto previous=peer_states_.find(state.network_id);
            if(state.policy && (previous==peer_states_.end() || previous->second!=state))policy_leases_.erase(state.network_id);
            peer_revisions_[state.network_id] = state.revision;
            peer_states_[state.network_id] = state;
        }

        if (!owner || state.peers.empty()) {
            return;
        }
        protocol::NetworkKeyPublishRequest publish;
        for (const auto& peer : state.peers) {
            if (!peer.signed_key) {
                continue;
            }
            try {
                publish.envelopes.push_back(auth::seal_network_key(
                    *identity_, own_encryption_key, *peer.signed_key, peer.device_id,
                    state.network_id, state.key_epoch, *key));
            } catch (const std::exception& error) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network peer key wrapping failed: " +
                                 std::string(error.what()));
            }
        }
        if (!publish.envelopes.empty() &&
            !send_client_frame(attempt,
                {protocol::MessageType::network_key_publish_request, 0,
                 protocol::encode_network_key_publish_request(publish)})) {
            throw std::runtime_error("network key publication send failed");
        }
    }

    void apply_network_key_envelope(
        const auth::DeviceEncryptionKey& own_encryption_key,
        const protocol::NetworkKeyEnvelope& envelope) {
        auth::SignedDeviceKey owner_key;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (!authenticated_.load() || stop_requested_.load()) {
                return;
            }
            if (!accept_network_state_locked(envelope.network_id))
                return;
            const auto found = peer_states_.find(envelope.network_id);
            if (found == peer_states_.end() ||
                found->second.key_epoch != envelope.epoch ||
                found->second.owner_device_id != envelope.owner_device_id) {
                return;
            }
            const auto& peers = found->second.peers;
            const auto owner = std::find_if(peers.begin(), peers.end(),
                [&](const auto& peer) {
                    return peer.device_id == envelope.owner_device_id;
                });
            if (owner == peers.end() || !owner->signed_key) {
                throw std::runtime_error("network key owner is not authenticated");
            }
            owner_key = *owner->signed_key;
        }

        auto key = auth::open_network_key(own_encryption_key, envelope,
                                           owner_key, identity_->device_id());
        std::lock_guard lock(peer_state_mutex_);
        if (!accept_network_state_locked(envelope.network_id))
            return;
        const auto found = peer_states_.find(envelope.network_id);
        if (found == peer_states_.end() ||
            found->second.key_epoch != envelope.epoch ||
            found->second.owner_device_id != envelope.owner_device_id ||
            !authenticated_.load() || stop_requested_.load()) {
            return;
        }
        const auto current = network_keys_.find(envelope.network_id);
        if (current != network_keys_.end() && current->second.epoch == envelope.epoch) {
            if (!(current->second.key == key)) {
                throw std::runtime_error("network key conflicts with current epoch");
            }
            return;
        }
        network_keys_.insert_or_assign(envelope.network_id,
                                        NetworkKeySnapshot{envelope.epoch, std::move(key)});
    }

    void apply_peer_revocation(const protocol::NetworkPeerRevocation& revocation) {
        std::lock_guard lock(peer_state_mutex_);
        if (!authenticated_.load() || stop_requested_.load()) {
            return;
        }
        const auto found = peer_revisions_.find(revocation.network_id);
        if (found != peer_revisions_.end() && revocation.revision < found->second) {
            return;
        }
        peer_revisions_[revocation.network_id] = revocation.revision;
        network_keys_.erase(revocation.network_id);
        peer_states_.erase(revocation.network_id);
        policy_leases_.erase(revocation.network_id);
    }

    void dispatch_network_events() noexcept {
        while (true) {
            std::variant<protocol::NetworkEvent, protocol::ForwardedNetworkPacket> event;
            std::optional<SendBudget::Ticket> ticket;
            {
                std::unique_lock lock(event_queue_mutex_);
                event_queue_wake_.wait(lock, [this] {
                    return event_worker_stopping_ || !event_queue_.empty();
                });
                if (event_worker_stopping_) {
                    return;
                }
                event = std::move(event_queue_.front().message);
                ticket.emplace(std::move(event_queue_.front().ticket));
                event_queue_.pop_front();
            }

            try {
                if (const auto* network = std::get_if<protocol::NetworkEvent>(&event)) {
                    std::function<void(const protocol::NetworkEvent&)> handler;
                    {
                        std::lock_guard lock(event_handler_mutex_);
                        handler = event_handler_;
                    }
                    if (handler) {
                        handler(*network);
                    }
                } else {
                    std::function<void(const protocol::ForwardedNetworkPacket&)> handler;
                    {
                        std::lock_guard lock(event_handler_mutex_);
                        handler = encrypted_packet_handler_;
                    }
                    if (handler) {
                        handler(std::get<protocol::ForwardedNetworkPacket>(event));
                    }
                }
            } catch (const std::exception& error) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network event handler failed: " + std::string(error.what()));
            } catch (...) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network event handler failed");
            }
        }
    }

    struct PendingControl {
        protocol::MessageType request_type=protocol::MessageType::network_list_request;
        protocol::NetworkOperation operation;
        std::optional<protocol::NetworkId> network_id;
        std::condition_variable wake;
        std::optional<protocol::Frame> response;
        std::string_view failure;
        bool finished = false;
    };

    struct OwnedConnection {
        const QUIC_API_TABLE* api;HQUIC handle;
        OwnedConnection(const QUIC_API_TABLE* value,HQUIC connection):api(value),handle(connection){}
        ~OwnedConnection(){api->ConnectionClose(handle);}
    };
    struct AttemptState {
        std::shared_ptr<OwnedConnection> lifetime;
        SendBudget sends;
        std::mutex mutex;
        std::condition_variable complete_wake;
        HQUIC connection = nullptr;
        bool complete = false;
        bool ever_authenticated = false;
        bool quic_connected = false;
        bool certificate_verified = false;
        bool shutdown_requested = false;
        bool authenticated = false;
        std::uint16_t max_datagram_send_length = 0;
        HQUIC control_stream = nullptr;
        std::shared_ptr<TlsChannel> tcp;
        std::unordered_map<std::uint32_t, std::shared_ptr<PendingControl>> pending;
        std::optional<auth::SessionId> session_id;
    };

    struct ConnectionContext {
        Impl* owner;
        std::shared_ptr<AttemptState> state;
    };

    struct StreamContext {
        StreamContext(Impl* owner_value,
                      const HQUIC connection_value,
                      std::shared_ptr<AttemptState> state_value,
                      const auth::DeviceIdentity& identity,
                      const auth::AuthToken& token,
                      const auth::ServerHandshake::Clock::time_point deadline_value)
            : owner(owner_value),
              connection(connection_value),
              state(std::move(state_value)),
              handshake(identity, token),
              deadline(deadline_value) {
        }

        Impl* owner;
        HQUIC connection;
        std::shared_ptr<AttemptState> state;
        auth::ClientHandshake handshake;
        auth::ServerHandshake::Clock::time_point deadline;
        protocol::FrameStreamDecoder decoder;
    };

    static void fail_pending(AttemptState& state, const std::string_view reason) noexcept {
        for (const auto& [id, pending] : state.pending) {
            static_cast<void>(id);
            pending->failure = reason;
            pending->finished = true;
            pending->wake.notify_all();
        }
        state.pending.clear();
    }

    bool send_client_frame(const std::shared_ptr<AttemptState>& state,
                           const protocol::Frame& frame) {
        if (state->tcp) {
            return state->tcp->enqueue(frame);
        }
        return state->control_stream != nullptr &&
               QUIC_SUCCEEDED(send_frame(api_, state->control_stream, frame, state->sends));
    }

    [[nodiscard]] protocol::Frame request_control(
        const protocol::MessageType type,
        std::vector<std::byte> payload,
        const protocol::NetworkOperation operation,
        const std::chrono::milliseconds timeout,
        const std::optional<protocol::NetworkId> network_id = std::nullopt) {
        if (timeout <= std::chrono::milliseconds::zero()) {
            throw std::invalid_argument("network control timeout must be positive");
        }

        std::shared_ptr<AttemptState> state;
        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }

        if (!state) {
            throw std::runtime_error("network control is not authenticated");
        }

        std::unique_lock lock(state->mutex);
        if (!state->authenticated ||
            (state->control_stream == nullptr && !state->tcp) ||
            stop_requested_.load()) {
            throw std::runtime_error("network control is not authenticated");
        }

        std::uint32_t request_id;
        do {
            request_id = next_request_id_.fetch_add(1);
        } while (request_id == 0 || request_id == protocol::capability_request_id || state->pending.contains(request_id));

        auto pending = std::make_shared<PendingControl>();
        pending->operation = operation;
        pending->request_type = type;
        pending->network_id = network_id;
        state->pending.emplace(request_id, pending);
        if (!send_client_frame(state, {type, request_id, std::move(payload)})) {
            state->pending.erase(request_id);
            throw std::runtime_error("network control send failed");
        }

        if (!pending->wake.wait_for(lock, timeout, [&] { return pending->finished; })) {
            state->pending.erase(request_id);
            throw std::runtime_error("network control request timed out");
        }
        if (!pending->failure.empty()) {
            throw std::runtime_error(std::string(pending->failure));
        }
        return std::move(*pending->response);
    }

    [[nodiscard]] protocol::NetworkOperationResult request_operation(
        const protocol::NetworkOperation operation,
        const protocol::MessageType type,
        std::vector<std::byte> payload,
        const std::chrono::milliseconds timeout) {
        const auto response = request_control(type, std::move(payload), operation, timeout);
        return protocol::decode_network_operation_result(response.payload);
    }

    void initialize() {
        auto status = MsQuicOpen2(&api_);

        if (QUIC_FAILED(status)) {
            api_ = nullptr;
            throw_status("MsQuicOpen2", status);
        }

        require_secure_quic(api_);

        const QUIC_REGISTRATION_CONFIG registration_config{
            "lanlink-service",
            QUIC_EXECUTION_PROFILE_LOW_LATENCY,
        };
        status = api_->RegistrationOpen(&registration_config, &registration_);

        if (QUIC_FAILED(status)) {
            registration_ = nullptr;
            throw_status("RegistrationOpen", status);
        }

        QUIC_SETTINGS settings{};
        settings.HandshakeIdleTimeoutMs =
            static_cast<std::uint64_t>(options_.handshake_timeout.count());
        settings.IsSet.HandshakeIdleTimeoutMs = TRUE;
        settings.IdleTimeoutMs =
            static_cast<std::uint64_t>(options_.authentication_timeout.count());
        settings.IsSet.IdleTimeoutMs = TRUE;
        settings.DatagramReceiveEnabled = TRUE;
        settings.IsSet.DatagramReceiveEnabled = TRUE;

        auto alpn = alpn_buffer();
        status = api_->ConfigurationOpen(registration_,
                                         &alpn,
                                         1,
                                         &settings,
                                         sizeof(settings),
                                         nullptr,
                                         &configuration_);

        if (QUIC_FAILED(status)) {
            configuration_ = nullptr;
            throw_status("ConfigurationOpen", status);
        }

        QUIC_CREDENTIAL_CONFIG credentials{};
        credentials.Type = QUIC_CREDENTIAL_TYPE_NONE;
        credentials.Flags = QUIC_CREDENTIAL_FLAG_CLIENT;
        if(!options_.server_public_key_pin.empty()) {
            credentials.Flags=static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED |
                QUIC_CREDENTIAL_FLAG_DEFER_CERTIFICATE_VALIDATION |
                QUIC_CREDENTIAL_FLAG_USE_PORTABLE_CERTIFICATES);
#ifndef _WIN32
            credentials.Flags=static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION);
#endif
        }
#ifdef __APPLE__
        if (const auto* ca_file = std::getenv("SSL_CERT_FILE"); ca_file && *ca_file) {
            credentials.Flags = static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION |
                QUIC_CREDENTIAL_FLAG_SET_CA_CERTIFICATE_FILE);
            credentials.CaCertificateFile = ca_file;
        }
#endif
        status = api_->ConfigurationLoadCredential(configuration_, &credentials);

        if (QUIC_FAILED(status)) {
            throw_status("ConfigurationLoadCredential", status);
        }
    }

    void release() noexcept {
        if (registration_ != nullptr && api_ != nullptr) {
            api_->RegistrationShutdown(registration_,
                                       QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                       application_shutdown_code);
        }

        if (configuration_ != nullptr && api_ != nullptr) {
            api_->ConfigurationClose(configuration_);
            configuration_ = nullptr;
        }

        if (registration_ != nullptr && api_ != nullptr) {
            api_->RegistrationClose(registration_);
            registration_ = nullptr;
        }

        if (api_ != nullptr) {
            MsQuicClose(api_);
            api_ = nullptr;
        }
    }

    static std::uint64_t utc_ms() {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    }
    std::optional<auth::RelayEndpoint> scan_pool() {
        const auto utc=utc_ms();
        if(options_.refresh_directory && utc+60'000>=options_.catalog_expires_ms &&
           std::chrono::steady_clock::now()>=next_directory_refresh_) {
            next_directory_refresh_=std::chrono::steady_clock::now()+std::chrono::seconds(30);
            try {
                const auto next=options_.refresh_directory();
                if(next.from_directory && next.catalog_revision>=options_.catalog_revision && next.catalog_expires_ms>utc) {
                    pool_->update(next.pool);
                    options_.catalog_revision=next.catalog_revision;options_.catalog_expires_ms=next.catalog_expires_ms;
                }
            }catch(const std::exception&){log_noexcept(logger_,core::LogLevel::warning,"relay directory refresh rejected");}
        }
        if(utc>=options_.catalog_expires_ms)return std::nullopt;
        const auto candidates=pool_->due(std::chrono::steady_clock::now());
        std::vector<std::optional<RelayProbe>> samples(candidates.size());
        std::vector<std::chrono::steady_clock::time_point> measured_at(candidates.size());std::atomic_size_t cursor=0;
        std::vector<std::jthread> probes;
        for(std::size_t n=0;n<(std::min)(candidates.size(),std::size_t{4});++n)probes.emplace_back([&]{
            for(auto i=cursor.fetch_add(1);i<candidates.size() && !stop_requested_.load();i=cursor.fetch_add(1)) {
                try{samples[i]=probe_relay(candidates[i],std::chrono::seconds(2),stop_requested_);measured_at[i]=std::chrono::steady_clock::now();}catch(const std::exception&){}
            }
        });
        for(auto& probe:probes)probe.join();
        const auto now=std::chrono::steady_clock::now();
        for(std::size_t i=0;i<candidates.size();++i) {
            if(samples[i])pool_->observe(candidates[i],*samples[i],measured_at[i]);else pool_->failed(candidates[i].id,now);
        }
        if(utc_ms()>=options_.catalog_expires_ms)return std::nullopt;
        return pool_->choose(now);
    }
    void run_loop() {
        reconnect_.reset();
        while (!stop_requested_.load()) {
            bool planned=false;udp_recovered_=false;
            if(pool_) {
                const auto selected=scan_pool();
                if(stop_requested_.load() || trust_rejected_.load())break;
                if(!selected) {
                    record_error("No verified, available relay in the current directory");
                    std::unique_lock lock(delay_mutex_);delay_wake_.wait_for(lock,std::chrono::seconds(1),[this]{return stop_requested_.load();});continue;
                }
                options_.relay_host=selected->host;options_.port=selected->port;
                {std::lock_guard lock(selection_mutex_);selected_relay_=*selected;}
                pool_->activate(selected->id,std::chrono::steady_clock::now());
                log_noexcept(logger_,core::LogLevel::info,"selected relay "+selected->id+" region "+selected->region);
            }
            if(options_.force_tls) {
                static_cast<void>(run_tcp_attempt());
                if(stop_requested_.load() || trust_rejected_.load())break;
                reconnect_count_.fetch_add(1);std::unique_lock lock(delay_mutex_);
                delay_wake_.wait_for(lock,reconnect_.next_delay(),[this]{return stop_requested_.load();});continue;
            }
            const auto state = std::make_shared<AttemptState>();
            if (start_attempt(state)) {
                std::unique_lock lock(state->mutex);
                while(!state->complete && !stop_requested_.load()) {
                    if(state->complete_wake.wait_for(lock,options_.relay_probe_interval,[&]{return state->complete || stop_requested_.load();}))break;
                    if(!pool_ || !state->authenticated)continue;
                    lock.unlock();const auto candidate=scan_pool();lock.lock();
                    if(candidate && candidate->id!=selected_relay().id && !state->complete && !state->shutdown_requested && !stop_requested_.load()) {
                        planned=true;state->shutdown_requested=true;
                        api_->ConnectionShutdown(state->connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                    }
                }
                if (stop_requested_.load() && state->connection != nullptr && !state->shutdown_requested) {
                    state->shutdown_requested = true;
                    api_->ConnectionShutdown(state->connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                }
                state->complete_wake.wait(lock, [&] { return state->complete; });
            }
            clear_active(state);
            if(trust_rejected_.load())break;
            const auto quic_succeeded = state->ever_authenticated;
            if (!state->quic_connected && !stop_requested_.load())static_cast<void>(run_tcp_attempt());
            if (quic_succeeded)reconnect_.reset();
            if (stop_requested_.load() || trust_rejected_.load())break;
            if(pool_ && !planned && !udp_recovered_)pool_->failed(selected_relay().id,std::chrono::steady_clock::now());
            reconnect_count_.fetch_add(1);
            const auto delay = planned?std::chrono::milliseconds::zero():reconnect_.next_delay();
            log_noexcept(logger_,core::LogLevel::warning,"reconnecting to relay in " + std::to_string(delay.count()) + " ms");
            std::unique_lock lock(delay_mutex_);delay_wake_.wait_for(lock, delay, [this] { return stop_requested_.load(); });
        }
    }

    bool start_attempt(const std::shared_ptr<AttemptState>& state) {
        auto context = std::unique_ptr<ConnectionContext>(
            new (std::nothrow) ConnectionContext{this, state});

        if (!context) {
            record_error("cannot allocate QUIC connection state");
            log_noexcept(logger_, core::LogLevel::error, "cannot allocate QUIC connection state");
            return false;
        }

        HQUIC connection = nullptr;
        auto status = api_->ConnectionOpen(
            registration_, connection_callback, context.get(), &connection);

        if (QUIC_FAILED(status)) {
            record_error("ConnectionOpen failed: " + status_text(status));
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "ConnectionOpen failed: " + status_text(status));
            return false;
        }

        std::shared_ptr<OwnedConnection> lifetime;
        try{lifetime=std::make_shared<OwnedConnection>(api_,connection);}catch(...){api_->ConnectionClose(connection);throw;}
        {
            std::lock_guard lock(state->mutex);
            state->connection = connection;state->lifetime=lifetime;
        }

        {
            std::lock_guard lock(active_mutex_);
            active_attempt_ = state;
        }

        ConnectionContext* raw_context = nullptr;

        {
            std::lock_guard lock(state->mutex);

            if (stop_requested_.load()) {
                state->connection = nullptr;
                state->complete = true;
            } else {
                raw_context = context.release();
                status = api_->ConnectionStart(connection,
                                               configuration_,
                                               QUIC_ADDRESS_FAMILY_UNSPEC,
                                               options_.relay_host.c_str(),
                                               options_.port);

                if (QUIC_FAILED(status)) {
                    state->connection = nullptr;
                    state->complete = true;
                }
            }
        }

        if (raw_context == nullptr) {
            {std::lock_guard lock(state->mutex);state->lifetime.reset();}
            clear_active(state);
            return false;
        }

        if (QUIC_FAILED(status)) {
            {std::lock_guard lock(state->mutex);state->lifetime.reset();}
            delete raw_context;
            clear_active(state);
            record_error("ConnectionStart failed: " + status_text(status));
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "ConnectionStart failed: " + status_text(status));
            return false;
        }

        log_noexcept(logger_,
                     core::LogLevel::info,
                     "connecting to QUIC relay " + options_.relay_host + ":" +
                         std::to_string(options_.port));
        return true;
    }

    bool run_tcp_attempt() {
        const auto state = std::make_shared<AttemptState>();
        bool tcp_failed = false;
        std::atomic_bool cancel_probe = false;
        std::atomic_bool probe_running = false;
        std::atomic_bool udp_available = false;
        std::thread probe_worker;
        try {
            auto tcp = TlsChannel::connect(options_.relay_host, options_.port,
                                           options_.handshake_timeout, stop_requested_, options_.server_public_key_pin);
            if (stop_requested_.load()) {
                return false;
            }
            auto context = std::make_unique<StreamContext>(
                this, nullptr, state, *identity_, *auth_token_,
                auth::ServerHandshake::Clock::now() + options_.authentication_timeout);
            {
                std::lock_guard lock(state->mutex);
                state->tcp = tcp;
            }
            {
                std::lock_guard lock(active_mutex_);
                active_attempt_ = state;
            }
            connected_.store(true);
            if (!tcp->enqueue(context->handshake.begin(1))) {
                throw std::runtime_error("TLS TCP authentication hello queue overflow");
            }
            log_noexcept(logger_, core::LogLevel::info,
                         "connected to TLS TCP relay " + options_.relay_host + ":" +
                             std::to_string(options_.port));
            auto next_probe = std::chrono::steady_clock::now() +
                              options_.tcp_probe_interval;
            tcp->run(
                [this, &context](const protocol::Frame& frame) {
                    if (context->handshake.authenticated()) {
                        handle_control_frame(context.get(), frame);
                    } else {
                        handle_auth_frame(nullptr, context.get(), frame);
                    }
                },
                [this, &context, &cancel_probe, &probe_running, &udp_available,
                 &probe_worker, &next_probe] {
                    if (!options_.force_tls && context->handshake.authenticated() &&
                        !udp_available.load() &&
                        std::chrono::steady_clock::now() >= next_probe &&
                        !probe_running.load()) {
                        if (probe_worker.joinable()) {
                            probe_worker.join();
                        }
                        probe_running.store(true);
                        probe_worker = std::thread([this, &cancel_probe,
                                                    &probe_running, &udp_available] {
                            udp_available.store(probe_quic_connectivity(cancel_probe));
                            probe_running.store(false);
                        });
                        next_probe = std::chrono::steady_clock::now() +
                                     options_.tcp_probe_interval;
                    }
                    return !stop_requested_.load() &&
                           !trust_rejected_.load() &&
                           !udp_available.load() &&
                           (context->handshake.authenticated() ||
                            auth::ServerHandshake::Clock::now() < context->deadline);
                });
            if(!stop_requested_.load() && !context->handshake.authenticated() && std::chrono::steady_clock::now()>=context->deadline)throw std::runtime_error("Server authentication timed out");
        } catch (const std::exception& error) {
            tcp_failed = true;
            if(dynamic_cast<const CertificateVerificationError*>(&error))trust_rejected_.store(true);
            record_error("TLS TCP fallback failed: " + std::string(error.what()));
            log_noexcept(logger_, core::LogLevel::warning,
                         "TLS TCP fallback failed: " + std::string(error.what()));
        }
        if (!tcp_failed && !stop_requested_.load() && !udp_available.load() && !trust_rejected_.load()) {
            record_error("TLS TCP fallback disconnected");
        }
        cancel_probe.store(true);
        if (probe_worker.joinable()) {
            probe_worker.join();
        }
        {
            std::lock_guard lock(state->mutex);
            state->authenticated = false;
            if (state->tcp) {
                state->tcp->stop();
                state->tcp.reset();
            }
            fail_pending(*state, "TLS TCP fallback disconnected");
        }
        connected_.store(false);
        authenticated_.store(false);
        clear_session();
        clear_peer_states();
        clear_active(state);
        if (state->ever_authenticated) {
            reconnect_.reset();
        }
        udp_recovered_=udp_available.load();
        return state->ever_authenticated;
    }

    struct ProbeState {
        explicit ProbeState(Impl* owner_value) : owner(owner_value) {}
        Impl* owner;
        std::mutex mutex;
        std::condition_variable wake;
        bool connected = false;
        bool complete = false;
        bool certificate_verified = false;
    };

    bool reject_server_certificate() noexcept {
        trust_rejected_.store(true);
        try{record_error("Server certificate, hostname or public key verification failed; connection blocked");}catch(...){}
        return false;
    }
    static bool certificate_failure(QUIC_STATUS status) noexcept {
        return status==QUIC_STATUS_BAD_CERTIFICATE || status==QUIC_STATUS_CERT_EXPIRED ||
            status==QUIC_STATUS_CERT_UNTRUSTED_ROOT || status==QUIC_STATUS_CERT_NO_CERT ||
            status==QUIC_STATUS_REVOKED_CERTIFICATE || status==QUIC_STATUS_EXPIRED_CERTIFICATE;
    }
    bool verify_server_certificate(const QUIC_CONNECTION_EVENT& event) noexcept {
        if(options_.server_public_key_pin.empty())return true;
        const auto& received=event.PEER_CERTIFICATE_RECEIVED;
        bool recoverable=received.DeferredStatus==QUIC_STATUS_SUCCESS || received.DeferredStatus==QUIC_STATUS_CERT_UNTRUSTED_ROOT;
#ifdef _WIN32
        recoverable=recoverable || received.DeferredStatus==static_cast<QUIC_STATUS>(CERT_E_CHAINING);
#else
        // OpenSSL maps several missing-issuer errors to TLS_ERROR. Revalidate
        // the complete portable chain below, accepting only the same pin-trust
        // exceptions as the TLS/TCP verifier.
        recoverable=recoverable || received.DeferredStatus==QUIC_STATUS_TLS_ERROR;
#endif
        const auto* certificate=static_cast<const QUIC_BUFFER*>(received.Certificate);
        const auto* chain=static_cast<const QUIC_BUFFER*>(received.Chain);
        if(!recoverable || !certificate || !certificate->Buffer || !certificate->Length ||
            (chain && chain->Length && !chain->Buffer))return reject_server_certificate();
        const auto leaf=std::span<const std::byte>(reinterpret_cast<const std::byte*>(certificate->Buffer),certificate->Length);
        const auto chain_bytes=chain?std::span<const std::byte>(reinterpret_cast<const std::byte*>(chain->Buffer),chain->Length):std::span<const std::byte>{};
        if(!detail::verify_pinned_der(leaf,chain_bytes,options_.relay_host,options_.server_public_key_pin))return reject_server_certificate();
        return true;
    }

    static QUIC_STATUS QUIC_API probe_callback(HQUIC connection, void* user,
                                                QUIC_CONNECTION_EVENT* event) {
        auto* state = static_cast<ProbeState*>(user);
        if(event->Type==QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED) {
            if(!state->owner->verify_server_certificate(*event))return QUIC_STATUS_BAD_CERTIFICATE;
            std::lock_guard lock(state->mutex);state->certificate_verified=true;
        }
        if (event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
            {
                std::lock_guard lock(state->mutex);
                state->connected = state->owner->options_.server_public_key_pin.empty() || state->certificate_verified;
                if(!state->connected)state->owner->reject_server_certificate();
            }
            state->owner->api_->ConnectionShutdown(
                connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, application_shutdown_code);
        } else if(event->Type==QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT && certificate_failure(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status)) {
            state->owner->reject_server_certificate();
        } else if (event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE) {
            state->owner->api_->ConnectionClose(connection);
            {
                std::lock_guard lock(state->mutex);
                state->complete = true;
            }
            state->wake.notify_all();
        }
        return QUIC_STATUS_SUCCESS;
    }

    bool probe_quic_connectivity(const std::atomic_bool& cancelled) noexcept {
        ProbeState state(this);
        HQUIC connection = nullptr;
        if (QUIC_FAILED(api_->ConnectionOpen(
                registration_, probe_callback, &state, &connection))) {
            return false;
        }
        const auto status = api_->ConnectionStart(
            connection, configuration_, QUIC_ADDRESS_FAMILY_UNSPEC,
            options_.relay_host.c_str(), options_.port);
        if (QUIC_FAILED(status)) {
            api_->ConnectionClose(connection);
            return false;
        }
        const auto deadline = std::chrono::steady_clock::now() + options_.handshake_timeout;
        std::unique_lock lock(state.mutex);
        while (!state.complete && !cancelled.load() && !stop_requested_.load() &&
               std::chrono::steady_clock::now() < deadline) {
            state.wake.wait_for(lock, std::chrono::milliseconds{50});
        }
        const auto connected = state.connected && !cancelled.load() &&
                               !stop_requested_.load();
        if (!state.complete) {
            lock.unlock();
            api_->ConnectionShutdown(
                connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, application_shutdown_code);
            lock.lock();
            state.wake.wait(lock, [&] { return state.complete; });
        }
        return connected;
    }

    void clear_active(const std::shared_ptr<AttemptState>& state) noexcept {
        std::lock_guard lock(active_mutex_);
        const auto active = active_attempt_.lock();

        if (active && active.get() == state.get()) {
            active_attempt_.reset();
        }
    }

    void finish_run() noexcept {
        connected_.store(false);
        authenticated_.store(false);
        clear_session();
        clear_peer_states();
        running_.store(false);
        run_complete_.notify_all();
    }

    void set_session(const auth::SessionId& session_id) noexcept {
        std::lock_guard lock(session_mutex_);
        session_id_ = session_id;
    }

    void clear_session() noexcept {
        std::lock_guard lock(session_mutex_);
        clear_session_id(session_id_);
    }

    static QUIC_STATUS QUIC_API connection_callback(HQUIC connection,
                                                     void* context,
                                                     QUIC_CONNECTION_EVENT* event) {
        try {
            auto* connection_context = static_cast<ConnectionContext*>(context);
            return connection_context->owner->on_connection_event(
                connection, connection_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    static QUIC_STATUS QUIC_API stream_callback(HQUIC stream,
                                                 void* context,
                                                 QUIC_STREAM_EVENT* event) {
        try {
            auto* stream_context = static_cast<StreamContext*>(context);
            return stream_context->owner->on_stream_event(stream, stream_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    QUIC_STATUS on_connection_event(HQUIC connection,
                                    ConnectionContext* context,
                                    QUIC_CONNECTION_EVENT* event) {
        switch (event->Type) {
            case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
                if(!verify_server_certificate(*event))return QUIC_STATUS_BAD_CERTIFICATE;
                {std::lock_guard lock(context->state->mutex);context->state->certificate_verified=true;}
                break;
            case QUIC_CONNECTION_EVENT_CONNECTED:
                {
                    std::lock_guard lock(context->state->mutex);
                    if(!options_.server_public_key_pin.empty() && !context->state->certificate_verified) {
                        reject_server_certificate();
                        api_->ConnectionShutdown(connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                        break;
                    }
                    context->state->quic_connected = true;
                }
                connected_.store(true);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                log_noexcept(logger_, core::LogLevel::info, "connected to QUIC relay");
                open_control_stream(connection, context->state);
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
                if(certificate_failure(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status))reject_server_certificate();
                if(!trust_rejected_.load())record_error("relay transport shutdown: " +
                             status_text(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status));
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->authenticated = false;
                    context->state->control_stream = nullptr;
                    fail_pending(*context->state, "relay transport disconnected");
                }
                log_noexcept(logger_,
                             core::LogLevel::warning,
                             "relay transport shutdown: " +
                                 status_text(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status));
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
                if(!trust_rejected_.load())record_error("relay closed the connection");
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->authenticated = false;
                    context->state->control_stream = nullptr;
                    fail_pending(*context->state, "relay closed the connection");
                }
                log_noexcept(logger_, core::LogLevel::warning, "relay closed the connection");
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->max_datagram_send_length =
                        event->DATAGRAM_STATE_CHANGED.SendEnabled
                            ? event->DATAGRAM_STATE_CHANGED.MaxSendLength : 0;
                }
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
                {
                    std::lock_guard lock(context->state->mutex);
                    if (!context->state->authenticated || stop_requested_.load()) {
                        break;
                    }
                }
                try {
                    const auto* buffer = event->DATAGRAM_RECEIVED.Buffer;
                    handle_forwarded_packet(std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(buffer->Buffer),
                        buffer->Length));
                    received_datagrams_.fetch_add(1);
                } catch (const std::exception&) {
                    log_noexcept(logger_, core::LogLevel::warning,
                                 "invalid forwarded datagram discarded");
                }
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
                complete_datagram_send(event);
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE: {
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();

                std::shared_ptr<OwnedConnection> retired;
                {
                    std::lock_guard lock(context->state->mutex);
                    retired=std::move(context->state->lifetime);
                    clear_session_id(context->state->session_id);
                    context->state->connection = nullptr;
                    context->state->control_stream = nullptr;
                    context->state->authenticated = false;
                    context->state->max_datagram_send_length = 0;
                    fail_pending(*context->state, "relay connection ended");
                }

                retired.reset();

                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->complete = true;
                }

                clear_active(context->state);
                context->state->complete_wake.notify_all();
                delete context;
                break;
            }
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    void open_control_stream(const HQUIC connection,
                             const std::shared_ptr<AttemptState>& state) {
        auto context = std::unique_ptr<StreamContext>(
            new (std::nothrow) StreamContext(this,
                                             connection,
                                             state,
                                             *identity_,
                                             *auth_token_,
                                             auth::ServerHandshake::Clock::now() +
                                                 options_.authentication_timeout));

        if (!context) {
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        HQUIC stream = nullptr;
        auto status = api_->StreamOpen(connection,
                                       QUIC_STREAM_OPEN_FLAG_NONE,
                                       stream_callback,
                                       context.get(),
                                       &stream);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication StreamOpen failed: " + status_text(status));
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        auto* const raw_context = context.release();
        status = api_->StreamStart(stream, QUIC_STREAM_START_FLAG_NONE);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication StreamStart failed: " + status_text(status));
            api_->StreamClose(stream);
            delete raw_context;
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        const auto hello = raw_context->handshake.begin(1);
        status = send_frame(api_, stream, hello, raw_context->state->sends);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication hello send failed: " + status_text(status));
            api_->StreamShutdown(stream,
                                 QUIC_STREAM_SHUTDOWN_FLAG_ABORT,
                                 authentication_shutdown_code);
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
        }
    }

    QUIC_STATUS on_stream_event(HQUIC stream,
                                StreamContext* context,
                                QUIC_STREAM_EVENT* event) {
        switch (event->Type) {
            case QUIC_STREAM_EVENT_START_COMPLETE:
                if (QUIC_FAILED(event->START_COMPLETE.Status)) {
                    api_->ConnectionShutdown(context->connection,
                                             QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                             authentication_shutdown_code);
                }
                break;
            case QUIC_STREAM_EVENT_RECEIVE:
                for (std::uint32_t index = 0; index < event->RECEIVE.BufferCount; ++index) {
                    const auto& input = event->RECEIVE.Buffers[index];

                    try {
                        if (!context->handshake.authenticated() &&
                            auth::ServerHandshake::Clock::now() >= context->deadline) {
                            log_noexcept(logger_,
                                         core::LogLevel::warning,
                                         "relay authentication deadline expired");
                            api_->ConnectionShutdown(context->connection,
                                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                     authentication_shutdown_code);
                            return QUIC_STATUS_SUCCESS;
                        }

                        const auto frames = context->decoder.push(std::span<const std::byte>(
                            reinterpret_cast<const std::byte*>(input.Buffer), input.Length));

                        for (const auto& frame : frames) {
                            if (context->handshake.authenticated()) {
                                handle_control_frame(context, frame);
                            } else {
                                handle_auth_frame(stream, context, frame);
                            }
                        }
                    } catch (const std::exception& error) {
                        log_noexcept(logger_,
                                     core::LogLevel::warning,
                                     "invalid relay authentication response: " +
                                         std::string(error.what()));
                        api_->ConnectionShutdown(context->connection,
                                                 QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                 authentication_shutdown_code);
                        return QUIC_STATUS_SUCCESS;
                    }
                }
                break;
            case QUIC_STREAM_EVENT_SEND_COMPLETE:
                complete_send(event);
                break;
            case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
            case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
            case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
                api_->ConnectionShutdown(context->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
                break;
            case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
                {
                    std::lock_guard lock(context->state->mutex);
                    if (context->state->control_stream == stream) {
                        context->state->control_stream = nullptr;
                        context->state->authenticated = false;
                        authenticated_.store(false);
                        clear_peer_states();
                        fail_pending(*context->state, "relay control stream ended");
                    }
                }
                if (!event->SHUTDOWN_COMPLETE.AppCloseInProgress) {
                    api_->StreamClose(stream);
                }
                delete context;
                break;
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    void handle_auth_frame(const HQUIC stream,
                           StreamContext* context,
                           const protocol::Frame& frame) {
        if (frame.type == protocol::MessageType::server_hello) {
            const auto response = context->handshake.handle_challenge(frame);
            if (!(context->state->tcp
                    ? context->state->tcp->enqueue(response)
                    : QUIC_SUCCEEDED(send_frame(api_, stream, response, context->state->sends)))) {
                throw std::runtime_error("authentication proof send failed");
            }

            return;
        }

        if (frame.type != protocol::MessageType::auth_result) {
            throw std::runtime_error("unexpected relay authentication frame");
        }

        if (!context->handshake.handle_result(frame)) {
            record_error("relay authentication rejected");
            log_noexcept(logger_, core::LogLevel::warning, "relay authentication rejected");
            if (context->state->tcp) {
                context->state->tcp->stop();
            } else {
                api_->ConnectionShutdown(context->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
            }
            return;
        }

        const auto session_id = context->handshake.session_id();

        if (!session_id) {
            throw std::runtime_error("relay accepted authentication without a session id");
        }

        if (context->connection != nullptr) {
            const auto settings_status = enable_authenticated_connection(
                api_, context->connection, options_.idle_timeout,
                options_.keep_alive_interval_ms);
            if (QUIC_FAILED(settings_status)) {
                throw std::runtime_error("authenticated connection settings failed: " +
                                         status_text(settings_status));
            }
        }

        set_session(*session_id);

        const auto signed_key = context->handshake.signed_device_key();
        if (!signed_key) {
            throw std::runtime_error("authenticated client has no signed packet key");
        }
        {
            std::lock_guard lock(peer_state_mutex_);
            own_signed_key_ = *signed_key;
        }

        {
            std::lock_guard lock(context->state->mutex);
            context->state->ever_authenticated = true;
            context->state->session_id = *session_id;
            if (!stop_requested_.load() &&
                (context->state->connection != nullptr || context->state->tcp)) {
                context->state->control_stream = stream;
                context->state->authenticated = true;
                authenticated_.store(true);
            }
        }

        if (options_.enable_capability_negotiation &&
            !send_client_frame(context->state, {protocol::MessageType::network_list_request,
                protocol::capability_request_id, protocol::encode_capability_offer({})})) {
            throw std::runtime_error("capability negotiation could not be sent");
        }

        log_noexcept(logger_,
                     core::LogLevel::info,
                     "relay authentication completed for device " +
                         identity_->device_id_hex());
    }

    void handle_forwarded_packet(const std::span<const std::byte> payload) {
        auto delivery = protocol::decode_forwarded_network_packet(payload);
        {
            std::lock_guard lock(peer_state_mutex_);
            const auto found = peer_states_.find(delivery.packet.network_id);
            if (found == peer_states_.end() || !network_enabled_locked(delivery.packet.network_id) ||
                !policy_current_locked(found->second) ||
                found->second.key_epoch != delivery.packet.key_epoch ||
                (found->second.own_address != delivery.packet.destination_ipv4 &&
                 !protocol::is_ipv4_fanout_destination(delivery.packet.destination_ipv4,
                                                       found->second.subnet_address,
                                                       found->second.prefix_length)) ||
                std::none_of(found->second.peers.begin(), found->second.peers.end(), [&](const auto &peer) {
                    return peer.device_id == delivery.sender_device_id && peer.signed_key.has_value();
                })) {
                data_dropped_.fetch_add(1);
                return;
            }
        }
        {
            std::lock_guard lock(event_queue_mutex_);
            auto ticket = event_budget_.reserve(
                sizeof(protocol::ForwardedNetworkPacket) + delivery.packet.ciphertext.size(), false);
            if (!ticket) {
                data_dropped_.fetch_add(1);
                return;
            }
            event_queue_.push_back({std::move(delivery), std::move(*ticket)});
        }
        data_received_.fetch_add(1);
        event_queue_wake_.notify_one();
    }

    void handle_control_frame(StreamContext* context, const protocol::Frame& frame) {
        if (frame.type == protocol::MessageType::peer_candidates_ack) {
            if (!frame.payload.empty()) throw std::runtime_error("invalid candidate acknowledgement");
            return;
        }
        if (frame.type == protocol::MessageType::peer_candidates_forward) {
            auto x=p2p::decode_candidates(frame.payload);
            std::lock_guard lock(peer_state_mutex_);
            const auto n=peer_states_.find(x.network_id);
            if (frame.request_id || !network_enabled_locked(x.network_id) ||
                !negotiated_capabilities_.supports(protocol::Capability::peer_candidates) ||
                !own_signed_key_ || x.recipient != identity_->device_id() ||
                x.recipient_session != own_signed_key_->encryption_public_key || n == peer_states_.end() ||
                x.key_epoch != n->second.key_epoch)
                return;
            const auto p=std::find_if(n->second.peers.begin(),n->second.peers.end(),[&](const auto& peer){return peer.device_id==x.sender;});
            if (p==n->second.peers.end() || !p->signed_key || p->signed_key->encryption_public_key!=x.sender_session) return;
            if (candidate_inbox_.size()<64) candidate_inbox_.push_back(std::move(x));
            return;
        }
        if (frame.request_id == protocol::capability_request_id) {
            protocol::NegotiatedCapabilities selected;
            if (frame.type == protocol::MessageType::network_list_result) {
                selected = protocol::decode_capability_selection(frame.payload);
                if (selected.wire_version != protocol::protocol_version ||
                    (selected.features & ~protocol::supported_capabilities) != 0)
                    throw std::runtime_error("relay selected unsupported capabilities");
            } else if (frame.type != protocol::MessageType::error &&
                       frame.type != protocol::MessageType::network_operation_result) {
                throw std::runtime_error("unexpected capability negotiation response");
            }
            std::lock_guard lock(peer_state_mutex_);
            negotiated_capabilities_ = selected;
            capabilities_received_=true;capability_wake_.notify_all();
            return;
        }

        if (frame.type == protocol::MessageType::network_packet_forward) {
            if (frame.request_id != 0) {
                throw std::runtime_error("forwarded packet has a request id");
            }
            handle_forwarded_packet(frame.payload);
            return;
        }
        if (frame.type == protocol::MessageType::network_peer_state_update ||
            frame.type == protocol::MessageType::network_peer_state_revoked) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network peer update has a request id");
            }
            if (frame.type == protocol::MessageType::network_peer_state_update) {
                apply_peer_state(context->state, context->handshake.encryption_key(),
                                 protocol::decode_network_peer_state(frame.payload));
            } else {
                apply_peer_revocation(
                    protocol::decode_network_peer_revocation(frame.payload));
            }
            return;
        }
        if (frame.type == protocol::MessageType::network_key_envelope) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network key envelope has a request id");
            }
            apply_network_key_envelope(
                context->handshake.encryption_key(),
                protocol::decode_network_key_envelope(frame.payload));
            return;
        }
        if (frame.request_id == 0 &&
            frame.type == protocol::MessageType::network_operation_result) {
            const auto result = protocol::decode_network_operation_result(frame.payload);
            if (result.operation != protocol::NetworkOperation::key_publish) {
                throw std::runtime_error("unexpected unrequested network result");
            }
            if (result.code != protocol::NetworkResultCode::success) {
                log_noexcept(logger_, core::LogLevel::warning,
                    "network key publication rejected: " +
                    std::string(protocol::network_result_code_name(result.code)));
            }
            return;
        }
        if (frame.type == protocol::MessageType::error && frame.request_id == 0) {
            if (!frame.payload.empty()) {
                throw std::runtime_error("invalid network key publication error");
            }
            log_noexcept(logger_, core::LogLevel::warning,
                         "network key publication rejected by relay");
            return;
        }
        if (frame.type == protocol::MessageType::network_event) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network event has a request id");
            }
            const auto event = protocol::decode_network_event(frame.payload);
            log_noexcept(logger_, core::LogLevel::info,
                         "network event received: " +
                             std::string(protocol::network_event_kind_name(event.kind)));

            {
                std::lock_guard lock(event_queue_mutex_);
                auto ticket = event_budget_.reserve(sizeof(protocol::NetworkEvent), true);
                if (!ticket && !event_queue_.empty()) {
                    event_queue_.pop_front();
                    ticket = event_budget_.reserve(sizeof(protocol::NetworkEvent), true);
                    log_noexcept(logger_, core::LogLevel::warning,
                                 "network event handler queue overflow");
                }
                if (!ticket) {
                    throw std::runtime_error("network event handler queue is full");
                }
                event_queue_.push_back({event, std::move(*ticket)});
            }
            event_queue_wake_.notify_one();
            return;
        }

        if (frame.request_id == 0) {
            throw std::runtime_error("control response has a zero request id");
        }

        std::unique_lock lock(context->state->mutex);
        const auto found = context->state->pending.find(frame.request_id);
        if (found == context->state->pending.end()) {
            log_noexcept(logger_, core::LogLevel::warning,
                         "late or unknown network control response ignored");
            return;
        }

        const auto expected = found->second->operation;
        if (found->second->request_type == protocol::MessageType::network_management_request && frame.type == protocol::MessageType::network_management_result) {
            static_cast<void>(protocol::decode_management_result(frame.payload));
        } else if (found->second->request_type == protocol::MessageType::user_access_request &&
            frame.type == protocol::MessageType::user_access_result) {
            static_cast<void>(protocol::decode_access_result(frame.payload));
        } else if (frame.type == protocol::MessageType::network_operation_result &&
                   found->second->request_type != protocol::MessageType::user_access_request && found->second->request_type != protocol::MessageType::network_management_request) {
            const auto result = protocol::decode_network_operation_result(frame.payload);
            if (result.operation != expected) {
                throw std::runtime_error("network control response operation mismatch");
            }
            if (found->second->network_id &&
                result.network_id != *found->second->network_id) {
                throw std::runtime_error("network control response network mismatch");
            }
        } else if (frame.type == protocol::MessageType::network_list_result &&
                   expected == protocol::NetworkOperation::list) {
            static_cast<void>(protocol::decode_network_list_result(frame.payload));
        } else if (frame.type == protocol::MessageType::network_peer_state_result &&
                   expected == protocol::NetworkOperation::peer_state) {
            const auto state = protocol::decode_network_peer_state(frame.payload);
            verify_peer_keys(state);
            if (!found->second->network_id ||
                state.network_id != *found->second->network_id) {
                throw std::runtime_error("network peer state response network mismatch");
            }
            // Reconcile a solicited state before waking its caller. Releasing the
            // attempt lock allows owner key publication to use the same stream.
            const auto pending = found->second;
            context->state->pending.erase(found);
            lock.unlock();
            std::string failure;
            try {
                apply_peer_state(context->state, context->handshake.encryption_key(), state);
            } catch (const std::exception &error) {
                failure = error.what();
            }
            lock.lock();
            pending->failure = std::move(failure);
            pending->response = frame;
            pending->finished = true;
            pending->wake.notify_all();
            return;
        } else if (frame.type == protocol::MessageType::error) {
            if (!frame.payload.empty()) {
                throw std::runtime_error("network control error has an invalid payload");
            }
            found->second->failure = "relay rejected network control request";
        } else {
            throw std::runtime_error("unexpected relay control response");
        }

        found->second->response = frame;
        found->second->finished = true;
        found->second->wake.notify_all();
        context->state->pending.erase(found);
    }

    std::unique_ptr<RelayPool> pool_;
    mutable std::mutex selection_mutex_;
    auth::RelayEndpoint selected_relay_;
    std::chrono::steady_clock::time_point next_directory_refresh_{};
    bool udp_recovered_=false;
    QuicClientOptions options_;
    core::Logger& logger_;
    ReconnectBackoff reconnect_;
    std::unique_ptr<auth::DeviceIdentity> identity_;
    std::unique_ptr<auth::AuthToken> auth_token_;
    const QUIC_API_TABLE* api_ = nullptr;
    HQUIC registration_ = nullptr;
    HQUIC configuration_ = nullptr;
    std::atomic_bool running_ = false;
    std::atomic_bool connected_ = false;
    std::atomic_bool authenticated_ = false;
    std::atomic_bool stop_requested_ = false;
    std::atomic<std::uint64_t> received_datagrams_ = 0;
    std::atomic<std::uint32_t> reconnect_count_ = 0;
    mutable std::mutex diagnostics_mutex_;
    std::string last_error_;
    core::ErrorCode last_error_code_ = core::ErrorCode::none;
    std::atomic<std::uint64_t> data_sent_ = 0, data_received_ = 0, data_dropped_ = 0;
    mutable std::mutex session_mutex_;
    std::optional<auth::SessionId> session_id_;
    mutable std::mutex active_mutex_;
    std::weak_ptr<AttemptState> active_attempt_;
    protocol::NegotiatedCapabilities negotiated_capabilities_;
    bool capabilities_received_=false;
    std::condition_variable capability_wake_;
    std::vector<p2p::CandidateExchange> candidate_inbox_;
    std::atomic<std::uint32_t> next_request_id_ = 2;
    std::mutex event_handler_mutex_;
    mutable std::mutex peer_state_mutex_;
    std::optional<auth::SignedDeviceKey> own_signed_key_;
    std::map<protocol::NetworkId, protocol::NetworkPeerState> peer_states_;
    std::mutex activation_mutex_;
    std::set<protocol::NetworkId> active_networks_, activating_networks_;
    std::map<protocol::NetworkId, bool> activation_preferences_;
    std::map<protocol::NetworkId, protocol::NetworkResultCode> activation_errors_;
    std::vector<protocol::NetworkActivationInfo> activation_catalog_;
    std::chrono::steady_clock::time_point activation_refreshed_{};
    bool activation_catalog_failed_ = false;
    std::map<protocol::NetworkId,std::chrono::steady_clock::time_point> policy_leases_;
    [[nodiscard]] bool policy_current_locked(const protocol::NetworkPeerState& state) const {
        if(!state.policy)return true;
        const auto lease=policy_leases_.find(state.network_id);
        return lease!=policy_leases_.end() && std::chrono::steady_clock::now()-lease->second<std::chrono::seconds(6);
    }
    void renew_policy_leases(std::stop_token stop) noexcept {
        std::size_t cursor=0;
        auto next_activation = std::chrono::steady_clock::time_point{};
        while(!stop.stop_requested()) {
            try {
                if (authenticated_.load() && !stop_requested_.load() &&
                    std::chrono::steady_clock::now() >= next_activation) {
                    next_activation = std::chrono::steady_clock::now() + std::chrono::seconds(1);
                    try {
                        synchronize_network_activation();
                    } catch (...) {
                        std::lock_guard lock(peer_state_mutex_);
                        activation_catalog_failed_ = true;
                    }
                }
                std::vector<protocol::NetworkId> networks;
                if(options_.enable_policy_refresh && authenticated_.load() && !stop_requested_.load()) {
                    std::lock_guard lock(peer_state_mutex_);
                    for(const auto& [id,state]:peer_states_)if(state.policy)networks.push_back(id);
                }
                if(!networks.empty()) {
                    const auto id=networks[cursor++%networks.size()];bool due=true;
                    {std::lock_guard lock(peer_state_mutex_);const auto last=policy_leases_.find(id);due=last==policy_leases_.end() || std::chrono::steady_clock::now()-last->second>=std::chrono::seconds(2);}
                    if(due)static_cast<void>(fetch_peer_state(id,std::chrono::milliseconds(500)));
                }
            }catch(...){} // Failure leaves the lease to expire; data never falls back around it.
            for(unsigned i=0;i<3 && !stop.stop_requested();++i)std::this_thread::sleep_for(std::chrono::milliseconds(40));
        }
    }
    std::jthread policy_worker_;
    std::map<protocol::NetworkId, NetworkKeySnapshot> network_keys_;
    std::map<protocol::NetworkId, std::uint64_t> peer_revisions_;
    std::function<void(const protocol::NetworkEvent&)> event_handler_;
    std::function<void(const protocol::ForwardedNetworkPacket&)> encrypted_packet_handler_;
    std::mutex event_queue_mutex_;
    std::condition_variable event_queue_wake_;
    struct QueuedEvent {
        std::variant<protocol::NetworkEvent, protocol::ForwardedNetworkPacket> message;
        SendBudget::Ticket ticket;
    };
    SendBudget event_budget_;
    std::deque<QueuedEvent> event_queue_;
    std::thread event_worker_;
    bool event_worker_stopping_ = false;
    std::atomic_bool trust_rejected_=false;
    std::mutex delay_mutex_;
    std::condition_variable delay_wake_;
    std::mutex run_mutex_;
    std::condition_variable run_complete_;
};

QuicRelayClient::QuicRelayClient(QuicClientOptions options, core::Logger& logger)
    : impl_(std::make_unique<Impl>(std::move(options), logger)) {
}

QuicRelayClient::~QuicRelayClient() = default;

void QuicRelayClient::run(const std::stop_token stop_token) {
    impl_->run(stop_token);
}

void QuicRelayClient::stop() noexcept {
    impl_->stop();
}

bool QuicRelayClient::running() const noexcept {
    return impl_->running();
}

bool QuicRelayClient::connected() const noexcept {
    return impl_->connected();
}

bool QuicRelayClient::authenticated() const noexcept {
    return impl_->authenticated();
}

std::optional<auth::SessionId> QuicRelayClient::session_id() const noexcept {
    return impl_->session_id();
}

std::uint16_t QuicRelayClient::max_datagram_size() const noexcept {
    return impl_->max_datagram_size();
}

std::uint64_t QuicRelayClient::received_datagram_count() const noexcept {
    return impl_->received_datagram_count();
}

bool QuicRelayClient::using_tcp_fallback() const noexcept {
    return impl_->using_tcp_fallback();
}

protocol::NegotiatedCapabilities QuicRelayClient::capabilities() const {
    return impl_->capabilities();
}

auth::RelayEndpoint QuicRelayClient::selected_relay() const {return impl_->selected_relay();}

ClientDiagnostics QuicRelayClient::diagnostics() const {
    return impl_->diagnostics();
}

protocol::ManagementResult QuicRelayClient::manage_network(const protocol::ManagementRequest& request,const std::chrono::milliseconds timeout) { return impl_->manage_network(request,timeout); }

protocol::AccessResult QuicRelayClient::set_network_active(const protocol::NetworkId &id, bool enabled,
                                                           std::chrono::milliseconds timeout) {
    return impl_->set_network_active(id, enabled, timeout);
}
protocol::NetworkUseSnapshot QuicRelayClient::network_usage() const { return impl_->network_usage(); }
protocol::AccessResult QuicRelayClient::access_request(const protocol::AccessRequest& request,
    const std::chrono::milliseconds timeout) { return impl_->access_request(request,timeout); }

protocol::NetworkOperationResult QuicRelayClient::create_network(
    std::string name, const std::chrono::milliseconds timeout) {
    return impl_->create_network(std::move(name), timeout);
}

NetworkListReply QuicRelayClient::list_networks(const std::chrono::milliseconds timeout) {
    return impl_->list_networks(timeout);
}

protocol::NetworkOperationResult QuicRelayClient::join_network(
    const protocol::NetworkId& network_id, const std::chrono::milliseconds timeout) {
    return impl_->join_network(network_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::leave_network(
    const protocol::NetworkId& network_id, const std::chrono::milliseconds timeout) {
    return impl_->leave_network(network_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::invite_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->invite_member(network_id, device_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::approve_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->approve_member(network_id, device_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::kick_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->kick_member(network_id, device_id, timeout);
}

NetworkPeerStateReply QuicRelayClient::fetch_peer_state(
    const protocol::NetworkId& network_id,
    const std::chrono::milliseconds timeout) {
    return impl_->fetch_peer_state(network_id, timeout);
}

std::optional<protocol::NetworkPeerState> QuicRelayClient::cached_peer_state(
    const protocol::NetworkId& network_id) const {
    return impl_->cached_peer_state(network_id);
}

std::vector<protocol::NetworkPeerState> QuicRelayClient::cached_peer_states() const {
    return impl_->cached_peer_states();
}

std::optional<NetworkKeySnapshot> QuicRelayClient::cached_network_key(
    const protocol::NetworkId& network_id) const {
    return impl_->cached_network_key(network_id);
}

std::optional<PacketIdentitySnapshot> QuicRelayClient::cached_packet_identity() const {
    return impl_->cached_packet_identity();
}

void QuicRelayClient::set_network_event_handler(
    std::function<void(const protocol::NetworkEvent&)> handler) {
    impl_->set_network_event_handler(std::move(handler));
}

void QuicRelayClient::send_encrypted_packet(
    const protocol::EncryptedNetworkPacket& packet) {
    impl_->send_encrypted_packet(packet);
}

void QuicRelayClient::set_encrypted_packet_handler(
    std::function<void(const protocol::ForwardedNetworkPacket&)> handler) {
    impl_->set_encrypted_packet_handler(std::move(handler));
}


bool QuicRelayClient::publish_peer_candidates(const p2p::CandidateExchange& x) {return impl_->publish_peer_candidates(x);}
std::vector<p2p::CandidateExchange> QuicRelayClient::take_peer_candidates() {return impl_->take_peer_candidates();}
}
