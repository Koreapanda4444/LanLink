#pragma once

#include "lanlink/auth/network_keys.hpp"
#include "lanlink/auth/handshake.hpp"
#include "lanlink/auth/directory.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/packet_messages.hpp"
#include "lanlink/transport/resource_limits.hpp"
#include "lanlink/session/network_state.hpp"
#include "lanlink/protocol/capabilities.hpp"
#include "lanlink/protocol/user_access.hpp"
#include "lanlink/protocol/network_management.hpp"
#include "lanlink/core/error.hpp"
#include "lanlink/p2p/candidates.hpp"

#include <chrono>
#include <cstdint>
#include <filesystem>
#include <functional>
#include <memory>
#include <optional>
#include <stop_token>
#include <string>
#include <vector>

namespace lanlink::core {
class Logger;
}

namespace lanlink::relay {
class NetworkControlChannel;
}

namespace lanlink::transport {

struct QuicServerOptions {
    std::string listen_host = "0.0.0.0";
    std::uint16_t port = 4433;
    std::filesystem::path certificate_file;
    std::filesystem::path private_key_file;
    std::filesystem::path auth_token_file;
    std::chrono::milliseconds handshake_timeout{10'000};
    std::chrono::milliseconds authentication_timeout{10'000};
    std::chrono::milliseconds idle_timeout{60'000};
    std::uint32_t keep_alive_interval_ms = 15'000;
    bool enable_quic = true;
    auth::ServerHandshake::ProofVerifier verify_device;
    std::function<std::vector<std::byte>(std::span<const std::byte>)> register_device;
    std::function<bool(const auth::DeviceId&)> device_allowed;
    std::size_t max_connections = 128;
    std::size_t max_tls_handshakes = 16;
    SendQueueLimits send_queue;
    std::uint32_t control_requests_per_second = 32;
    std::string relay_id;
    std::string authority;
    std::filesystem::path health_identity_file;
    std::optional<auth::RelayEndpoint> upstream;
    std::uint32_t health_requests_per_second=64;
};

struct QuicClientOptions {
    bool force_tls = false;
    std::string server_public_key_pin;
    bool enable_capability_negotiation = true;
    std::function<bool(const protocol::NetworkId &)> network_enabled;
    std::function<void()> network_session_reset;
    bool enable_policy_refresh = true; // Disabling renewal never disables managed lease expiry.
    std::string relay_host = "127.0.0.1";
    std::uint16_t port = 4433;
    std::filesystem::path identity_file;
    std::filesystem::path auth_token_file;
    std::chrono::milliseconds handshake_timeout{10'000};
    std::chrono::milliseconds authentication_timeout{10'000};
    std::chrono::milliseconds idle_timeout{60'000};
    std::uint32_t keep_alive_interval_ms = 15'000;
    std::chrono::milliseconds reconnect_initial_delay{1'000};
    std::chrono::milliseconds reconnect_maximum_delay{30'000};
    std::chrono::milliseconds tcp_probe_interval{60'000};
    std::vector<auth::RelayEndpoint> relay_pool;
    std::uint64_t catalog_expires_ms=0,catalog_revision=0;
    std::function<auth::BootstrapResult()> refresh_directory;
    std::chrono::milliseconds relay_probe_interval{30'000};
};

struct ClientDiagnostics {
    core::ErrorCode error = core::ErrorCode::none;
    std::uint64_t sent_packets = 0, received_packets = 0, dropped_packets = 0;
    std::optional<std::uint64_t> lost_packets, retransmittable_packets;
    bool connected = false;
    bool authenticated = false;
    bool tcp_fallback = false;
    std::optional<std::uint32_t> rtt_us;
    std::uint64_t sent_bytes = 0;
    std::uint64_t received_bytes = 0;
    std::uint32_t reconnects = 0;
    std::string last_error;
};

struct NetworkListReply {
    protocol::NetworkResultCode code = protocol::NetworkResultCode::success;
    protocol::NetworkListResult result;

    bool operator==(const NetworkListReply&) const = default;
};

struct NetworkPeerStateReply {
    protocol::NetworkResultCode code = protocol::NetworkResultCode::success;
    std::optional<protocol::NetworkPeerState> state;

    bool operator==(const NetworkPeerStateReply&) const = default;
};

class QuicRelayServer {
public:
    QuicRelayServer(QuicServerOptions options,
                    core::Logger& logger,
                    relay::NetworkControlChannel& control_channel);
    QuicRelayServer(QuicServerOptions options,core::Logger& logger);
    ~QuicRelayServer();

    QuicRelayServer(const QuicRelayServer&) = delete;
    QuicRelayServer& operator=(const QuicRelayServer&) = delete;
    QuicRelayServer(QuicRelayServer&&) = delete;
    QuicRelayServer& operator=(QuicRelayServer&&) = delete;

    void start();
    void enable_quic();
    void stop() noexcept;
    [[nodiscard]] bool running() const noexcept;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

class QuicRelayClient {
public:
    QuicRelayClient(QuicClientOptions options, core::Logger& logger);
    ~QuicRelayClient();

    QuicRelayClient(const QuicRelayClient&) = delete;
    QuicRelayClient& operator=(const QuicRelayClient&) = delete;
    QuicRelayClient(QuicRelayClient&&) = delete;
    QuicRelayClient& operator=(QuicRelayClient&&) = delete;

    void run(std::stop_token stop_token);
    void stop() noexcept;
    [[nodiscard]] bool running() const noexcept;
    [[nodiscard]] bool connected() const noexcept;
    [[nodiscard]] bool authenticated() const noexcept;
    [[nodiscard]] std::optional<auth::SessionId> session_id() const noexcept;
    [[nodiscard]] std::uint16_t max_datagram_size() const noexcept;
    [[nodiscard]] std::uint64_t received_datagram_count() const noexcept;
    [[nodiscard]] bool using_tcp_fallback() const noexcept;
    [[nodiscard]] ClientDiagnostics diagnostics() const;
    [[nodiscard]] auth::RelayEndpoint selected_relay() const;
    [[nodiscard]] protocol::NegotiatedCapabilities capabilities() const;

    [[nodiscard]] protocol::AccessResult
    set_network_active(const protocol::NetworkId &, bool enabled,
                       std::chrono::milliseconds timeout = std::chrono::seconds(5));
    [[nodiscard]] protocol::NetworkUseSnapshot network_usage() const;
    [[nodiscard]] protocol::ManagementResult manage_network(const protocol::ManagementRequest& request,
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000});
    [[nodiscard]] protocol::AccessResult access_request(const protocol::AccessRequest& request,
        std::chrono::milliseconds timeout = std::chrono::milliseconds{5000});
    [[nodiscard]] protocol::NetworkOperationResult create_network(
        std::string name,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] NetworkListReply list_networks(
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] protocol::NetworkOperationResult join_network(
        const protocol::NetworkId& network_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] protocol::NetworkOperationResult leave_network(
        const protocol::NetworkId& network_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] protocol::NetworkOperationResult invite_member(
        const protocol::NetworkId& network_id,
        const protocol::NetworkDeviceId& device_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] protocol::NetworkOperationResult approve_member(
        const protocol::NetworkId& network_id,
        const protocol::NetworkDeviceId& device_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] protocol::NetworkOperationResult kick_member(
        const protocol::NetworkId& network_id,
        const protocol::NetworkDeviceId& device_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] NetworkPeerStateReply fetch_peer_state(
        const protocol::NetworkId& network_id,
        std::chrono::milliseconds timeout = std::chrono::seconds{10});
    [[nodiscard]] std::optional<protocol::NetworkPeerState> cached_peer_state(
        const protocol::NetworkId& network_id) const;
    [[nodiscard]] std::vector<protocol::NetworkPeerState> cached_peer_states() const;
    [[nodiscard]] std::optional<NetworkKeySnapshot> cached_network_key(
        const protocol::NetworkId& network_id) const;
    [[nodiscard]] std::optional<PacketIdentitySnapshot> cached_packet_identity() const;
    [[nodiscard]] bool publish_peer_candidates(const p2p::CandidateExchange& exchange);
    [[nodiscard]] std::vector<p2p::CandidateExchange> take_peer_candidates();
    void set_network_event_handler(std::function<void(const protocol::NetworkEvent&)> handler);
    void send_encrypted_packet(const protocol::EncryptedNetworkPacket& packet);
    void set_encrypted_packet_handler(
        std::function<void(const protocol::ForwardedNetworkPacket&)> handler);

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

}
