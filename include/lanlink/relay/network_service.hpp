#pragma once

#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/relay/forwarding_quota.hpp"
#include "lanlink/protocol/network_management.hpp"
#include "lanlink/protocol/packet_messages.hpp"
#include "lanlink/storage/relay_store.hpp"
#include "lanlink/p2p/candidates.hpp"

#include <chrono>
#include <array>
#include <cstdint>
#include <functional>
#include <map>
#include <mutex>
#include <set>
#include <optional>
#include <vector>

namespace lanlink::relay {

struct RoutedNetworkEvent {
    auth::DeviceId recipient_device_id{};
    protocol::NetworkEvent event;

    bool operator==(const RoutedNetworkEvent&) const = default;
};

struct RoutedPeerStateChange {
    auth::DeviceId recipient_device_id{};
    std::optional<protocol::NetworkPeerState> state;
    protocol::NetworkPeerRevocation revocation;

    bool operator==(const RoutedPeerStateChange&) const = default;
};

struct NetworkOperationOutcome {
    protocol::NetworkOperationResult result;
    std::vector<RoutedNetworkEvent> events;
    std::vector<RoutedPeerStateChange> peer_changes;

    bool operator==(const NetworkOperationOutcome&) const = default;
};

struct NetworkPeerStateOutcome {
    protocol::NetworkResultCode code = protocol::NetworkResultCode::success;
    std::optional<protocol::NetworkPeerState> state;

    bool operator==(const NetworkPeerStateOutcome&) const = default;
};

struct NetworkListOutcome {
    protocol::NetworkResultCode code = protocol::NetworkResultCode::success;
    protocol::NetworkListResult result;

    bool operator==(const NetworkListOutcome&) const = default;
};

struct NetworkKeyPublishOutcome {
    protocol::NetworkResultCode code = protocol::NetworkResultCode::success;
    protocol::NetworkId network_id{};
    std::vector<protocol::NetworkKeyEnvelope> envelopes;

    bool operator==(const NetworkKeyPublishOutcome&) const = default;
};

struct RoutedEncryptedPacket {
    auth::DeviceId recipient_device_id{};
    protocol::ForwardedNetworkPacket delivery;

    bool operator==(const RoutedEncryptedPacket&) const = default;
};

class NetworkService {
public:
    using NetworkIdGenerator = std::function<storage::NetworkId()>;
    using Clock = std::chrono::steady_clock;
    using TimeSource = std::function<Clock::time_point()>;

    explicit NetworkService(storage::RelayStore& store,
                            NetworkIdGenerator network_id_generator = {},
                            TimeSource time_source = {});

    void set_forwarding_limits(ForwardingLimits limits){quota_.configure(limits);}
    [[nodiscard]] ForwardingMetrics forwarding_metrics()const{return quota_.metrics();}
    [[nodiscard]] bool admit_control(const auth::DeviceId& actor){return quota_.control(actor,time_source_());}
    NetworkService(const NetworkService&) = delete;
    NetworkService& operator=(const NetworkService&) = delete;
    NetworkService(NetworkService&&) = delete;
    NetworkService& operator=(NetworkService&&) = delete;

    [[nodiscard]] protocol::ManagementResult manage_network(const auth::DeviceId& actor,
        const protocol::ManagementRequest& request, std::int64_t now_ms,
        std::vector<RoutedPeerStateChange>* changes = nullptr);
    [[nodiscard]] std::vector<RoutedPeerStateChange> set_management_capable(const auth::DeviceId& actor, bool capable);
    [[nodiscard]] std::vector<RoutedPeerStateChange> set_activation_capable(const auth::DeviceId &actor,
                                                                            bool capable);
    [[nodiscard]] protocol::AccessResult access_request(const auth::DeviceId& actor,
        const protocol::AccessRequest& request, std::int64_t now_ms,
        std::vector<RoutedPeerStateChange>* changes = nullptr,
        std::vector<RoutedNetworkEvent>* events = nullptr);
    [[nodiscard]] bool device_allowed(const auth::DeviceId& actor) const;
    void record_authenticated_device(const auth::DeviceId& actor, std::int64_t now_ms);
    [[nodiscard]] std::vector<RoutedPeerStateChange> publish_device_key(
        const auth::DeviceId& actor,
        const auth::SessionId& session_id,
        const auth::SignedDeviceKey& signed_key,
        std::int64_t now_ms);
    [[nodiscard]] std::vector<RoutedPeerStateChange> remove_device_key(
        const auth::DeviceId& actor, const auth::SessionId& session_id);

    [[nodiscard]] NetworkOperationOutcome create_network(
        const auth::DeviceId& actor,
        const protocol::NetworkCreateRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkListOutcome list_networks(
        const auth::DeviceId& actor,
        const protocol::NetworkListRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkOperationOutcome join_network(
        const auth::DeviceId& actor,
        const protocol::NetworkSelectionRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkOperationOutcome leave_network(
        const auth::DeviceId& actor,
        const protocol::NetworkSelectionRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkOperationOutcome invite_member(
        const auth::DeviceId& actor,
        const protocol::NetworkMemberRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkOperationOutcome approve_member(
        const auth::DeviceId& actor,
        const protocol::NetworkMemberRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkOperationOutcome kick_member(
        const auth::DeviceId& actor,
        const protocol::NetworkMemberRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkPeerStateOutcome peer_state(
        const auth::DeviceId& actor,
        const protocol::NetworkSelectionRequest& request,
        std::int64_t now_ms);
    [[nodiscard]] NetworkKeyPublishOutcome publish_network_keys(
        const auth::DeviceId& actor,
        const protocol::NetworkKeyPublishRequest& request);
    [[nodiscard]] std::vector<RoutedPeerStateChange> peer_states_for_device(
        const auth::DeviceId& actor);
    [[nodiscard]] std::vector<RoutedEncryptedPacket> route_encrypted_packet(
        const auth::DeviceId& actor,
        const protocol::EncryptedNetworkPacket& packet);

    [[nodiscard]] bool authorize_peer_exchange(const auth::DeviceId& actor, const p2p::CandidateExchange& exchange);

private:
    [[nodiscard]] NetworkOperationOutcome create_network_locked(const auth::DeviceId& actor,
        const protocol::NetworkCreateRequest& request, std::int64_t now_ms,
        const std::optional<auth::PasswordVerifier>& password = std::nullopt);
    [[nodiscard]] bool allow_access_attempt(const auth::DeviceId& actor, const storage::NetworkId& network);
    [[nodiscard]] NetworkOperationOutcome join_network_locked(const auth::DeviceId& actor,
        const protocol::NetworkSelectionRequest& request, std::int64_t now_ms, bool credential_verified);
    struct AccessWindow { Clock::time_point start{}; unsigned attempts=0; };
    std::map<std::pair<storage::NetworkId,auth::DeviceId>,AccessWindow> access_attempts_;
    [[nodiscard]] std::uint64_t revision_for(const storage::NetworkId& network_id) const;
    [[nodiscard]] std::uint64_t advance_revision(const storage::NetworkId& network_id);
    [[nodiscard]] std::uint64_t key_epoch_for(const storage::NetworkId& network_id) const;
    void advance_key_epoch(const storage::NetworkId& network_id);
    [[nodiscard]] protocol::NetworkPeerState make_peer_state(
        const storage::NetworkId& network_id,
        const auth::DeviceId& actor,
        std::uint64_t revision) const;
    [[nodiscard]] std::vector<RoutedPeerStateChange> changes_for_members(
        const storage::NetworkId& network_id, std::uint64_t revision) const;

    [[nodiscard]] bool network_enabled_for(const storage::NetworkId &, const auth::DeviceId &) const;
    [[nodiscard]] bool network_active_for(const storage::NetworkId &, const auth::DeviceId &) const;

    struct ActiveKey {
        auth::SessionId session_id{};
        auth::SignedDeviceKey signed_key;
    };

    struct FanoutBucket {
        double tokens = 0;
        Clock::time_point updated{};
        bool initialized = false;
    };

    struct FanoutReplay {
        std::uint64_t epoch = 0;
        auth::EncryptionPublicKey session_key{};
        std::array<std::byte, 8> nonce_prefix{};
        std::uint32_t highest = 0;
        std::uint64_t seen = 0;
    };

    [[nodiscard]] bool traffic_allowed(const storage::NetworkId& network,const auth::DeviceId& first,const auth::DeviceId& second,bool fanout=false) const;
    // Called with mutex_ held, after recording the actor and looking up the network.
    [[nodiscard]] protocol::NetworkResultCode validate_member_management(const auth::DeviceId& actor,
        const protocol::NetworkMemberRequest& request, bool network_exists) const;
    [[nodiscard]] bool can_manage_network(const storage::NetworkId& network,const auth::DeviceId& actor) const;
    void audit_network_outcome(const auth::DeviceId& actor,const NetworkOperationOutcome& outcome,std::int64_t now_ms) noexcept;
    void audit_locked(protocol::AuditKind kind,const auth::DeviceId& actor,const auth::DeviceId& target,
        const storage::NetworkId& network,protocol::NetworkResultCode result,std::int64_t now_ms,std::uint64_t revision=0) noexcept;
    std::map<auth::DeviceId,Clock::time_point> audit_denials_;
    std::uint64_t audit_write_failures_=0;
    std::set<auth::DeviceId> management_capable_;
    storage::RelayStore& store_;
    NetworkIdGenerator network_id_generator_;
    TimeSource time_source_;
    ForwardingQuota quota_;
    std::mutex mutex_;
    std::map<storage::NetworkId, std::uint64_t> revisions_;
    std::map<storage::NetworkId, std::uint64_t> key_epochs_;
    std::map<auth::DeviceId, ActiveKey> active_keys_;
    std::map<auth::DeviceId, std::set<storage::NetworkId>> active_networks_;
    std::map<std::pair<storage::NetworkId, auth::DeviceId>, FanoutBucket> sender_fanout_;
    std::map<storage::NetworkId, FanoutBucket> network_fanout_;
    std::map<std::pair<storage::NetworkId, auth::DeviceId>, FanoutReplay> fanout_replay_;
};

}
