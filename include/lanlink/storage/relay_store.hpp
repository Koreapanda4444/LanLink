#pragma once

#include "lanlink/auth/identity.hpp"
#include "lanlink/auth/access_secret.hpp"
#include "lanlink/protocol/user_access.hpp"
#include "lanlink/protocol/audit_event.hpp"

#include <array>
#include <cstddef>
#include <cstdint>
#include <filesystem>
#include <memory>
#include <optional>
#include <string>
#include <vector>

namespace lanlink::storage {

inline constexpr std::size_t network_id_size = 16;
inline constexpr int current_schema_version = 10;
inline constexpr std::uint32_t virtual_ipv4_pool_first = 0x0a400000U;
inline constexpr std::uint32_t virtual_ipv4_pool_end = 0x0a800000U;
inline constexpr std::uint32_t virtual_ipv4_subnet_size = 256;
inline constexpr std::uint8_t virtual_ipv4_prefix_length = 24;

using NetworkId = std::array<std::byte, network_id_size>;
using VirtualIpv4Address = std::uint32_t;

enum class MembershipRole : std::int32_t {
    member = 0,
    owner = 1,
};

struct AccountRecord {
    auth::DeviceId id{};
    auth::DeviceId owner{};
    std::string name;
};

struct DeviceRecord {
    auth::DeviceId id{};
    std::int64_t first_seen_at_ms = 0;
    std::int64_t last_seen_at_ms = 0;

    bool operator==(const DeviceRecord&) const = default;
};

struct NetworkRecord {
    NetworkId id{};
    std::string name;
    auth::DeviceId owner_device_id{};
    std::int64_t created_at_ms = 0;

    bool operator==(const NetworkRecord&) const = default;
};

struct MembershipRecord {
    NetworkId network_id{};
    auth::DeviceId device_id{};
    MembershipRole role = MembershipRole::member;
    std::int64_t joined_at_ms = 0;

    bool operator==(const MembershipRecord&) const = default;
};

struct NetworkSubnetRecord {
    NetworkId network_id{};
    VirtualIpv4Address network_address = 0;
    std::uint8_t prefix_length = virtual_ipv4_prefix_length;

    bool operator==(const NetworkSubnetRecord&) const = default;
};

struct VirtualIpv4LeaseRecord {
    NetworkId network_id{};
    auth::DeviceId device_id{};
    VirtualIpv4Address address = 0;

    bool operator==(const VirtualIpv4LeaseRecord&) const = default;
};

struct InvitationRecord {
    NetworkId network_id{};
    auth::DeviceId device_id{};
    std::int64_t invited_at_ms = 0;

    bool operator==(const InvitationRecord&) const = default;
};

struct JoinRequestRecord {
    NetworkId network_id{};
    auth::DeviceId device_id{};
    std::int64_t requested_at_ms = 0;

    bool operator==(const JoinRequestRecord&) const = default;
};

struct RelayState {
    std::vector<DeviceRecord> devices;
    std::vector<NetworkRecord> networks;
    std::vector<MembershipRecord> memberships;
    std::vector<InvitationRecord> invitations;
    std::vector<JoinRequestRecord> join_requests;
    std::vector<NetworkSubnetRecord> subnets;
    std::vector<VirtualIpv4LeaseRecord> leases;

    bool operator==(const RelayState&) const = default;
};

class RelayStore {
public:
    explicit RelayStore(std::filesystem::path database_path);
    ~RelayStore();

    RelayStore(const RelayStore&) = delete;
    RelayStore& operator=(const RelayStore&) = delete;
    RelayStore(RelayStore&&) = delete;
    RelayStore& operator=(RelayStore&&) = delete;

    [[nodiscard]] const std::filesystem::path& database_path() const noexcept;
    [[nodiscard]] int schema_version() const;
    [[nodiscard]] std::string journal_mode() const;

    void record_device(const auth::DeviceId& device_id, std::int64_t seen_at_ms);
    [[nodiscard]] std::optional<DeviceRecord> find_device(
        const auth::DeviceId& device_id) const;

    void create_network(const NetworkRecord& network, const std::optional<auth::PasswordVerifier>& password = std::nullopt);
    [[nodiscard]] std::optional<NetworkRecord> find_network(
        const NetworkId& network_id) const;
    [[nodiscard]] bool delete_network(const NetworkId& network_id);

    [[nodiscard]] bool add_member(const NetworkId& network_id,
                                  const auth::DeviceId& device_id,
                                  std::int64_t joined_at_ms);
    [[nodiscard]] bool remove_member(const NetworkId& network_id,
                                     const auth::DeviceId& device_id);
    [[nodiscard]] std::vector<MembershipRecord> list_members(
        const NetworkId& network_id) const;
    [[nodiscard]] std::vector<NetworkRecord> list_networks_for_device(
        const auth::DeviceId& device_id) const;
    [[nodiscard]] std::optional<NetworkSubnetRecord> find_subnet(
        const NetworkId& network_id) const;
    [[nodiscard]] std::optional<VirtualIpv4LeaseRecord> find_virtual_ipv4_lease(
        const NetworkId& network_id, const auth::DeviceId& device_id) const;
    [[nodiscard]] std::vector<VirtualIpv4LeaseRecord> list_virtual_ipv4_leases(
        const NetworkId& network_id) const;

    [[nodiscard]] bool add_invitation(const NetworkId& network_id,
                                      const auth::DeviceId& device_id,
                                      std::int64_t invited_at_ms);
    [[nodiscard]] bool remove_invitation(const NetworkId& network_id,
                                         const auth::DeviceId& device_id);
    [[nodiscard]] std::optional<InvitationRecord> find_invitation(
        const NetworkId& network_id,
        const auth::DeviceId& device_id) const;
    [[nodiscard]] std::vector<InvitationRecord> list_invitations_for_network(
        const NetworkId& network_id) const;
    [[nodiscard]] std::vector<InvitationRecord> list_invitations_for_device(
        const auth::DeviceId& device_id) const;

    [[nodiscard]] bool add_join_request(const NetworkId& network_id,
                                        const auth::DeviceId& device_id,
                                        std::int64_t requested_at_ms);
    [[nodiscard]] bool remove_join_request(const NetworkId& network_id,
                                           const auth::DeviceId& device_id);
    [[nodiscard]] std::optional<JoinRequestRecord> find_join_request(
        const NetworkId& network_id,
        const auth::DeviceId& device_id) const;
    [[nodiscard]] std::vector<JoinRequestRecord> list_join_requests_for_network(
        const NetworkId& network_id) const;
    [[nodiscard]] std::vector<JoinRequestRecord> list_join_requests_for_device(
        const auth::DeviceId& device_id) const;

    void issue_server_registration(const auth::DeviceId& digest, std::int64_t now_ms, std::int64_t expires_ms);
    bool register_server_device(const auth::DeviceId& digest, const auth::DeviceId& device, std::string_view label, std::int64_t now_ms);
    void revoke_server_registration(const auth::DeviceId& digest);
    std::optional<bool> server_device_revoked(const auth::DeviceId& device) const;
    void revoke_server_device(const auth::DeviceId& device);
    std::vector<protocol::AccountDevice> server_devices() const;
    [[nodiscard]] std::string device_label(const auth::DeviceId& device) const;
    bool rename_device(const auth::DeviceId& device, std::string_view label);

    void issue_invite_link(const NetworkId& network, const auth::DeviceId& digest,
        std::int64_t now_ms, std::int64_t expires_ms, std::uint16_t max_uses);
    [[nodiscard]] bool redeem_invite_link(const NetworkId& network, const auth::DeviceId& digest,
        const auth::DeviceId& actor, std::int64_t now_ms);
    void revoke_invite_links(const NetworkId &network, std::int64_t now_ms = 0);
    [[nodiscard]] std::vector<protocol::InvitationInfo> list_invite_links(const NetworkId &network) const;
    [[nodiscard]] bool revoke_invite_link(const NetworkId &network, const auth::DeviceId &id);
    [[nodiscard]] std::optional<auth::PasswordVerifier> network_password(const NetworkId& network) const;
    void set_network_password(const NetworkId& network, const std::optional<auth::PasswordVerifier>& password);
    [[nodiscard]] bool device_revoked(const auth::DeviceId& device) const;
    [[nodiscard]] std::optional<AccountRecord> account_for_device(const auth::DeviceId& device) const;
    [[nodiscard]] std::vector<protocol::AccountDevice> account_devices(const auth::DeviceId& account) const;
    void create_account(const AccountRecord& account, std::int64_t now_ms);
    void issue_enrollment(const auth::DeviceId& account, const auth::DeviceId& digest, std::int64_t expires_ms);
    [[nodiscard]] bool enroll_device(const auth::DeviceId& digest, const auth::DeviceId& device,
                                     std::string_view label, std::int64_t now_ms);
    void revoke_account_device(const auth::DeviceId& account, const auth::DeviceId& device);

    [[nodiscard]] protocol::NetworkPolicy network_policy(const NetworkId& network) const;
    [[nodiscard]] bool save_network_policy(const NetworkId& network, const protocol::NetworkPolicy& policy, std::uint64_t expected_revision, const std::optional<protocol::AuditEvent>& audit = std::nullopt);
    void append_audit(const protocol::AuditEvent& event);
    [[nodiscard]] std::vector<protocol::AuditEvent> audit_events(const NetworkId& network, std::int64_t now_ms, std::size_t limit=64) const;
    [[nodiscard]] RelayState load_state() const;

private:
    class Impl;
    std::unique_ptr<Impl> impl_;
};

[[nodiscard]] std::string format_virtual_ipv4(VirtualIpv4Address address);

}
