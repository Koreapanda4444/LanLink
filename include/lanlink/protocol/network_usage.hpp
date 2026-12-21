#pragma once
#include "lanlink/protocol/network_messages.hpp"

namespace lanlink::protocol {
struct NetworkActivationInfo {
    NetworkSummary network;
    NetworkResultCode membership = NetworkResultCode::success;
    bool active = false, managed = false;
    AccessRole access_role = AccessRole::member;
    std::uint32_t own_address = 0, online_members = 0;
    bool operator==(const NetworkActivationInfo &) const = default;
};
struct InvitationInfo {
    auth::DeviceId id{}; // Public management ID, never the secret or its digest.
    std::optional<std::int64_t> created_at_ms;
    std::int64_t expires_at_ms = 0;
    std::optional<std::uint16_t> maximum_uses;
    std::uint16_t remaining_uses = 0;
    bool revoked = false;
    bool operator==(const InvitationInfo &) const = default;
};
enum class NetworkUseAction : std::uint8_t { list = 1, set_enabled, set_automatic, reload, restore_backup };
enum class NetworkUseState : std::uint8_t {
    inactive,
    connecting,
    disconnecting,
    active,
    awaiting_server,
    pending_approval,
    forbidden,
    error,
    unsupported
};
struct NetworkUseRequest {
    NetworkUseAction action = NetworkUseAction::list;
    NetworkId network_id{};
    bool value = false;
    bool operator==(const NetworkUseRequest &) const = default;
};
struct NetworkUseEntry {
    NetworkActivationInfo info;
    bool enabled = true, automatic = true;
    NetworkUseState state = NetworkUseState::awaiting_server;
    std::string error;
    bool operator==(const NetworkUseEntry &) const = default;
};
struct NetworkUseSnapshot {
    bool supported = false, fresh = false;
    std::optional<std::uint64_t> age_ms;
    std::string store_error;
    std::vector<NetworkUseEntry> networks;
    bool operator==(const NetworkUseSnapshot &) const = default;
};
[[nodiscard]] std::vector<std::byte> encode_activation_catalog(const std::vector<NetworkActivationInfo> &);
[[nodiscard]] std::vector<NetworkActivationInfo> decode_activation_catalog(std::span<const std::byte>);
[[nodiscard]] std::vector<std::byte> encode_invitation_list(const std::vector<InvitationInfo> &);
[[nodiscard]] std::vector<InvitationInfo> decode_invitation_list(std::span<const std::byte>);
[[nodiscard]] std::vector<std::byte> encode_network_use_request(const NetworkUseRequest &);
[[nodiscard]] NetworkUseRequest decode_network_use_request(std::span<const std::byte>);
[[nodiscard]] std::vector<std::byte> encode_network_use_snapshot(const NetworkUseSnapshot &);
[[nodiscard]] NetworkUseSnapshot decode_network_use_snapshot(std::span<const std::byte>);
[[nodiscard]] std::string_view network_use_state_name(NetworkUseState) noexcept;
} // namespace lanlink::protocol
