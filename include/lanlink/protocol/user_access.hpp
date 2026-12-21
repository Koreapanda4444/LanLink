#pragma once
#include "lanlink/protocol/capabilities.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/network_usage.hpp"

namespace lanlink::protocol {
enum class AccessAction : std::uint8_t {
    account_create = 1,
    account_status = 2,
    enrollment_issue = 3,
    device_enroll = 4,
    device_revoke = 5,
    password_set = 6,
    password_join = 7,
    invite_issue = 8,
    invite_redeem = 9,
    invite_revoke = 10,
    network_create_protected = 11,
    device_name = 12,
    device_rename = 13,
    member_directory = 14,
    member_activity = 15,
    network_catalog = 16,
    network_activation = 17,
    invitation_list = 18,
    invitation_revoke_one = 19,
};
struct AccountDevice {
    auth::DeviceId device_id{};
    std::string label;
    bool revoked = false;
    std::uint32_t ipv4_address = 0;
    bool online = false, pending = false, active = true;
    bool operator==(const AccountDevice&) const = default;
};
struct AccessRequest {
    AccessAction action = AccessAction::account_status;
    NetworkId network_id{};
    auth::DeviceId device_id{};
    std::string text;
    std::string secret;
    std::uint32_t lifetime_seconds = 300;
    std::uint16_t max_uses = 1;
    bool require_approval = false;
    bool active = false;
    auth::DeviceId invitation_id{};
    bool operator==(const AccessRequest&) const = default;
};
struct AccessResult {
    AccessAction action = AccessAction::account_status;
    NetworkResultCode code = NetworkResultCode::success;
    auth::DeviceId account_id{};
    NetworkId network_id{};
    std::string text;
    std::string secret;
    std::vector<AccountDevice> devices;
    std::vector<NetworkActivationInfo> networks;
    std::vector<InvitationInfo> invitations;
    std::int64_t server_time_ms = 0;
    bool active = false;
    bool operator==(const AccessResult&) const = default;
};
[[nodiscard]] inline Capability access_capability(AccessAction action) {
    if (action >= AccessAction::invitation_list)
        return Capability::invitation_management;
    if (action >= AccessAction::member_activity)
        return Capability::network_activation;
    if (action >= AccessAction::device_name)
        return Capability::device_names;
    if (action >= AccessAction::invite_issue && action <= AccessAction::invite_revoke)
        return Capability::invitation_codes;
    if (action >= AccessAction::password_set)
        return Capability::password_networks;
    return Capability::user_accounts;
}
[[nodiscard]] std::vector<std::byte> encode_access_request(const AccessRequest& request);
[[nodiscard]] AccessRequest decode_access_request(std::span<const std::byte> payload);
[[nodiscard]] std::vector<std::byte> encode_access_result(const AccessResult& result);
[[nodiscard]] AccessResult decode_access_result(std::span<const std::byte> payload);
}
