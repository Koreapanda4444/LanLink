#pragma once

#include "lanlink/protocol/message.hpp"

#include <cstdint>
#include <span>
#include <vector>

namespace lanlink::protocol {

inline constexpr std::uint32_t capability_request_id = 0xffffffffU;
enum class Capability : std::uint64_t {
    negotiation = 1,
    structured_diagnostics = 2,
    peer_candidates = 4,
    direct_quic = 8,
    candidate_generations = 16,
    user_accounts = 32,
    password_networks = 64,
    invitation_codes = 128,
    managed_networks = 256,
    device_names = 512,
    network_activation = 1024,
    invitation_management = 2048,
};
inline constexpr std::uint64_t supported_capabilities =
    static_cast<std::uint64_t>(Capability::negotiation) |
    static_cast<std::uint64_t>(Capability::structured_diagnostics) |
    static_cast<std::uint64_t>(Capability::peer_candidates) |
    static_cast<std::uint64_t>(Capability::direct_quic) |
    static_cast<std::uint64_t>(Capability::candidate_generations) |
    static_cast<std::uint64_t>(Capability::user_accounts) |
    static_cast<std::uint64_t>(Capability::password_networks) |
    static_cast<std::uint64_t>(Capability::invitation_codes) |
    static_cast<std::uint64_t>(Capability::managed_networks) |
    static_cast<std::uint64_t>(Capability::device_names) |
    static_cast<std::uint64_t>(Capability::network_activation) |
    static_cast<std::uint64_t>(Capability::invitation_management);

struct CapabilityOffer {
    std::uint16_t minimum_version = protocol_version;
    std::uint16_t maximum_version = protocol_version;
    std::uint64_t features = supported_capabilities;
    bool operator==(const CapabilityOffer&) const = default;
};

struct NegotiatedCapabilities {
    std::uint16_t wire_version = protocol_version;
    std::uint64_t features = 0;
    bool legacy = true;
    [[nodiscard]] bool supports(Capability capability) const noexcept {
        return !legacy && (features & static_cast<std::uint64_t>(capability)) != 0;
    }
    bool operator==(const NegotiatedCapabilities&) const = default;
};

[[nodiscard]] bool is_capability_payload(std::span<const std::byte> payload) noexcept;
[[nodiscard]] std::vector<std::byte> encode_capability_offer(const CapabilityOffer& offer);
[[nodiscard]] CapabilityOffer decode_capability_offer(std::span<const std::byte> payload);
[[nodiscard]] NegotiatedCapabilities negotiate_capabilities(const CapabilityOffer& local, const CapabilityOffer& remote);
[[nodiscard]] std::vector<std::byte> encode_capability_selection(const NegotiatedCapabilities& selection);
[[nodiscard]] NegotiatedCapabilities decode_capability_selection(std::span<const std::byte> payload);

}
