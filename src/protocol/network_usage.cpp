#include "lanlink/protocol/network_usage.hpp"
#include "lanlink/protocol/binary.hpp"
#include <algorithm>
#include <limits>
#include <stdexcept>

namespace lanlink::protocol {
namespace {
void require(bool ok) {
    if (!ok)
        throw std::invalid_argument("Invalid network usage data");
}
std::int64_t timestamp(BinaryReader &r) {
    const auto n = r.get<std::uint64_t>();
    require(n <= static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()));
    return static_cast<std::int64_t>(n);
}
bool flag(BinaryReader &r) {
    const auto b = r.get<std::uint8_t>();
    require(b <= 1);
    return b != 0;
}
void flag(BinaryWriter &w, bool b) { w.put<std::uint8_t>(b ? 1 : 0); }
void text(BinaryWriter &w, const std::string &s) {
    require(s.size() <= 512 && s.find('\0') == s.npos);
    w.put<std::uint16_t>(static_cast<std::uint16_t>(s.size()));
    w.append(std::as_bytes(std::span(s.data(), s.size())));
}
std::string text(BinaryReader &r) {
    const auto n = r.get<std::uint16_t>();
    require(n <= 512);
    const auto b = r.bytes(n);
    return {reinterpret_cast<const char *>(b.data()), b.size()};
}
void info(BinaryWriter &w, const NetworkActivationInfo &i) {
    const auto b = encode_network_list_result({{i.network}});
    require(b.size() <= 1024);
    require(is_known_network_result_code(i.membership) && i.online_members <= i.network.member_count &&
            i.access_role <= AccessRole::restricted);
    w.put<std::uint16_t>(static_cast<std::uint16_t>(b.size()));
    w.append(b);
    w.put<std::uint16_t>(static_cast<std::uint16_t>(i.membership));
    flag(w, i.active);
    flag(w, i.managed);
    w.put<std::uint8_t>(static_cast<std::uint8_t>(i.access_role));
    w.put<std::uint32_t>(i.own_address);
    w.put<std::uint32_t>(i.online_members);
}
NetworkActivationInfo info(BinaryReader &r) {
    const auto n = r.get<std::uint16_t>();
    require(n <= 1024);
    const auto list = decode_network_list_result(r.bytes(n));
    require(list.networks.size() == 1);
    NetworkActivationInfo i;
    i.network = list.networks[0];
    i.membership = static_cast<NetworkResultCode>(r.get<std::uint16_t>());
    i.active = flag(r);
    i.managed = flag(r);
    i.access_role = static_cast<AccessRole>(r.get<std::uint8_t>());
    i.own_address = r.get<std::uint32_t>();
    i.online_members = r.get<std::uint32_t>();
    return i;
}
} // namespace
std::vector<std::byte> encode_activation_catalog(const std::vector<NetworkActivationInfo> &values) {
    require(values.size() <= max_network_list_entries);
    BinaryWriter w;
    w.put<std::uint16_t>(static_cast<std::uint16_t>(values.size()));
    for (const auto &i : values)
        info(w, i);
    return std::move(w).finish();
}
std::vector<NetworkActivationInfo> decode_activation_catalog(std::span<const std::byte> b) {
    BinaryReader r(b);
    const auto n = r.get<std::uint16_t>();
    require(n <= max_network_list_entries);
    std::vector<NetworkActivationInfo> out;
    for (unsigned i = 0; i < n; ++i)
        out.push_back(info(r));
    r.finish();
    static_cast<void>(encode_activation_catalog(out));
    return out;
}
std::vector<std::byte> encode_invitation_list(const std::vector<InvitationInfo> &values) {
    require(values.size() <= 512);
    BinaryWriter w;
    w.put<std::uint16_t>(static_cast<std::uint16_t>(values.size()));
    for (const auto &i : values) {
        require(std::any_of(i.id.begin(), i.id.end(), [](auto b) { return b != std::byte{}; }) &&
                i.expires_at_ms >= 0 &&
                (!i.created_at_ms || (*i.created_at_ms >= 0 && *i.created_at_ms < i.expires_at_ms)) &&
                (!i.maximum_uses ||
                 (*i.maximum_uses > 0 && *i.maximum_uses <= 100 && i.remaining_uses <= *i.maximum_uses)) &&
                i.remaining_uses <= 100);
        w.append(i.id);
        flag(w, i.created_at_ms.has_value());
        if (i.created_at_ms)
            w.put<std::uint64_t>(static_cast<std::uint64_t>(*i.created_at_ms));
        w.put<std::uint64_t>(static_cast<std::uint64_t>(i.expires_at_ms));
        flag(w, i.maximum_uses.has_value());
        if (i.maximum_uses)
            w.put<std::uint16_t>(*i.maximum_uses);
        w.put<std::uint16_t>(i.remaining_uses);
        flag(w, i.revoked);
    }
    return std::move(w).finish();
}
std::vector<InvitationInfo> decode_invitation_list(std::span<const std::byte> b) {
    BinaryReader r(b);
    const auto n = r.get<std::uint16_t>();
    require(n <= 512);
    std::vector<InvitationInfo> out;
    for (unsigned j = 0; j < n; ++j) {
        InvitationInfo i;
        i.id = r.array<32>();
        if (flag(r))
            i.created_at_ms = timestamp(r);
        i.expires_at_ms = timestamp(r);
        if (flag(r))
            i.maximum_uses = r.get<std::uint16_t>();
        i.remaining_uses = r.get<std::uint16_t>();
        i.revoked = flag(r);
        out.push_back(i);
    }
    r.finish();
    static_cast<void>(encode_invitation_list(out));
    return out;
}
std::vector<std::byte> encode_network_use_request(const NetworkUseRequest &q) {
    require(q.action >= NetworkUseAction::list && q.action <= NetworkUseAction::restore_backup);
    if (q.action == NetworkUseAction::set_enabled || q.action == NetworkUseAction::set_automatic)
        require(
            std::any_of(q.network_id.begin(), q.network_id.end(), [](auto b) { return b != std::byte{}; }));
    BinaryWriter w;
    w.put<std::uint8_t>(1);
    w.put<std::uint8_t>(static_cast<std::uint8_t>(q.action));
    w.append(q.network_id);
    flag(w, q.value);
    return std::move(w).finish();
}
NetworkUseRequest decode_network_use_request(std::span<const std::byte> b) {
    BinaryReader r(b);
    require(r.get<std::uint8_t>() == 1);
    NetworkUseRequest q;
    q.action = static_cast<NetworkUseAction>(r.get<std::uint8_t>());
    q.network_id = r.array<16>();
    q.value = flag(r);
    r.finish();
    static_cast<void>(encode_network_use_request(q));
    return q;
}
std::vector<std::byte> encode_network_use_snapshot(const NetworkUseSnapshot &s) {
    require(s.networks.size() <= max_network_list_entries);
    BinaryWriter w;
    w.put<std::uint8_t>(1);
    flag(w, s.supported);
    flag(w, s.fresh);
    flag(w, s.age_ms.has_value());
    if (s.age_ms)
        w.put<std::uint64_t>(*s.age_ms);
    text(w, s.store_error);
    w.put<std::uint16_t>(static_cast<std::uint16_t>(s.networks.size()));
    for (const auto &e : s.networks) {
        require(e.state <= NetworkUseState::unsupported);
        info(w, e.info);
        flag(w, e.enabled);
        flag(w, e.automatic);
        w.put<std::uint8_t>(static_cast<std::uint8_t>(e.state));
        text(w, e.error);
    }
    return std::move(w).finish();
}
NetworkUseSnapshot decode_network_use_snapshot(std::span<const std::byte> b) {
    BinaryReader r(b);
    require(r.get<std::uint8_t>() == 1);
    NetworkUseSnapshot s;
    s.supported = flag(r);
    s.fresh = flag(r);
    if (flag(r))
        s.age_ms = r.get<std::uint64_t>();
    s.store_error = text(r);
    const auto n = r.get<std::uint16_t>();
    require(n <= max_network_list_entries);
    for (unsigned i = 0; i < n; ++i) {
        NetworkUseEntry e;
        e.info = info(r);
        e.enabled = flag(r);
        e.automatic = flag(r);
        e.state = static_cast<NetworkUseState>(r.get<std::uint8_t>());
        e.error = text(r);
        s.networks.push_back(std::move(e));
    }
    r.finish();
    static_cast<void>(encode_network_use_snapshot(s));
    return s;
}
std::string_view network_use_state_name(NetworkUseState s) noexcept {
    switch (s) {
    case NetworkUseState::inactive:
        return "Network disconnected";
    case NetworkUseState::connecting:
        return "Network connecting";
    case NetworkUseState::disconnecting:
        return "Network disconnecting";
    case NetworkUseState::active:
        return "Network connected";
    case NetworkUseState::awaiting_server:
        return "Waiting for server";
    case NetworkUseState::pending_approval:
        return "Waiting for approval";
    case NetworkUseState::forbidden:
        return "No network access";
    case NetworkUseState::error:
        return "Network connection error";
    case NetworkUseState::unsupported:
        return "Activation control unsupported";
    }
    return "Unknown";
}
} // namespace lanlink::protocol
