#include "lanlink/protocol/user_access.hpp"
#include "lanlink/protocol/binary.hpp"
#include "lanlink/protocol/device_name.hpp"
#include <limits>
#include <stdexcept>

namespace lanlink::protocol {
namespace {
void action(AccessAction a) {
    if (a < AccessAction::account_create || a > AccessAction::invitation_revoke_one)
        throw std::invalid_argument("unknown access action");
}
void string(BinaryWriter& w, const std::string& s, std::size_t limit) {
    if (s.size() > limit || s.find_first_of(std::string("\0\r\n", 3)) != std::string::npos)
        throw std::invalid_argument("invalid access text");
    w.put<std::uint16_t>(static_cast<std::uint16_t>(s.size()));
    w.append(std::as_bytes(std::span(s.data(), s.size())));
}
std::string string(BinaryReader& r, std::size_t limit) {
    auto b = r.bytes(r.get<std::uint16_t>());
    if (b.size() > limit) throw std::invalid_argument("access text too long");
    return std::string(reinterpret_cast<const char*>(b.data()), b.size());
}
}
std::vector<std::byte> encode_access_request(const AccessRequest& x) {
    action(x.action);
    if(x.action==AccessAction::device_rename)validate_device_name(x.text);
    BinaryWriter w;
    w.put<std::uint8_t>(1); w.put<std::uint8_t>(static_cast<std::uint8_t>(x.action));
    w.append(x.network_id); w.append(x.device_id);
    string(w, x.text, 128); string(w, x.secret, 256);
    w.put<std::uint32_t>(x.lifetime_seconds); w.put<std::uint16_t>(x.max_uses);
    if(x.action>=AccessAction::password_set) w.put<std::uint8_t>(x.require_approval ? 1 : 0);
    if (x.action == AccessAction::network_activation)
        w.put<std::uint8_t>(x.active ? 1 : 0);
    if (x.action == AccessAction::invitation_revoke_one)
        w.append(x.invitation_id);
    return std::move(w).finish();
}
AccessRequest decode_access_request(std::span<const std::byte> payload) {
    BinaryReader r(payload);
    if (r.get<std::uint8_t>() != 1) throw std::invalid_argument("unsupported access version");
    AccessRequest x; x.action = static_cast<AccessAction>(r.get<std::uint8_t>());
    x.network_id = r.array<16>(); x.device_id = r.array<32>();
    x.text = string(r, 128); x.secret = string(r, 256);
    x.lifetime_seconds = r.get<std::uint32_t>(); x.max_uses = r.get<std::uint16_t>();
    if(x.action>=AccessAction::password_set) {
        const auto flag=r.get<std::uint8_t>();
        if(flag>1) throw std::invalid_argument("invalid approval policy");
        x.require_approval=flag!=0;
    }
    if (x.action == AccessAction::network_activation) {
        const auto active = r.get<std::uint8_t>();
        if (active > 1)
            throw std::invalid_argument("Invalid activation state");
        x.active = active != 0;
    }
    if (x.action == AccessAction::invitation_revoke_one)
        x.invitation_id = r.array<32>();
    r.finish(); static_cast<void>(encode_access_request(x)); return x;
}
std::vector<std::byte> encode_access_result(const AccessResult& x) {
    action(x.action);
    if (!is_known_network_result_code(x.code) || x.devices.size() > (x.action>=AccessAction::device_name ? 1024U : 64U))
        throw std::invalid_argument("invalid access result");
    BinaryWriter w; w.put<std::uint8_t>(1);
    w.put<std::uint8_t>(static_cast<std::uint8_t>(x.action));
    w.put<std::uint16_t>(static_cast<std::uint16_t>(x.code));
    w.append(x.account_id); w.append(x.network_id);
    string(w, x.text, 128); string(w, x.secret, 512);
    if(x.action>=AccessAction::device_name)w.put<std::uint16_t>(static_cast<std::uint16_t>(x.devices.size()));
    else w.put<std::uint8_t>(static_cast<std::uint8_t>(x.devices.size()));
    for (const auto& d : x.devices) {
        w.append(d.device_id); string(w, d.label, 128); w.put<std::uint8_t>(d.revoked ? 1 : 0);
        if(x.action>=AccessAction::device_name){if(!d.label.empty())validate_device_name(d.label);w.put<std::uint32_t>(d.ipv4_address);w.put<std::uint8_t>(d.online?1:0);w.put<std::uint8_t>(d.pending?1:0);}
    }
    if (x.action == AccessAction::member_activity)
        for (const auto &d : x.devices)
            w.put<std::uint8_t>(d.active ? 1 : 0);
    if (x.action == AccessAction::network_activation)
        w.put<std::uint8_t>(x.active ? 1 : 0);
    if (x.action == AccessAction::network_catalog || x.action == AccessAction::invitation_list) {
        if (x.server_time_ms < 0)
            throw std::invalid_argument("Invalid server time");
        w.put<std::uint64_t>(static_cast<std::uint64_t>(x.server_time_ms));
        const auto extra = x.action == AccessAction::network_catalog ? encode_activation_catalog(x.networks)
                                                                     : encode_invitation_list(x.invitations);
        w.put<std::uint32_t>(static_cast<std::uint32_t>(extra.size()));
        w.append(extra);
    }
    return std::move(w).finish();
}
AccessResult decode_access_result(std::span<const std::byte> payload) {
    BinaryReader r(payload);
    if (r.get<std::uint8_t>() != 1) throw std::invalid_argument("unsupported access version");
    AccessResult x; x.action = static_cast<AccessAction>(r.get<std::uint8_t>());
    x.code = static_cast<NetworkResultCode>(r.get<std::uint16_t>());
    x.account_id = r.array<32>(); x.network_id = r.array<16>();
    x.text = string(r, 128); x.secret = string(r, 512);
    const std::size_t count = x.action>=AccessAction::device_name ? r.get<std::uint16_t>() : r.get<std::uint8_t>();
    if (count > (x.action>=AccessAction::device_name ? 1024 : 64)) throw std::invalid_argument("too many account devices");
    for (unsigned i = 0; i < count; ++i) {
        AccountDevice d; d.device_id = r.array<32>(); d.label = string(r, 128);
        const auto flag = r.get<std::uint8_t>();
        if (flag > 1) throw std::invalid_argument("invalid device state");
        d.revoked = flag != 0;
        if(x.action>=AccessAction::device_name){d.ipv4_address=r.get<std::uint32_t>();const auto online=r.get<std::uint8_t>(),pending=r.get<std::uint8_t>();if(online>1 || pending>1)throw std::invalid_argument("invalid member display state");d.online=online!=0;d.pending=pending!=0;}
        x.devices.push_back(std::move(d));
    }
    if (x.action == AccessAction::member_activity)
        for (auto &d : x.devices) {
            const auto active = r.get<std::uint8_t>();
            if (active > 1)
                throw std::invalid_argument("Invalid member activity");
            d.active = active != 0;
        }
    if (x.action == AccessAction::network_activation) {
        const auto active = r.get<std::uint8_t>();
        if (active > 1)
            throw std::invalid_argument("Invalid activation state");
        x.active = active != 0;
    }
    if (x.action == AccessAction::network_catalog || x.action == AccessAction::invitation_list) {
        const auto time = r.get<std::uint64_t>();
        if (time > static_cast<std::uint64_t>(std::numeric_limits<std::int64_t>::max()))
            throw std::invalid_argument("Invalid server time");
        x.server_time_ms = static_cast<std::int64_t>(time);
        const auto size = r.get<std::uint32_t>();
        if (size > 256 * 1024)
            throw std::invalid_argument("Oversized access data");
        const auto extra = r.bytes(size);
        if (x.action == AccessAction::network_catalog)
            x.networks = decode_activation_catalog(extra);
        else
            x.invitations = decode_invitation_list(extra);
    }
    r.finish(); static_cast<void>(encode_access_result(x)); return x;
}
}
