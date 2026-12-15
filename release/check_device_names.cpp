#include "lanlink/storage/relay_store.hpp"
#include "lanlink/relay/network_service.hpp"
#include "lanlink/relay/network_control_channel.hpp"
#include "lanlink/protocol/capabilities.hpp"
#include "lanlink/protocol/device_name.hpp"
#include <algorithm>
#include <chrono>
#include <filesystem>
#include <iostream>
#include <stdexcept>
using namespace lanlink;
namespace {
void expect(bool ok, const char* message) {
    if (!ok)
        throw std::runtime_error(message);
}
auth::DeviceId device(unsigned n) {
    auth::DeviceId out{};
    out[0] = static_cast<std::byte>(n);
    return out;
}
protocol::NetworkId network(unsigned n) {
    protocol::NetworkId out{};
    out[0] = static_cast<std::byte>(n);
    return out;
}
} // namespace
int main() {
    const auto folder =
        std::filesystem::temp_directory_path() /
        ("lanlink-names-" + std::to_string(std::chrono::steady_clock::now().time_since_epoch().count()));
    try {
        expect(std::filesystem::create_directory(folder), "private check directory already exists");
        protocol::AccessRequest legacy;
        legacy.action = protocol::AccessAction::account_status;
        std::vector<std::byte> golden(60);
        golden[0] = std::byte{1};
        golden[1] = std::byte{2};
        golden[56] = std::byte{1};
        golden[57] = std::byte{44};
        golden[59] = std::byte{1};
        expect(protocol::encode_access_request(legacy) == golden, "legacy request bytes changed");
        for (const auto& text : {std::string(""), std::string("  "), std::string("a\nb"),
                                 std::string("\xc0\x80", 2), std::string(129, 'a')}) {
            bool rejected = false;
            try {
                protocol::validate_device_name(text);
            } catch (const std::invalid_argument&) {
                rejected = true;
            }
            expect(rejected, "invalid name accepted");
        }
        protocol::AccessResult large;
        large.action = protocol::AccessAction::member_directory;
        for (unsigned i = 1; i <= 253; ++i) {
            protocol::AccountDevice d;
            d.device_id = device(i);
            d.label = "같은 이름 PC";
            d.ipv4_address = 0x0a400000 + i;
            d.online = i % 2;
            large.devices.push_back(d);
        }
        expect(protocol::decode_access_result(protocol::encode_access_result(large)) == large,
               "large Unicode directory round trip failed");
        {
            storage::RelayStore store(folder / "relay.db");
            for (unsigned i = 1; i <= 4; ++i) {
                store.issue_server_registration(device(100 + i), 100, 10000);
                expect(store.register_server_device(device(100 + i), device(i),
                                                    i == 1 ? "운영자 PC" : "사용자 PC", 200),
                       "registration failed");
            }
            for (unsigned i = 1; i <= 4; ++i)
                store.record_device(device(i), 250);
            relay::NetworkService service(store, [] { return network(9); });
            expect(service.create_network(device(1), {"Name fixture"}, 300).result.code ==
                       protocol::NetworkResultCode::success,
                   "network creation failed");
            expect(service.invite_member(device(1), {network(9), device(2)}, 310).result.code ==
                       protocol::NetworkResultCode::success,
                   "invite failed");
            expect(service.join_network(device(2), {network(9)}, 320).result.code ==
                       protocol::NetworkResultCode::success,
                   "join failed");
            expect(service.join_network(device(3), {network(9)}, 330).result.code ==
                       protocol::NetworkResultCode::pending_approval,
                   "pending join failed");
            protocol::AccessRequest request;
            request.action = protocol::AccessAction::member_directory;
            request.network_id = network(9);
            auto member = service.access_request(device(2), request, 400);
            expect(member.devices.size() == 2, "ordinary member received pending or unrelated device names");
            auto owner = service.access_request(device(1), request, 410);
            expect(owner.devices.size() == 3 && owner.devices.back().pending,
                   "owner did not receive pending names");
            expect(service.access_request(device(4), request, 420).code ==
                       protocol::NetworkResultCode::not_member,
                   "non-member received directory");
            const auto memberships = store.load_state().memberships;
            const auto leases = store.load_state().leases;
            request.action = protocol::AccessAction::device_rename;
            request.device_id = device(1);
            request.text = "새 이름 노트북";
            expect(service.access_request(device(2), request, 430).code ==
                       protocol::NetworkResultCode::success,
                   "rename failed");
            expect(store.device_label(device(1)) == "운영자 PC" &&
                       store.device_label(device(2)) == request.text,
                   "rename changed another identity");
            expect(store.load_state().memberships == memberships && store.load_state().leases == leases,
                   "rename changed membership or virtual IP");
            expect(!store.server_device_revoked(device(2)).value(), "rename revoked registration");
            storage::RelayStore reopened(folder / "relay.db");
            expect(reopened.device_label(device(2)) == request.text, "rename was not persisted");
            request.action = protocol::AccessAction::member_directory;
            request.network_id = network(9);
            const auto renamed = service.access_request(device(1), request, 440);
            expect(std::any_of(renamed.devices.begin(), renamed.devices.end(),
                               [](const auto& d) {
                                   return d.device_id == device(2) && d.label == "새 이름 노트북" &&
                                          !d.online;
                               }),
                   "offline name was lost");
            relay::NetworkControlChannel channel(service);
            channel.note_authenticated(device(1));
            protocol::CapabilityOffer old;
            old.features &= ~static_cast<std::uint64_t>(protocol::Capability::device_names);
            static_cast<void>(
                channel.handle_authenticated(device(1), {protocol::MessageType::network_list_request, 1,
                                                         protocol::encode_capability_offer(old)}));
            request.action = protocol::AccessAction::device_name;
            expect(channel.handle_authenticated(device(1), {protocol::MessageType::user_access_request, 2,
                                                            protocol::encode_access_request(request)})
                           .response.type == protocol::MessageType::error,
                   "name extension was sent to an unnegotiated peer");
            static_cast<void>(
                channel.handle_authenticated(device(1), {protocol::MessageType::network_list_request, 3,
                                                         protocol::encode_capability_offer({})}));
            expect(channel.handle_authenticated(device(1), {protocol::MessageType::user_access_request, 4,
                                                            protocol::encode_access_request(request)})
                           .response.type == protocol::MessageType::user_access_result,
                   "negotiated name query failed");
        }
        std::filesystem::remove_all(folder);
        std::cout
            << "Device names: Unicode, legacy bytes, capability gate, privacy, rename, offline state and persistence passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::filesystem::remove_all(folder);
        std::cerr << error.what() << '\n';
        return 1;
    }
}
