// Private native loopback regression, compiled only with release checks enabled.
#pragma once
#include "lanlink/client/network_preferences.hpp"
#include "lanlink/transport/quic.hpp"
#include <thread>
#include <stdexcept>
#include "lanlink/protocol/ipv4.hpp"
#include "lanlink/transport/packet_bridge.hpp"
#include <map>
#include <mutex>
namespace {
void check_network_activation(const std::filesystem::path &root,
                              lanlink::transport::QuicClientOptions options,
                              lanlink::transport::QuicRelayClient &first, lanlink::core::Logger &logger,
                              bool legacy) {
    using namespace lanlink;
    using namespace std::chrono_literals;
    const auto require = [](bool value, const char *reason) {
        if (!value)
            throw std::runtime_error(reason);
    };
    options.identity_file = root / "second.identity";
    options.enable_capability_negotiation = !legacy;
    client::NetworkPreferences preferences(root / "second.networks");
    options.network_enabled = [&](const auto &id) { return preferences.enabled(id); };
    options.network_session_reset = [&] { preferences.session_reset(); };
    const auto identity = auth::DeviceIdentity::load_or_create(options.identity_file);
    transport::QuicRelayClient second(options, logger);
    std::exception_ptr worker_error;
    std::jthread worker([&](std::stop_token stop) {
        try {
            second.run(stop);
        } catch (...) {
            worker_error = std::current_exception();
        }
    });
    std::mutex mutex;
    std::map<std::uint32_t, unsigned> received_first, received_second;
    auto a=std::make_shared<transport::VirtualPacketBridge>([&](const auto &packet) { first.send_encrypted_packet(packet); },
                                     [&](auto packet) {
                                         std::lock_guard lock(mutex);
                                         ++received_first[protocol::inspect_ipv4(packet).destination];
                                     });
    auto b=std::make_shared<transport::VirtualPacketBridge>([&](const auto &packet) { second.send_encrypted_packet(packet); },
                                     [&](auto packet) {
                                         std::lock_guard lock(mutex);
                                         ++received_second[protocol::inspect_ipv4(packet).destination];
                                     });
    first.set_encrypted_packet_handler([a](const auto &packet) { a->inbound(packet); });
    second.set_encrypted_packet_handler([b](const auto &packet) { b->inbound(packet); });
    const auto synchronize = [](auto &client, auto &bridge) {
        std::vector<transport::ActiveNetworkPacketState> states;
        for (const auto &peers : client.cached_peer_states())
            if (const auto key = client.cached_network_key(peers.network_id))
                states.push_back({peers, *key});
        bridge.synchronize(client.cached_packet_identity(), states);
    };
    const auto refresh = [&] {
        synchronize(first, *a);
        synchronize(second, *b);
    };
    const auto wait = [&](auto ready, const char *reason) {
        const auto deadline = std::chrono::steady_clock::now() + 8s;
        while (std::chrono::steady_clock::now() < deadline) {
            refresh();
            if (ready())
                return;
            std::this_thread::sleep_for(30ms);
        }
        throw std::runtime_error(reason);
    };
    const auto packet = [](std::uint32_t source, std::uint32_t destination) {
        std::vector<std::byte> p(32);
        p[0] = std::byte{0x45};
        p[3] = std::byte{32};
        p[8] = std::byte{64};
        p[9] = std::byte{17};
        for (unsigned i = 0; i < 4; ++i) {
            p[12 + i] = static_cast<std::byte>(source >> (24 - 8 * i));
            p[16 + i] = static_cast<std::byte>(destination >> (24 - 8 * i));
        }
        p[20] = std::byte{0x64};
        p[21] = std::byte{0x01};
        p[22] = std::byte{0x64};
        p[23] = std::byte{0x02};
        p[25] = std::byte{12};
        p[31] = std::byte{1};
        protocol::update_ipv4_checksum(p);
        return p;
    };
    try {
        wait([&] { return second.authenticated(); }, "second native client did not authenticate");
        std::array<protocol::NetworkId, 2> ids;
        for (unsigned i = 0; i < ids.size(); ++i) {
            const auto created = first.create_network("Native activation " + std::to_string(i));
            require(created.code == protocol::NetworkResultCode::success, "native create failed");
            ids[i] = created.network_id;
            require(first.invite_member(ids[i], identity.device_id()).code ==
                        protocol::NetworkResultCode::success,
                    "native member invite failed");
            require(second.join_network(ids[i]).code == protocol::NetworkResultCode::success,
                    "native member join failed");
        }
        wait(
            [&] {
                for (const auto &id : ids)
                    if (!first.cached_network_key(id) || !second.cached_network_key(id))
                        return false;
                return true;
            },
            "network keys were not delivered to both native clients");
        const auto session = second.session_id();
        const auto untouched_epoch = second.cached_network_key(ids[1])->epoch;
        const auto exchange = [&](unsigned index) {
            const auto pa = first.cached_peer_state(ids[index]), pb = second.cached_peer_state(ids[index]);
            require(pa && pb, "active native peer state missing");
            const auto to_b = packet(pa->own_address, pb->own_address),
                       to_a = packet(pb->own_address, pa->own_address);
            unsigned before_a, before_b;
            {
                std::lock_guard lock(mutex);
                before_a = received_first[pa->own_address];
                before_b = received_second[pb->own_address];
            }
            wait(
                [&] {
                    a->outbound(to_b);
                    b->outbound(to_a);
                    std::lock_guard lock(mutex);
                    return received_first[pa->own_address] > before_a &&
                           received_second[pb->own_address] > before_b;
                },
                "encrypted IPv4 did not cross the native Relay in both directions");
        };
        exchange(0);
        exchange(1);
        if (legacy) {
            require(!second.network_usage().supported, "legacy client advertised activation");
            bool refused = false;
            try {
                refused =
                    second.set_network_active(ids[0], false).code != protocol::NetworkResultCode::success;
            } catch (const std::exception &) {
                refused = true;
            }
            require(refused, "unsupported activation was reported as successful");
            exchange(0);
        } else {
            const auto old_a = first.cached_peer_state(ids[0])->own_address,
                       old_b = second.cached_peer_state(ids[0])->own_address;
            preferences.set_enabled(ids[0], false);
            require(second.set_network_active(ids[0], false).code == protocol::NetworkResultCode::success,
                    "native disable was not acknowledged");
            refresh();
            require(!second.cached_peer_state(ids[0]) && !second.cached_network_key(ids[0]),
                    "disabled native client retained network state or key");
            require(second.authenticated() && second.session_id() == session &&
                        second.cached_network_key(ids[1])->epoch == untouched_epoch,
                    "network disable interrupted the shared Relay or another network key");
            unsigned count;
            {
                std::lock_guard lock(mutex);
                count = received_second[old_b];
            }
            const auto until = std::chrono::steady_clock::now() + 300ms;
            while (std::chrono::steady_clock::now() < until) {
                refresh();
                try {
                    a->outbound(packet(old_a, old_b));
                    b->outbound(packet(old_b, old_a));
                } catch (const std::exception &) {
                }
                std::this_thread::sleep_for(20ms);
            }
            {
                std::lock_guard lock(mutex);
                require(received_second[old_b] == count, "disabled native network still injected packets");
            }
            exchange(1);
            require(second.list_networks().result.networks.size() == 2, "native disable removed membership");
            preferences.set_enabled(ids[0], true);
            require(second.set_network_active(ids[0], true).code == protocol::NetworkResultCode::success,
                    "native reactivation failed");
            wait([&] { return second.cached_network_key(ids[0]).has_value(); },
                 "reactivation failed to restore a network key");
            require(second.cached_peer_state(ids[0])->own_address == old_b,
                    "reactivation changed the assigned IP");
            exchange(0);
            exchange(1);
            const auto old_epoch = first.cached_network_key(ids[0])->epoch;
            require(first.set_network_active(ids[0], false).code == protocol::NetworkResultCode::success,
                    "owner disable failed");
            require(first.set_network_active(ids[0], true).code == protocol::NetworkResultCode::success,
                    "owner reactivation failed");
            wait(
                [&] {
                    const auto key = first.cached_network_key(ids[0]),
                               other = second.cached_network_key(ids[0]);
                    return key && other && key->epoch > old_epoch && key->epoch == other->epoch;
                },
                "owner reactivation did not synchronize a fresh key epoch");
            exchange(0);
            exchange(1);
        }
        first.set_encrypted_packet_handler({});
        second.set_encrypted_packet_handler({});
        second.stop();
        worker.request_stop();
        worker.join();
        if (worker_error)
            std::rethrow_exception(worker_error);
    } catch (...) {
        first.set_encrypted_packet_handler({});
        second.set_encrypted_packet_handler({});
        second.stop();
        worker.request_stop();
        worker.join();
        throw;
    }
}
} // namespace
