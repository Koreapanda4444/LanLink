#include "lanlink/auth/handshake.hpp"
#include "lanlink/client/network_preferences.hpp"
#include "lanlink/protocol/join_target.hpp"
#include "lanlink/protocol/local_control.hpp"
#include "lanlink/relay/network_control_channel.hpp"
#include "lanlink/relay/network_service.hpp"
#include "peer_diagnostics.hpp"
#include <algorithm>
#include <fstream>
#include <iostream>
#include <sqlite3.h>
#include <stdexcept>
using namespace lanlink;
namespace {
void expect(bool ok, const char *message) {
    if (!ok)
        throw std::runtime_error(message);
}
protocol::NetworkId net(unsigned i) {
    protocol::NetworkId n{};
    n[0] = static_cast<std::byte>(i);
    return n;
}
auth::DeviceId device(unsigned i) {
    auth::DeviceId d{};
    d[0] = static_cast<std::byte>(i);
    return d;
}
struct Authenticated {
    auth::SessionId session;
    auth::SignedDeviceKey key;
};
Authenticated authenticate(const auth::DeviceIdentity &identity) {
    const auto token = auth::AuthToken::from_secret("isolated-network-control-check-secret");
    auth::ClientHandshake client(identity, token);
    auth::ServerHandshake server(token, 1, auth::ServerHandshake::Clock::now() + std::chrono::seconds(10));
    const auto hello = client.begin(1);
    const auto challenge = server.handle_hello(hello);
    const auto proof = client.handle_challenge(challenge);
    expect(client.handle_result(server.handle_proof(proof)), "fixture handshake failed");
    return {*client.session_id(), *client.signed_device_key()};
}
void sqlite(const std::filesystem::path &path, const char *sql) {
    sqlite3 *database = nullptr;
    expect(sqlite3_open(path.string().c_str(), &database) == SQLITE_OK, "fixture database open failed");
    const auto status = sqlite3_exec(database, sql, nullptr, nullptr, nullptr);
    sqlite3_close(database);
    expect(status == SQLITE_OK, "fixture database conversion failed");
}
} // namespace
int main() {
    const auto folder =
        std::filesystem::temp_directory_path() / ("lanlink-controls-" + auth::random_access_code());
    try {
        std::filesystem::create_directory(folder);
        const auto a = auth::DeviceIdentity::load_or_create(folder / "a.identity"),
                   b = auth::DeviceIdentity::load_or_create(folder / "b.identity");
        const auto aid = a.device_id(), bid = b.device_id();
        protocol::AccessResult old;
        old.action = protocol::AccessAction::member_directory;
        protocol::AccountDevice d;
        d.device_id = bid;
        d.label = "PC";
        old.devices.push_back(d);
        const auto legacy = protocol::encode_access_result(old);
        expect(legacy.size() == 101, "1.2 member-directory format changed");
        old.devices[0].active = false;
        expect(protocol::encode_access_result(old) == legacy, "legacy directory gained an activity field");
        old.action = protocol::AccessAction::member_activity;
        expect(protocol::decode_access_result(protocol::encode_access_result(old)) == old,
               "member activity round trip failed");
        protocol::NetworkUseSnapshot local;
        local.supported = true;
        local.fresh = true;
        local.age_ms = 10;
        protocol::NetworkUseEntry entry;
        entry.info.network = {net(1), aid, protocol::NetworkRole::owner, 100, 2, "같은 이름 ##network"};
        entry.info.own_address = 0x0a400001;
        entry.info.online_members = 1;
        entry.state = protocol::NetworkUseState::inactive;
        entry.enabled = false;
        local.networks.push_back(entry);
        expect(protocol::decode_network_use_snapshot(protocol::encode_network_use_snapshot(local)) == local,
               "local network status round trip failed");
        const auto settings = folder / "a.networks.state";
        {
            client::NetworkPreferences p(settings);
            expect(p.enabled(net(1)) && p.enabled(net(2)), "default activation changed");
            p.set_enabled(net(1), false);
            expect(!p.enabled(net(1)) && p.enabled(net(2)), "disabling one preference changed another");
            p.set_automatic(net(2), false);
            expect(p.enabled(net(2)), "automatic option disconnected the current session");
            p.session_reset();
            expect(!p.enabled(net(2)), "nonautomatic network reactivated after reconnect");
            p.set_enabled(net(2), true);
            expect(p.enabled(net(2)), "manual activation with auto off failed");
        }
        {
            client::NetworkPreferences p(settings), other(folder / "other-server.networks.state");
            expect(!p.enabled(net(1)) && !p.enabled(net(2)) && other.enabled(net(1)),
                   "restart or server isolation failed");
            p.set_enabled(net(1), true);
            {
                std::ofstream corrupt(settings, std::ios::binary | std::ios::trunc);
                corrupt << "broken";
            }
            try {
                p.reload();
            } catch (const std::exception &) {
            }
            expect(!p.error().empty() && !p.enabled(net(1)), "corrupt settings did not stop activation");
            p.restore_backup();
            expect(!p.enabled(net(1)) && p.error().empty(), "backup restoration failed");
            expect(std::filesystem::exists(folder / "a.identity"), "preference recovery erased the identity");
        }
        const auto db = folder / "relay.db";
        const auto legacy_secret = auth::random_access_code();
        storage::RelayState saved;
        {
            storage::RelayStore store(db);
            store.record_device(aid, 100);
            store.record_device(bid, 100);
            store.create_network({net(1), "Minecraft", aid, 100});
            store.create_network({net(2), "Development", aid, 100});
            expect(store.add_member(net(1), bid, 110) && store.add_member(net(2), bid, 110),
                   "fixture member creation failed");
            store.issue_invite_link(net(1), auth::access_digest(legacy_secret), 200, 100000, 5);
            saved = store.load_state();
        }
        sqlite(db,
               "BEGIN;ALTER TABLE invitation_links RENAME TO old_links;CREATE TABLE invitation_links(digest "
               "BLOB PRIMARY KEY NOT NULL CHECK(length(digest)=32),network_id BLOB NOT NULL REFERENCES "
               "networks(network_id) ON DELETE CASCADE,expires_ms INTEGER NOT NULL,remaining INTEGER NOT "
               "NULL CHECK(remaining BETWEEN 0 AND 100));INSERT INTO "
               "invitation_links(digest,network_id,expires_ms,remaining) SELECT "
               "digest,network_id,expires_ms,remaining FROM old_links;DROP TABLE old_links;CREATE INDEX "
               "invitation_links_network_idx ON invitation_links(network_id);PRAGMA user_version=9;COMMIT;");
        {
            storage::RelayStore store(db);
            expect(store.schema_version() == 10 && store.load_state() == saved,
                   "schema migration changed existing data");
            const auto migrated = store.list_invite_links(net(1));
            expect(migrated.size() == 1 && !migrated[0].created_at_ms && !migrated[0].maximum_uses &&
                       migrated[0].remaining_uses == 5,
                   "legacy invitation metadata was invented");
            relay::NetworkService service(store);
            const auto sa = authenticate(a), sb = authenticate(b);
            static_cast<void>(service.publish_device_key(aid, sa.session, sa.key, 300));
            static_cast<void>(service.publish_device_key(bid, sb.session, sb.key, 300));
            static_cast<void>(service.set_activation_capable(aid, true));
            static_cast<void>(service.set_activation_capable(bid, true));
            const auto activate = [&](const auto &actor, const auto &n, bool on) {
                protocol::AccessRequest q;
                q.action = protocol::AccessAction::network_activation;
                q.network_id = n;
                q.active = on;
                return service.access_request(actor, q, 400);
            };
            for (const auto &actor : {aid, bid})
                for (const auto &n : {net(1), net(2)})
                    expect(activate(actor, n, true).code == protocol::NetworkResultCode::success,
                           "activation failed");
            const auto peer1 = service.peer_state(aid, {net(1)}, 450).state,
                       peer2 = service.peer_state(aid, {net(2)}, 450).state;
            expect(peer1 && peer2, "active peer states missing");
            const auto epoch2 = peer2->key_epoch;
            protocol::EncryptedNetworkPacket packet;
            packet.network_id = net(1);
            packet.key_epoch = peer1->key_epoch;
            packet.destination_ipv4 = store.find_virtual_ipv4_lease(net(1), bid)->address;
            packet.sequence = 1;
            packet.nonce[11] = std::byte{1};
            packet.ciphertext.resize(20);
            expect(service.route_encrypted_packet(aid, packet).size() == 1, "active Relay route unavailable");
            expect(activate(bid, net(1), false).code == protocol::NetworkResultCode::success,
                   "deactivation failed");
            expect(service.route_encrypted_packet(aid, packet).empty(),
                   "disabled recipient received Relay data");
            packet.destination_ipv4 = store.find_virtual_ipv4_lease(net(1), aid)->address;
            expect(service.route_encrypted_packet(bid, packet).empty(), "disabled sender sent Relay data");
            packet.destination_ipv4 = 0xffffffff;
            expect(service.route_encrypted_packet(aid, packet).empty(),
                   "broadcast included a disabled member");
            packet.network_id = net(2);
            packet.key_epoch = epoch2;
            packet.destination_ipv4 = store.find_virtual_ipv4_lease(net(2), bid)->address;
            expect(service.route_encrypted_packet(aid, packet).size() == 1,
                   "another network stopped forwarding");
            expect(store.load_state().memberships == saved.memberships &&
                       store.load_state().leases == saved.leases,
                   "deactivation changed membership or IP leases");
            expect(service.peer_state(bid, {net(1)}, 460).code ==
                           protocol::NetworkResultCode::permission_denied &&
                       !service.peer_state(aid, {net(1)}, 460).state->peers[0].signed_key,
                   "disabled member retained a live peer key");
            protocol::AccessRequest names;
            names.action = protocol::AccessAction::member_activity;
            names.network_id = net(1);
            const auto directory = service.access_request(aid, names, 470);
            const auto disabled = std::find_if(directory.devices.begin(), directory.devices.end(),
                                               [&](const auto &x) { return x.device_id == bid; });
            expect(disabled != directory.devices.end() && !disabled->active && !disabled->online,
                   "network-specific inactive state was not reported");
            expect(activate(bid, net(1), true).code == protocol::NetworkResultCode::success &&
                       service.peer_state(bid, {net(1)}, 480).state.has_value(),
                   "reactivation required rejoining");
            expect(service.peer_state(aid, {net(2)}, 480).state->key_epoch == epoch2,
                   "another network's key epoch changed");
            expect(activate(aid, net(1), false).code == protocol::NetworkResultCode::success &&
                       activate(aid, net(1), true).code == protocol::NetworkResultCode::success,
                   "owner reactivation failed");
            expect(service.peer_state(aid, {net(1)}, 480).state->key_epoch > peer1->key_epoch &&
                       service.peer_state(aid, {net(2)}, 480).state->key_epoch == epoch2,
                   "owner reactivation reused an erased key epoch or reset another network");
            protocol::AccessRequest catalog;
            catalog.action = protocol::AccessAction::network_catalog;
            expect(service.access_request(bid, catalog, 500).networks.size() == 2,
                   "catalog lost a disabled membership");
            protocol::AccessRequest issue;
            issue.action = protocol::AccessAction::invite_issue;
            issue.network_id = net(1);
            issue.lifetime_seconds = 60;
            issue.max_uses = 2;
            const auto issued = service.access_request(aid, issue, 1000);
            expect(issued.code == protocol::NetworkResultCode::success, "configurable invitation failed");
            const auto secret = protocol::parse_join_target(issued.secret).invitation;
            protocol::AccessRequest list;
            list.action = protocol::AccessAction::invitation_list;
            list.network_id = net(1);
            const auto invitations = service.access_request(aid, list, 1100);
            expect(invitations.invitations.size() == 2, "invitation history missing");
            const auto current = std::find_if(invitations.invitations.begin(), invitations.invitations.end(),
                                              [](const auto &i) { return i.created_at_ms == 1000; });
            expect(current != invitations.invitations.end() && current->maximum_uses == 2 &&
                       current->remaining_uses == 2 && current->expires_at_ms == 61000,
                   "invitation limits or time changed");
            expect(service.access_request(bid, list, 1100).code ==
                       protocol::NetworkResultCode::permission_denied,
                   "ordinary member read invitation history");
            const auto wire = protocol::encode_access_result(invitations);
            expect(protocol::decode_access_result(wire) == invitations, "invitation-list round trip failed");
            expect(std::search(wire.begin(), wire.end(), reinterpret_cast<const std::byte *>(secret.data()),
                               reinterpret_cast<const std::byte *>(secret.data() + secret.size())) ==
                       wire.end(),
                   "invitation secret leaked in history");
            protocol::AccessRequest revoke;
            revoke.action = protocol::AccessAction::invitation_revoke_one;
            revoke.network_id = net(2);
            revoke.invitation_id = current->id;
            expect(service.access_request(aid, revoke, 1200).code == protocol::NetworkResultCode::not_found,
                   "individual revocation crossed network scope");
            revoke.network_id = net(1);
            expect(service.access_request(bid, revoke, 1200).code ==
                       protocol::NetworkResultCode::permission_denied,
                   "member revoked an invitation");
            expect(service.access_request(aid, revoke, 1200).code == protocol::NetworkResultCode::success &&
                       !store.redeem_invite_link(net(1), auth::access_digest(secret), device(9), 1300),
                   "revoked invitation remained usable");
            const auto usable = service.access_request(aid, issue, 1400);
            protocol::AccessRequest redeem;
            redeem.action = protocol::AccessAction::invite_redeem;
            redeem.network_id = net(1);
            redeem.secret = protocol::parse_join_target(usable.secret).invitation;
            expect(service.access_request(device(9), redeem, 1500).code ==
                       protocol::NetworkResultCode::success,
                   "valid invitation could not be redeemed");
            const auto members = store.load_state().memberships;
            const auto uses = store.list_invite_links(net(1));
            expect(
                std::any_of(uses.begin(), uses.end(),
                            [](const auto &i) { return i.created_at_ms == 1400 && i.remaining_uses == 1; }),
                "use count was not decremented");
            protocol::AccessRequest all;
            all.action = protocol::AccessAction::invite_revoke;
            all.network_id = net(1);
            expect(service.access_request(aid, all, 1600).code == protocol::NetworkResultCode::success,
                   "revoke all failed");
            expect(store.load_state().memberships == members, "revocation removed an approved member");
            redeem.secret =
                protocol::parse_join_target(service.access_request(aid, issue, 1700).secret).invitation;
            expect(service.access_request(device(10), redeem, 61701).code ==
                       protocol::NetworkResultCode::permission_denied,
                   "expired invitation was accepted");
            relay::NetworkControlChannel control(service);
            control.note_authenticated(aid);
            const auto blocked =
                control.handle_authenticated(aid, {protocol::MessageType::user_access_request, 4,
                                                   protocol::encode_access_request(catalog)});
            expect(blocked.response.type == protocol::MessageType::error,
                   "new action bypassed capability negotiation");
            protocol::CapabilityOffer old_offer;
            old_offer.features = static_cast<std::uint64_t>(protocol::Capability::device_names);
            const auto old_selection =
                control.handle_authenticated(aid, {protocol::MessageType::network_list_request, 5,
                                                   protocol::encode_capability_offer(old_offer)});
            expect(!protocol::decode_capability_selection(old_selection.response.payload)
                        .supports(protocol::Capability::network_activation),
                   "legacy peer negotiated new activation implicitly");
            ui::NetworkSnapshot snapshot;
            snapshot.service_online = true;
            snapshot.service_updated_at = snapshot.diagnostics_updated_at = snapshot.directory_updated_at =
                snapshot.paths_updated_at = snapshot.games_updated_at = snapshot.usage_updated_at =
                    std::chrono::steady_clock::now();
            snapshot.diagnostics = protocol::LocalDiagnostics{};
            snapshot.diagnostics->authenticated = true;
            snapshot.diagnostics->connected = true;
            snapshot.activity.device_id = aid;
            const auto n2 = *service.peer_state(aid, {net(2)}, 1800).state;
            snapshot.peers = n2;
            const auto catalog_entries = service.access_request(aid, catalog, 1800).networks;
            for (const auto &item : catalog_entries)
                if (item.network.network_id == net(2))
                    snapshot.networks.push_back(item.network);
            names.network_id = net(2);
            snapshot.member_directory = service.access_request(aid, names, 1800);
            snapshot.usage = protocol::NetworkUseSnapshot{};
            snapshot.usage->supported = true;
            snapshot.usage->fresh = true;
            snapshot.usage->age_ms = 0;
            protocol::NetworkUseEntry e;
            e.info.network = snapshot.networks[0];
            e.info.active = true;
            e.state = protocol::NetworkUseState::active;
            snapshot.usage->networks.push_back(e);
            snapshot.paths = protocol::PathDiagnostics{};
            snapshot.paths->relay.kind = protocol::PathKind::relay_tls;
            snapshot.paths->relay.lifecycle = protocol::PathLifecycle::authenticated;
            snapshot.paths->relay.rtt_us = 5400;
            snapshot.paths->relay.sent_packets = 123;
            snapshot.paths->peers.push_back({net(2), bid, 0x0a400102, snapshot.paths->relay});
            snapshot.games = protocol::GameDiagnostics{};
            protocol::GameNetworkStatus game;
            game.network_id = net(2);
            game.address = n2.own_address;
            snapshot.games->networks.push_back(game);
            snapshot.access = protocol::AccessResult{};
            snapshot.access->secret = "NEVER-REPORT-THIS-SECRET";
            snapshot.diagnostics->last_error = snapshot.access->secret;
            const auto report = ui::diagnose_peer(snapshot, net(2), bid, core::UiLanguage::english,
                                                  snapshot.service_updated_at);
            expect(report.report.find("Shared Relay session statistics") != std::string::npos &&
                       report.report.find("Peer-specific RTT and loss were not measured.") !=
                           std::string::npos,
                   "Relay metrics were misreported as peer-specific");
            expect(report.report.find(snapshot.access->secret) == std::string::npos,
                   "diagnostic report included a secret");
            snapshot.paths_updated_at -= std::chrono::seconds(7);
            const auto stale = ui::diagnose_peer(snapshot, net(2), bid, core::UiLanguage::english,
                                                 snapshot.service_updated_at);
            expect(stale.report.find("5.4 ms") == std::string::npos,
                   "stale path metrics were presented as current");
            snapshot.member_directory->network_id = net(1);
            snapshot.member_directory->devices[0].label = "FOREIGN-NETWORK-LABEL";
            expect(ui::diagnose_peer(snapshot, net(2), bid, core::UiLanguage::english,
                                     snapshot.service_updated_at)
                           .report.find("FOREIGN-NETWORK-LABEL") == std::string::npos,
                   "diagnostic names crossed network scope");
        }
        std::filesystem::remove_all(folder);
        std::cout
            << "Network controls: isolated activation, membership/IP preservation, preferences, migration, "
               "invitation privacy/revocation, capability gates and diagnostic freshness passed\n";
        return 0;
    } catch (const std::exception &e) {
        std::cerr << e.what() << '\n';
        std::error_code ignored;
        std::filesystem::remove_all(folder, ignored);
        return 1;
    }
}
