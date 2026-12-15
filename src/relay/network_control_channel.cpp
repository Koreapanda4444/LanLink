#include "lanlink/relay/network_control_channel.hpp"

#include "lanlink/protocol/network_messages.hpp"

#include <algorithm>
#include <array>
#include <chrono>
#include <cstddef>
#include <iterator>
#include <stdexcept>
#include <utility>

namespace lanlink::relay {
namespace {

template <std::size_t Size>
bool is_zero(const std::array<std::byte, Size>& value) noexcept {
    return std::all_of(value.begin(), value.end(), [](const std::byte byte) {
        return byte == std::byte{0};
    });
}

std::int64_t system_time_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

protocol::Frame error_response(const std::uint32_t request_id) {
    return {protocol::MessageType::error, request_id, {}};
}

bool is_network_request(const protocol::MessageType type) noexcept {
    switch (type) {
        case protocol::MessageType::network_management_request:
        case protocol::MessageType::user_access_request:
        case protocol::MessageType::peer_candidates_send:
        case protocol::MessageType::network_create_request:
        case protocol::MessageType::network_list_request:
        case protocol::MessageType::network_join_request:
        case protocol::MessageType::network_leave_request:
        case protocol::MessageType::network_invite_request:
        case protocol::MessageType::network_approve_request:
        case protocol::MessageType::network_kick_request:
        case protocol::MessageType::network_peer_state_request:
        case protocol::MessageType::network_key_publish_request:
            return true;
        default:
            return false;
    }
}

std::vector<RoutedControlFrame> encode_events(
    const std::vector<RoutedNetworkEvent>& events) {
    std::vector<RoutedControlFrame> result;
    result.reserve(events.size());

    for (const auto& routed : events) {
        result.push_back({
            routed.recipient_device_id,
            {protocol::MessageType::network_event,
             0,
             protocol::encode_network_event(routed.event)},
        });
    }

    return result;
}

std::vector<RoutedControlFrame> encode_peer_changes(
    const std::vector<RoutedPeerStateChange>& changes, const NetworkControlChannel* channel) {
    std::vector<RoutedControlFrame> result;
    result.reserve(changes.size());
    for (const auto& change : changes) {
        if (change.state && (!change.state->policy || channel->capabilities(change.recipient_device_id).supports(protocol::Capability::managed_networks))) {
            result.push_back({change.recipient_device_id,
                              {protocol::MessageType::network_peer_state_update, 0,
                               protocol::encode_network_peer_state(*change.state)}});
        } else {
            result.push_back({change.recipient_device_id,
                              {protocol::MessageType::network_peer_state_revoked, 0,
                               protocol::encode_network_peer_revocation(
                                   change.state ? protocol::NetworkPeerRevocation{change.state->network_id,change.state->revision} : change.revocation)}});
        }
    }
    return result;
}

ControlDispatch operation_response(const std::uint32_t request_id,
                                   NetworkOperationOutcome outcome, const NetworkControlChannel* channel) {
    protocol::Frame response{
        protocol::MessageType::network_operation_result,
        request_id,
        protocol::encode_network_operation_result(outcome.result),
    };
    auto events = encode_events(outcome.events);
    auto peer_changes = encode_peer_changes(outcome.peer_changes,channel);
    events.insert(events.end(),
                  std::make_move_iterator(peer_changes.begin()),
                  std::make_move_iterator(peer_changes.end()));
    return {std::move(response), std::move(events)};
}

ControlDispatch peer_state_response(const std::uint32_t request_id,
                                    const protocol::NetworkId& network_id,
                                    NetworkPeerStateOutcome outcome, bool managed_capable) {
    if(outcome.state && outcome.state->policy && !managed_capable) {outcome.state.reset();outcome.code=protocol::NetworkResultCode::permission_denied;}
    if (outcome.code == protocol::NetworkResultCode::success && outcome.state) {
        return {{protocol::MessageType::network_peer_state_result,
                 request_id,
                 protocol::encode_network_peer_state(*outcome.state)},
                {}};
    }
    return {{protocol::MessageType::network_operation_result,
             request_id,
             protocol::encode_network_operation_result(
                 {protocol::NetworkOperation::peer_state, outcome.code, network_id})},
            {}};
}

ControlDispatch list_response(const std::uint32_t request_id, NetworkListOutcome outcome) {
    if (outcome.code == protocol::NetworkResultCode::success) {
        return {{protocol::MessageType::network_list_result,
                 request_id,
                 protocol::encode_network_list_result(outcome.result)},
                {}};
    }

    const protocol::NetworkOperationResult result{
        protocol::NetworkOperation::list,
        outcome.code,
        {},
    };
    return {{protocol::MessageType::network_operation_result,
             request_id,
             protocol::encode_network_operation_result(result)},
            {}};
}

ControlDispatch key_publish_response(NetworkKeyPublishOutcome outcome) {
    ControlDispatch dispatch;
    dispatch.response = {
        protocol::MessageType::network_operation_result,
        0,
        protocol::encode_network_operation_result({
            protocol::NetworkOperation::key_publish, outcome.code, outcome.network_id}),
    };
    if (outcome.code == protocol::NetworkResultCode::success) {
        dispatch.events.reserve(outcome.envelopes.size());
        for (const auto& envelope : outcome.envelopes) {
            dispatch.events.push_back({
                envelope.recipient_device_id,
                {protocol::MessageType::network_key_envelope, 0,
                 protocol::encode_network_key_envelope(envelope)},
            });
        }
    }
    return dispatch;
}

}

NetworkControlChannel::NetworkControlChannel(NetworkService& service, TimeSource time_source)
    : service_(service),
      time_source_(time_source ? std::move(time_source) : TimeSource{system_time_ms}) {
}

void NetworkControlChannel::note_authenticated(const auth::DeviceId& actor) {
    service_.record_authenticated_device(actor, now_ms());
    std::lock_guard lock(capabilities_mutex_);
    capabilities_[actor] = {};
}

std::vector<RoutedControlFrame> NetworkControlChannel::note_authenticated(
    const auth::DeviceId& actor,
    const auth::SessionId& session_id,
    const auth::SignedDeviceKey& signed_key) {
    {
        std::lock_guard lock(capabilities_mutex_);
        capabilities_[actor] = {session_id, {}, {}};
    }
    static_cast<void>(service_.set_management_capable(actor,false));
    return encode_peer_changes(
        service_.publish_device_key(actor, session_id, signed_key, now_ms()),this);
}

std::vector<RoutedControlFrame> NetworkControlChannel::note_disconnected(
    const auth::DeviceId& actor, const auth::SessionId& session_id) {
    {
        std::lock_guard lock(capabilities_mutex_);
        const auto it = capabilities_.find(actor);
        if (it != capabilities_.end() && it->second.session == session_id) capabilities_.erase(it);
    }
    return encode_peer_changes(service_.remove_device_key(actor, session_id),this);
}

protocol::NegotiatedCapabilities NetworkControlChannel::capabilities(const auth::DeviceId& actor) const {
    std::lock_guard lock(capabilities_mutex_);
    const auto it = capabilities_.find(actor);
    return it == capabilities_.end() ? protocol::NegotiatedCapabilities{} : it->second.negotiated;
}

std::vector<RoutedControlFrame> NetworkControlChannel::initial_peer_states(
    const auth::DeviceId& actor) {
    return encode_peer_changes(service_.peer_states_for_device(actor),this);
}

ControlDispatch NetworkControlChannel::handle_authenticated(
    const auth::DeviceId& actor,
    const protocol::Frame& request) {
    if (is_zero(actor)) {
        throw std::invalid_argument("control request requires an authenticated device");
    }
    if (request.request_id == 0 &&
        request.type != protocol::MessageType::network_key_publish_request &&
        request.type != protocol::MessageType::peer_candidates_send) {
        throw std::invalid_argument("control request id must be non-zero");
    }
    if (request.type == protocol::MessageType::network_key_publish_request &&
        request.request_id != 0) {
        throw std::invalid_argument("network key publication must be asynchronous");
    }
    if (!is_network_request(request.type)) {
        throw std::runtime_error("unexpected frame on authenticated control channel");
    }

    if(!service_.admit_control(actor))return {error_response(request.request_id),{}};
    try {
        if (!service_.device_allowed(actor)) return {error_response(request.request_id), {}};
        if (request.type == protocol::MessageType::network_management_request) {
            if(!capabilities(actor).supports(protocol::Capability::managed_networks))return {error_response(request.request_id),{}};
            std::vector<RoutedPeerStateChange> changes;
            const auto result=service_.manage_network(actor,protocol::decode_management_request(request.payload),now_ms(),&changes);
            return {{protocol::MessageType::network_management_result,request.request_id,protocol::encode_management_result(result)},encode_peer_changes(changes,this)};
        }
        if (request.type == protocol::MessageType::user_access_request) {
            const auto access=protocol::decode_access_request(request.payload);
            const auto required=access.action>=protocol::AccessAction::device_name ? protocol::Capability::device_names :
                (access.action>=protocol::AccessAction::invite_issue && access.action<=protocol::AccessAction::invite_revoke) ? protocol::Capability::invitation_codes :
                access.action>=protocol::AccessAction::password_set ? protocol::Capability::password_networks : protocol::Capability::user_accounts;
            if (!capabilities(actor).supports(required)) return {error_response(request.request_id), {}};
            std::vector<RoutedPeerStateChange> changes;
            std::vector<RoutedNetworkEvent> network_events;
            const auto result=service_.access_request(actor,access,now_ms(),&changes,&network_events);
            auto events=encode_peer_changes(changes,this);
            auto notifications=encode_events(network_events);
            events.insert(events.end(),notifications.begin(),notifications.end());
            return {{protocol::MessageType::user_access_result,request.request_id,
                     protocol::encode_access_result(result)},std::move(events)};
        }
        if (request.type == protocol::MessageType::peer_candidates_send) {
            const auto x = p2p::decode_candidates(request.payload);
            if (!service_.authorize_peer_exchange(actor, x)) return {error_response(request.request_id), {}};
            std::lock_guard lock(capabilities_mutex_);
            const auto a=capabilities_.find(actor), b=capabilities_.find(x.recipient);
            if (a==capabilities_.end() || b==capabilities_.end() ||
                !a->second.negotiated.supports(protocol::Capability::peer_candidates) ||
                !b->second.negotiated.supports(protocol::Capability::peer_candidates) ||
                !a->second.negotiated.supports(protocol::Capability::candidate_generations) ||
                !b->second.negotiated.supports(protocol::Capability::candidate_generations)) return {error_response(request.request_id), {}};
            auto& generations=a->second.generations;
            const auto key=std::pair{x.network_id,x.recipient};
            if ((!generations.contains(key) && generations.size()>=128) ||
                (generations.contains(key) && generations.at(key)>=x.generation)) return {error_response(request.request_id), {}};
            generations[key]=x.generation;
            return {{protocol::MessageType::peer_candidates_ack,request.request_id,{}},
                {{x.recipient,{protocol::MessageType::peer_candidates_forward,0,request.payload}}}};
        }
        if (request.type == protocol::MessageType::network_list_request &&
            protocol::is_capability_payload(request.payload)) {
            const auto negotiated = protocol::negotiate_capabilities({}, protocol::decode_capability_offer(request.payload));
            {
                std::lock_guard lock(capabilities_mutex_);
                const auto it = capabilities_.find(actor);
                if (it == capabilities_.end()) return {error_response(request.request_id), {}};
                it->second.negotiated = negotiated;
            }
            auto changes=service_.set_management_capable(actor,negotiated.supports(protocol::Capability::managed_networks));
            return {{protocol::MessageType::network_list_result, request.request_id,
                     protocol::encode_capability_selection(negotiated)}, encode_peer_changes(changes,this)};
        }
        switch (request.type) {
            case protocol::MessageType::network_create_request:
                return operation_response(
                    request.request_id,
                    service_.create_network(
                        actor,
                        protocol::decode_network_create_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_list_request:
                return list_response(
                    request.request_id,
                    service_.list_networks(
                        actor,
                        protocol::decode_network_list_request(request.payload),
                        now_ms()));
            case protocol::MessageType::network_join_request:
                return operation_response(
                    request.request_id,
                    service_.join_network(
                        actor,
                        protocol::decode_network_selection_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_leave_request:
                return operation_response(
                    request.request_id,
                    service_.leave_network(
                        actor,
                        protocol::decode_network_selection_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_invite_request:
                return operation_response(
                    request.request_id,
                    service_.invite_member(
                        actor,
                        protocol::decode_network_member_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_approve_request:
                return operation_response(
                    request.request_id,
                    service_.approve_member(
                        actor,
                        protocol::decode_network_member_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_kick_request:
                return operation_response(
                    request.request_id,
                    service_.kick_member(
                        actor,
                        protocol::decode_network_member_request(request.payload),
                        now_ms()),this);
            case protocol::MessageType::network_peer_state_request: {
                const auto selection =
                    protocol::decode_network_selection_request(request.payload);
                return peer_state_response(request.request_id,
                                           selection.network_id,
                                           service_.peer_state(actor, selection, now_ms()),capabilities(actor).supports(protocol::Capability::managed_networks));
            }
            case protocol::MessageType::network_key_publish_request:
                return key_publish_response(service_.publish_network_keys(
                    actor, protocol::decode_network_key_publish_request(request.payload)));
            default:
                throw std::runtime_error("unexpected frame on authenticated control channel");
        }
    } catch (const std::invalid_argument&) {
        return {error_response(request.request_id), {}};
    } catch (const std::length_error&) {
        return {error_response(request.request_id), {}};
    } catch (const std::runtime_error&) {
        return {error_response(request.request_id), {}};
    }
}

std::vector<RoutedEncryptedPacket> NetworkControlChannel::route_encrypted_packet(
    const auth::DeviceId& actor, const std::span<const std::byte> payload) {
    return service_.route_encrypted_packet(
        actor, protocol::decode_encrypted_network_packet(payload));
}

std::int64_t NetworkControlChannel::now_ms() const {
    const auto result = time_source_();

    if (result < 0) {
        throw std::runtime_error("control channel time source returned a negative value");
    }

    return result;
}

}
