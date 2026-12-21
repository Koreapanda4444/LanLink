#include "network_model.hpp"

#include "lanlink/transport/local_pipe.hpp"

#include <stdexcept>
#include <algorithm>
#include <utility>

namespace lanlink::ui {
namespace {

bool background_request(const protocol::LocalMessage& request) {
    using C = protocol::LocalCommand;
    switch (request.command) {
    case C::server_profiles:
        return protocol::decode_server_request(request.payload).action == protocol::ServerAction::list;
    case C::network_management:
        return protocol::decode_management_request(request.payload).action ==
               protocol::ManagementAction::inspect;
    case C::user_access: {
        const auto action=protocol::decode_access_request(request.payload).action;
        return action == protocol::AccessAction::device_name ||
               action == protocol::AccessAction::member_directory ||
               action == protocol::AccessAction::member_activity ||
               action == protocol::AccessAction::invitation_list;
    }
    case C::network_use:
        return protocol::decode_network_use_request(request.payload).action ==
               protocol::NetworkUseAction::list;
    case C::routing_options:
        return request.payload.empty();
    case C::list:
    case C::diagnostics:
    case C::peers:
    case C::activity:
    case C::path_diagnostics:
    case C::game_diagnostics:
        return true;
    default:
        return false;
    }
}

bool network_scoped(const protocol::LocalMessage &q) {
    using C = protocol::LocalCommand;
    if (q.command == C::peers || q.command == C::join || q.command == C::leave || q.command == C::invite ||
        q.command == C::approve || q.command == C::kick || q.command == C::network_management)
        return true;
    if (q.command == C::user_access)
        return protocol::decode_access_request(q.payload).network_id != protocol::NetworkId{};
    return q.command == C::network_use &&
           protocol::decode_network_use_request(q.payload).network_id != protocol::NetworkId{};
}
bool unsupported_command(const std::exception& error) {
    return std::string_view(error.what()).find("unsupported") != std::string_view::npos;
}

} // namespace

NetworkModel::NetworkModel() {
    pending_.push_back(
        {protocol::LocalCommand::server_profiles, false, false, protocol::encode_server_request({})});
    pending_.push_back({protocol::LocalCommand::list, false, false, protocol::encode_network_list_request()});
    state_.busy = true;
    worker_ = std::thread([this] { process(); });
}

NetworkModel::~NetworkModel() {
    {
        std::lock_guard lock(mutex_);
        stopping_ = true;
        pending_.clear();
    }
    wake_.notify_one();
    worker_.join();
}

void NetworkModel::submit(const protocol::LocalCommand command, std::vector<std::byte> payload) {
    if ((command < protocol::LocalCommand::list || command > protocol::LocalCommand::kick) &&
        command != protocol::LocalCommand::diagnostics &&
        command != protocol::LocalCommand::path_diagnostics &&
        command != protocol::LocalCommand::game_diagnostics &&
        command != protocol::LocalCommand::user_access &&
        command != protocol::LocalCommand::network_management &&
        command != protocol::LocalCommand::routing_options &&
        command != protocol::LocalCommand::network_use && command != protocol::LocalCommand::peers &&
        command != protocol::LocalCommand::activity && command != protocol::LocalCommand::server_profiles) {
        throw std::invalid_argument("unsupported desktop network command");
    }
    std::lock_guard lock(mutex_);
    if (stopping_ || (command == protocol::LocalCommand::path_diagnostics && !paths_supported_))
        return;
    if (command == protocol::LocalCommand::game_diagnostics && !games_supported_)
        return;
    if (command == protocol::LocalCommand::network_use && !state_.usage_supported)
        return;
    if (command == protocol::LocalCommand::network_management)
        state_.management_supported = true;
    if (command == protocol::LocalCommand::user_access &&
        protocol::decode_access_request(payload).action >= protocol::AccessAction::device_name &&
        protocol::decode_access_request(payload).action <= protocol::AccessAction::member_directory &&
        !state_.device_names_supported)
        return;
    const protocol::LocalMessage incoming{command, false, false, payload};
    if (background_request(incoming)) {
        for (auto& request : pending_) {
            if (request.command == command && background_request(request) &&
                (command!=protocol::LocalCommand::user_access ||
                 (protocol::decode_access_request(request.payload).action==protocol::decode_access_request(payload).action &&
                  protocol::decode_access_request(request.payload).network_id==protocol::decode_access_request(payload).network_id))) {
                request.payload = std::move(payload);
                request.epoch = state_.servers ? state_.servers->connection_epoch : 0;
                request.selection = selection_generation_;
                return;
            }
        }
    } else {
        state_.error.clear();
        state_.message.clear();
        if (command == protocol::LocalCommand::server_profiles)
            state_.server_error.clear();
    }
    pending_.push_back({command, false, false, std::move(payload),
                        state_.servers ? state_.servers->connection_epoch : 0, selection_generation_});
    state_.busy = true;
    wake_.notify_one();
}

NetworkSnapshot NetworkModel::snapshot() const {
    std::lock_guard lock(mutex_);
    return state_;
}

void NetworkModel::select_network(std::optional<protocol::NetworkId> id) {
    std::lock_guard lock(mutex_);
    if (selected_network_ == id)
        return;
    selected_network_ = id;
    ++selection_generation_;
    state_.peers.reset();
    state_.member_directory.reset();
    state_.invitations.reset();
    state_.management.reset();
    state_.last_management_operation.reset();
    state_.peers_updated_at = {};
    state_.directory_updated_at = {};
    state_.invitations_updated_at = {};
    state_.management_updated_at = {};
    state_.invitations_error.clear();
    state_.error.clear();
    state_.message.clear();
    std::erase_if(pending_, [](const auto &q) { return network_scoped(q) && background_request(q); });
}
void NetworkModel::mark_service_online_locked() {
    state_.service_online = true;
    state_.service_updated_at = std::chrono::steady_clock::now();
    state_.service_error.clear();
}

void NetworkModel::set_operation_result_locked(protocol::NetworkResultCode code) {
    if (code == protocol::NetworkResultCode::success ||
        code == protocol::NetworkResultCode::pending_approval) {
        state_.message = code == protocol::NetworkResultCode::pending_approval
                             ? "Join request sent. Waiting for the network owner to approve this device."
                             : "Network updated.";
        state_.error.clear();
    } else {
        state_.message.clear();
        state_.error = std::string(protocol::network_result_code_name(code));
    }
}

void NetworkModel::apply_response(const protocol::LocalMessage &request,
                                  const protocol::LocalMessage &response, std::uint64_t selection) {
    if (request.command == protocol::LocalCommand::server_profiles) {
        auto servers = protocol::decode_server_state(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        if (state_.servers && servers.connection_epoch != state_.servers->connection_epoch) {
            state_.networks.clear();
            state_.usage.reset();
            state_.usage_supported = true;
            state_.invitations.reset();
            state_.invitations_error.clear();
            state_.invitations_supported = true;
            state_.usage_error.clear();
            selected_network_.reset();
            ++selection_generation_;
            state_.peers.reset();
            state_.paths.reset();
            state_.games.reset();
            state_.management.reset();
            state_.access.reset();
            state_.device_name.clear();state_.device_name_error.clear();state_.member_directory.reset();state_.device_names_supported=true;
            state_.diagnostics.reset();
            state_.activity = {};
            state_.last_operation.reset();
            std::erase_if(pending_,
                          [](const auto& q) { return q.command != protocol::LocalCommand::server_profiles; });
            state_.routing_options.reset();
            state_.last_management_operation.reset();
            state_.peers_updated_at = {};
            state_.paths_updated_at = {};
            state_.management_updated_at = {};
            state_.management_supported = paths_supported_ = games_supported_ = true;
            state_.error.clear();
            state_.message.clear();
        }
        if (const auto action = protocol::decode_server_request(request.payload).action;
            action != protocol::ServerAction::list) {
            state_.server_error.clear();
            state_.server_action = action;
            state_.server_result_id = servers.result_profile_id;
            ++state_.server_operation_generation;
        }
        state_.servers = std::move(servers);
        ++state_.server_generation;
        mark_service_online_locked();
    } else if (request.command == protocol::LocalCommand::list) {
        auto networks = protocol::decode_network_list_result(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        if (!state_.usage)
            state_.networks = std::move(networks.networks);
        mark_service_online_locked();
    } else if (request.command == protocol::LocalCommand::network_use) {
        auto usage = protocol::decode_network_use_snapshot(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.networks.clear();
        for (const auto &e : usage.networks)
            state_.networks.push_back(e.info.network);
        state_.usage = std::move(usage);
        state_.usage_error.clear();
        state_.usage_updated_at = std::chrono::steady_clock::now();
        if (!background_request(request)) {
            state_.error.clear();
            state_.message = "Network updated.";
        }
        mark_service_online_locked();
    } else if (request.command == protocol::LocalCommand::diagnostics) {
        auto diagnostics = protocol::decode_local_diagnostics(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        if (!diagnostics.authenticated) {
            state_.peers.reset();
            state_.paths.reset();
            state_.games.reset();
            state_.management.reset();
            state_.management_supported = true;
            if (!state_.usage)
                state_.networks.clear();
        }
        if (diagnostics.authenticated && (!state_.diagnostics || !state_.diagnostics->authenticated))
            state_.device_names_supported = state_.invitations_supported = true;
        state_.diagnostics = std::move(diagnostics);
        ++state_.diagnostics_generation;
        state_.diagnostics_updated_at = std::chrono::steady_clock::now();
        mark_service_online_locked();
    } else if (request.command == protocol::LocalCommand::game_diagnostics) {
        auto games = protocol::decode_game_diagnostics(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.games = std::move(games);
        state_.games_updated_at = std::chrono::steady_clock::now();
    } else if (request.command == protocol::LocalCommand::path_diagnostics) {
        auto paths = protocol::decode_path_diagnostics(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.paths = std::move(paths);
        state_.paths_updated_at = std::chrono::steady_clock::now();
    } else if (request.command == protocol::LocalCommand::peers) {
        auto peers = protocol::decode_network_peer_state(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.peers = std::move(peers);
        state_.peers_updated_at = std::chrono::steady_clock::now();
    } else if (request.command == protocol::LocalCommand::activity) {
        auto activity = protocol::decode_local_activity(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.activity = std::move(activity);
    } else if (request.command == protocol::LocalCommand::routing_options) {
        if (response.payload.size() != 2 || response.payload[0] > std::byte{1} ||
            response.payload[1] > std::byte{1})
            throw std::runtime_error("Invalid routing option response");
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.routing_options =
            std::array{response.payload[0] == std::byte{1}, response.payload[1] == std::byte{1}};
    } else if (request.command == protocol::LocalCommand::network_management) {
        auto result = protocol::decode_management_result(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        if (result.code != protocol::NetworkResultCode::success) {
            if (background_request(request))
                state_.service_error = std::string(protocol::network_result_code_name(result.code));
            else
                state_.error = std::string(protocol::network_result_code_name(result.code));
        } else if (result.action != protocol::ManagementAction::inspect) {
            state_.error.clear();
            state_.message = "Network updated.";
        }
        if (!background_request(request)) {
            state_.last_management_operation = result;
            ++state_.management_operation_generation;
        }
        if (result.code == protocol::NetworkResultCode::success) {
            state_.management = std::move(result);
            ++state_.management_generation;
            state_.management_updated_at = std::chrono::steady_clock::now();
        }
    } else if (request.command == protocol::LocalCommand::user_access) {
        auto result = protocol::decode_access_result(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        const bool successful = result.code == protocol::NetworkResultCode::success ||
                                result.code == protocol::NetworkResultCode::pending_approval;
        if (result.action == protocol::AccessAction::invitation_list) {
            state_.invitations_error =
                successful ? std::string{} : std::string(protocol::network_result_code_name(result.code));
            state_.invitations = std::move(result);
            state_.invitations_updated_at = std::chrono::steady_clock::now();
            return;
        }
        if (result.action >= protocol::AccessAction::device_name &&
            result.action <= protocol::AccessAction::member_activity) {
            if(successful) {
                state_.device_name_error.clear();
                if (result.action == protocol::AccessAction::member_directory ||
                    result.action == protocol::AccessAction::member_activity) {
                    state_.member_directory = std::move(result);
                    state_.directory_updated_at = std::chrono::steady_clock::now();
                } else
                    state_.device_name = result.text;
                if(result.action==protocol::AccessAction::device_rename){state_.message="Device name saved.";state_.error.clear();}
            } else state_.device_name_error=std::string(protocol::network_result_code_name(result.code));
            return;
        }
        const bool creates = result.action == protocol::AccessAction::network_create_protected;
        const bool joins = result.action == protocol::AccessAction::password_join ||
                           result.action == protocol::AccessAction::invite_redeem;
        if (creates || joins) {
            state_.last_operation = protocol::NetworkOperationResult{
                creates ? protocol::NetworkOperation::create : protocol::NetworkOperation::join, result.code,
                result.network_id};
            ++state_.operation_generation;
        }
        set_operation_result_locked(result.code);
        if (successful && (creates || joins))
            pending_.push_back(
                {protocol::LocalCommand::list, false, false, protocol::encode_network_list_request()});
        if (result.action == protocol::AccessAction::account_status &&
            result.code == protocol::NetworkResultCode::not_found) {
            state_.error.clear();
            state_.message = "Accounts are optional. This device is registered with the server.";
        }
        if (result.action == protocol::AccessAction::device_revoke && successful) {
            protocol::AccessRequest refresh;
            refresh.action = protocol::AccessAction::account_status;
            pending_.push_back({protocol::LocalCommand::user_access, false, false,
                                protocol::encode_access_request(refresh)});
        }
        state_.access = std::move(result);
        ++state_.access_generation;
    } else {
        const auto result = protocol::decode_network_operation_result(response.payload);
        std::lock_guard lock(mutex_);
        if (selection != selection_generation_ && network_scoped(request))
            return;
        state_.last_operation = result;
        ++state_.operation_generation;
        const auto successful = result.code == protocol::NetworkResultCode::success ||
                                result.code == protocol::NetworkResultCode::pending_approval;
        set_operation_result_locked(result.code);
        if (successful) {
            pending_.push_back(
                {protocol::LocalCommand::list, false, false, protocol::encode_network_list_request()});
            wake_.notify_one();
        }
    }
}

void NetworkModel::record_failure(const protocol::LocalMessage &request, const std::exception &error,
                                  std::uint64_t selection) {
    std::lock_guard lock(mutex_);
    if (selection != selection_generation_ && network_scoped(request))
        return;
    if (request.command == protocol::LocalCommand::network_use) {
        state_.usage_error = error.what();
        if (unsupported_command(error) ||
            std::string_view(error.what()).find("unknown local command") != std::string_view::npos) {
            state_.usage_supported = false;
            state_.usage.reset();
        }
        if (!background_request(request))
            state_.error = error.what();
        return;
    }
    if (request.command == protocol::LocalCommand::user_access &&
        protocol::decode_access_request(request.payload).action >= protocol::AccessAction::invitation_list) {
        state_.invitations_error = error.what();
        if (std::string_view(error.what()).find("support") != std::string_view::npos)
            state_.invitations_supported = false;
        if (!background_request(request))
            state_.error = error.what();
        return;
    }
    if (request.command == protocol::LocalCommand::user_access &&
        protocol::decode_access_request(request.payload).action >= protocol::AccessAction::device_name &&
        protocol::decode_access_request(request.payload).action <= protocol::AccessAction::member_activity) {
        state_.device_name_error=error.what();const std::string_view message=error.what();
        if(message.find("support")!=message.npos || message.find("unknown access")!=message.npos)state_.device_names_supported=false;
        return;
    }
    const bool server_probe =
        request.command == protocol::LocalCommand::server_profiles &&
        protocol::decode_server_request(request.payload).action == protocol::ServerAction::list;
    if (request.command == protocol::LocalCommand::server_profiles && !server_probe) {
        state_.server_error = error.what();
        state_.server_action = protocol::decode_server_request(request.payload).action;
        state_.server_result_id.clear();
        ++state_.server_operation_generation;
    }
    if (!background_request(request)) {
        state_.error = error.what();
        state_.message.clear();
    }
    if (server_probe || request.command == protocol::LocalCommand::list ||
        request.command == protocol::LocalCommand::diagnostics)
        state_.service_error = error.what();
    if (request.command == protocol::LocalCommand::path_diagnostics) {
        state_.paths.reset();
        paths_supported_ = !unsupported_command(error);
    }
    if (request.command == protocol::LocalCommand::game_diagnostics) {
        state_.games.reset();
        games_supported_ = !unsupported_command(error);
    }
    if (request.command == protocol::LocalCommand::network_management) {
        state_.management_supported = !unsupported_command(error);
        if (!background_request(request)) {
            const auto operation = protocol::decode_management_request(request.payload);
            protocol::ManagementResult failed;
            failed.action = operation.action;
            failed.network_id = operation.network_id;
            failed.code = protocol::NetworkResultCode::internal_error;
            state_.last_management_operation = std::move(failed);
            ++state_.management_operation_generation;
        }
    }
    if (request.command == protocol::LocalCommand::peers)
        state_.peers.reset();
    if (request.command == protocol::LocalCommand::list && !state_.usage)
        state_.networks.clear();
    if (request.command == protocol::LocalCommand::diagnostics ||
        (request.command == protocol::LocalCommand::list && !state_.diagnostics)) {
        state_.service_online = false;
        state_.diagnostics.reset();
        state_.paths.reset();
        paths_supported_ = true;
        state_.games.reset();
        games_supported_ = true;
        state_.peers.reset();
        state_.activity = {};
    }
}

void NetworkModel::process() {
    for (;;) {
        protocol::LocalMessage request;
        std::uint64_t epoch = 0, selection = 0;
        {
            std::unique_lock lock(mutex_);
            wake_.wait(lock, [this] { return stopping_ || !pending_.empty(); });
            if (stopping_)
                return;
            epoch = pending_.front().epoch;
            selection = pending_.front().selection;
            if (!epoch && state_.servers)
                epoch = state_.servers->connection_epoch;
            request = std::move(pending_.front());
            pending_.pop_front();
        }

        try {
            const bool scoped = epoch && request.command != protocol::LocalCommand::server_profiles;
            auto response = transport::local_pipe_request(
                scoped ? protocol::scope_local_request(epoch, request) : request);
            if (scoped)
                response = protocol::unwrap_scoped_response(request.command, response);
            apply_response(request, response, selection);
        } catch (const std::exception& error) {
            record_failure(request, error, selection);
        }

        {
            std::lock_guard lock(mutex_);
            state_.busy = !pending_.empty();
        }
    }
}

} // namespace lanlink::ui
