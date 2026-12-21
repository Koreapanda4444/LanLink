#pragma once

#include "lanlink/protocol/local_control.hpp"
#include "lanlink/protocol/network_management.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/network_usage.hpp"
#include "lanlink/protocol/path_diagnostics.hpp"
#include "lanlink/protocol/server_profiles.hpp"
#include "lanlink/protocol/user_access.hpp"

#include <condition_variable>
#include <exception>
#include <chrono>
#include <cstddef>
#include <deque>
#include <mutex>
#include <optional>
#include <string>
#include <thread>
#include <vector>

namespace lanlink::ui {

struct NetworkSnapshot {
    std::optional<protocol::ServerState> servers;
    std::uint64_t server_generation = 0;
    std::string server_error, server_result_id;
    protocol::ServerAction server_action = protocol::ServerAction::list;
    std::uint64_t server_operation_generation = 0;
    std::vector<protocol::NetworkSummary> networks;
    std::string message;
    std::string error;
    std::string service_error;
    std::string device_name, device_name_error;
    std::optional<protocol::AccessResult> member_directory;
    bool device_names_supported = true;
    std::optional<protocol::NetworkUseSnapshot> usage;
    bool usage_supported = true, invitations_supported = true;
    std::optional<protocol::AccessResult> invitations;
    std::string usage_error, invitations_error;
    std::chrono::steady_clock::time_point usage_updated_at{}, invitations_updated_at{},
        directory_updated_at{}, diagnostics_updated_at{}, games_updated_at{}, service_updated_at{};
    bool service_online = false;
    bool busy = false;
    std::optional<protocol::LocalDiagnostics> diagnostics;
    std::uint64_t diagnostics_generation = 0;
    std::optional<protocol::NetworkPeerState> peers;
    std::optional<protocol::PathDiagnostics> paths;
    std::optional<protocol::GameDiagnostics> games;
    protocol::LocalActivity activity;
    std::optional<protocol::ManagementResult> management;
    std::optional<protocol::ManagementResult> last_management_operation;
    std::uint64_t management_operation_generation = 0;
    std::uint64_t management_generation = 0;
    std::chrono::steady_clock::time_point management_updated_at{};
    bool management_supported = true;
    std::optional<std::array<bool, 2>> routing_options;
    std::optional<protocol::AccessResult> access;
    std::uint64_t access_generation = 0;
    std::optional<protocol::NetworkOperationResult> last_operation;
    std::uint64_t operation_generation = 0;
    std::chrono::steady_clock::time_point peers_updated_at{}, paths_updated_at{};
};

class NetworkModel {
  public:
    NetworkModel();
    ~NetworkModel();

    NetworkModel(const NetworkModel&) = delete;
    NetworkModel& operator=(const NetworkModel&) = delete;

    void submit(protocol::LocalCommand command, std::vector<std::byte> payload = {});
    [[nodiscard]] NetworkSnapshot snapshot() const;
    void select_network(std::optional<protocol::NetworkId>);

  private:
    void process();
    void apply_response(const protocol::LocalMessage &request, const protocol::LocalMessage &response,
                        std::uint64_t selection);
    void record_failure(const protocol::LocalMessage &request, const std::exception &error,
                        std::uint64_t selection);
    void mark_service_online_locked();
    void set_operation_result_locked(protocol::NetworkResultCode code);

    mutable std::mutex mutex_;
    std::condition_variable wake_;
    struct Pending : protocol::LocalMessage {
        std::uint64_t epoch = 0, selection = 0;
        Pending(protocol::LocalCommand c, bool response, bool error, std::vector<std::byte> p,
                std::uint64_t e = 0, std::uint64_t s = 0)
            : protocol::LocalMessage{c, response, error, std::move(p)}, epoch(e), selection(s) {}
    };
    std::deque<Pending> pending_;
    std::optional<protocol::NetworkId> selected_network_;
    std::uint64_t selection_generation_ = 0;
    NetworkSnapshot state_;
    bool paths_supported_ = true;
    bool games_supported_ = true;
    bool stopping_ = false;
    std::thread worker_;
};

} // namespace lanlink::ui
