#pragma once
#include "network_model.hpp"
#include "update_model.hpp"
#include "management_panel.hpp"
#include "server_panel.hpp"
#include "preferences.hpp"
#include "desktop_style.hpp"
#include <imgui.h>
#include <array>
#include <chrono>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <exception>
#include <optional>
#include <string>
#include <utility>
#include <vector>

namespace lanlink::ui {
class DesktopView {
  public:
    DesktopView(std::optional<core::UiLanguage> language, bool force_management, std::string start_label,
                std::function<void()> start_service);
    void open_invitation(std::string uri);
    void set_logo(ImTextureID logo);
    template <typename Action> void attempt(Action&& action) {
        try {
            std::forward<Action>(action)();
            local_error_.clear();
        } catch (const std::exception& error) {
            local_error_ = error.what();
        }
    }

    const char* tr(const char* text) const;
    void poll_background();
    struct TrayState {
        std::string status;
        bool connect = false, disconnect = false;
    };
    [[nodiscard]] TrayState tray_state() const;
    void tray_connection(bool connect);
    [[nodiscard]] bool close_to_tray() const noexcept;
    void render();

    static std::string ipv4(std::uint32_t address);

  private:
    void begin_update_check();
    void poll_updates();
    void render_updates();
    void apply_snapshot(const NetworkSnapshot& state, std::chrono::steady_clock::time_point now);
    void render_workspace(const NetworkSnapshot& state, std::chrono::steady_clock::time_point now);
    void choose_network(std::optional<protocol::NetworkId>);
    void render_network_list(const NetworkSnapshot &, std::chrono::steady_clock::time_point);
    void render_invitations(const NetworkSnapshot &);
    void render_peer_diagnostics(const NetworkSnapshot &);
    void render_network(const NetworkSnapshot& state, const protocol::NetworkSummary* selected,
                        std::chrono::steady_clock::time_point now);
    void render_settings(const NetworkSnapshot& state);
    void render_diagnostics(const NetworkSnapshot& state);
    void render_network_dialogs(const NetworkSnapshot& state);
    UpdateModel updates_;
    bool updates_open_=false,update_started_=false,update_notice_=false;
    std::string update_error_;
    ServerPanel servers_;
    std::string preferred_server_;
    std::uint64_t server_epoch_ = 0;
    bool close_confirmation_ = false;
    std::array<char, 41> server_registration_code_{};
    ImTextureID logo_ = 0;
    std::string start_label_;
    std::function<void()> start_service_;
    lanlink::ui::NetworkModel networks_;
    lanlink::ui::ManagementPanel management_;
    bool force_management_ = false;
    lanlink::ui::Preferences preferences_;
    bool settings_open_ = false, diagnostics_open_ = false;
    std::optional<lanlink::protocol::NetworkId> selected_;
    std::array<char, 129> name_{};
    std::array<char, 2049> network_id_{};
    std::array<char, 129> create_password_{}, join_password_{};
    bool require_approval_ = true, close_create_ = false, close_join_ = false;
    std::optional<lanlink::protocol::NetworkId> selection_hint_;
    std::uint64_t operation_generation_ = 0, access_generation_ = 0;
    lanlink::protocol::NetworkId invitation_network_{};
    std::string invitation_link_, invitation_code_;
    bool invitations_open_ = false, invitations_visible_ = false;
    protocol::NetworkId invitations_target_{};
    int invitation_duration_ = 1, invitation_seconds_ = 900, invitation_uses_ = 1;
    std::optional<auth::DeviceId> revoke_invitation_;
    bool revoke_all_invitations_ = false;
    std::optional<auth::DeviceId> diagnostic_peer_;
    protocol::NetworkId diagnostic_network_{};
    std::optional<lanlink::protocol::AccessResult> account_;
    std::array<char, 129> account_name_{};
    std::array<char, 129> device_name_input_{};
    std::array<char, 41> enrollment_input_{};
    std::string enrollment_code_;
    std::array<char, 65> device_id_{};
    std::string local_error_;
    bool create_dialog_ = false;
    bool join_dialog_ = false;
    bool confirm_dialog_ = false;
    lanlink::protocol::LocalCommand confirmation_ = lanlink::protocol::LocalCommand::leave;
    std::vector<std::byte> confirmation_payload_;
    std::string confirmation_text_;
    std::chrono::steady_clock::time_point next_diagnostics_{};
    std::chrono::steady_clock::time_point last_diagnostics_time_{};
    std::uint64_t last_diagnostics_generation_ = 0;
    int game_profile_ = -1;
    std::uint64_t last_sent_bytes_ = 0;
    std::uint64_t last_received_bytes_ = 0;
    bool last_tcp_ = false;
    bool last_connected_ = false;
    std::uint32_t last_reconnects_ = 0;
    double send_rate_ = 0;
    double receive_rate_ = 0;
};
} // namespace lanlink::ui
