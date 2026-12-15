#include "desktop_view.hpp"
#include "design.hpp"
#include "lanlink/protocol/game_profiles.hpp"
#include "lanlink/protocol/network_workflow.hpp"
#include "lanlink/protocol/network_overview.hpp"
#include <algorithm>
#include <cstdio>
#include <string_view>

namespace lanlink::ui {

DesktopView::DesktopView(std::optional<core::UiLanguage> language, bool force_management,
                         std::string start_label, std::function<void()> start_service)
    : start_label_(std::move(start_label)), start_service_(std::move(start_service)) {
    force_management_ = force_management;
    preferences_ = load_preferences();
    if (language)
        preferences_.language = *language;
    poll_updates();
}

void DesktopView::open_invitation(std::string uri) {
    servers_.invitation(std::move(uri));
}

void DesktopView::set_logo(ImTextureID logo) {
    logo_ = logo;
}

void DesktopView::render() {
    poll_updates();
    poll_background();
    const auto now = std::chrono::steady_clock::now();
    const auto state = networks_.snapshot();
    apply_snapshot(state, now);
    const auto* viewport = ImGui::GetMainViewport();
    ImGui::SetNextWindowPos(viewport->WorkPos);
    ImGui::SetNextWindowSize(viewport->WorkSize);
    constexpr auto flags = ImGuiWindowFlags_NoTitleBar | ImGuiWindowFlags_NoResize | ImGuiWindowFlags_NoMove |
                           ImGuiWindowFlags_NoCollapse | ImGuiWindowFlags_MenuBar;
    ImGui::PushStyleVar(ImGuiStyleVar_WindowRounding, 0);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowBorderSize, 0);
    ImGui::Begin("LanLink", nullptr, flags);
    ImGui::PopStyleVar(2);
    render_workspace(state, now);
    servers_.draw(networks_, state, preferences_.language);
    render_settings(state);
    render_diagnostics(state);
    render_network_dialogs(state);
    render_updates();
    ImGui::End();
}

void DesktopView::render_workspace(const NetworkSnapshot& state, std::chrono::steady_clock::time_point now) {
    const bool connected = state.service_online && state.diagnostics && state.diagnostics->authenticated;
    const bool connection_error =
        state.diagnostics &&
        (state.diagnostics->configuration == protocol::ClientConfigurationState::invalid_credentials ||
         state.diagnostics->configuration == protocol::ClientConfigurationState::profile_error ||
         !state.diagnostics->last_error.empty());
    if (ImGui::BeginMenuBar()) {
        if (ImGui::BeginMenu(tr("Network"))) {
            if (ImGui::MenuItem(tr("Create network"), nullptr, false, connected && !state.busy))
                create_dialog_ = true;
            if (ImGui::MenuItem(tr("Join network"), nullptr, false, connected && !state.busy))
                join_dialog_ = true;
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu(tr("Server"))) {
            if (ImGui::MenuItem(tr("Add server")))
                servers_.add_server();
            if (ImGui::MenuItem(tr("Use invitation")))
                servers_.paste_invitation();
            ImGui::Separator();
            if (ImGui::MenuItem(tr("Servers")))
                servers_.open_manager();
            ImGui::EndMenu();
        }
        if (ImGui::BeginMenu(tr("Tools"))) {
            if(ImGui::MenuItem(tr("Check for updates"))){updates_open_=true;begin_update_check();}
            if (ImGui::MenuItem(tr("Settings")))
                settings_open_ = true;
            if (ImGui::MenuItem(tr("Diagnostics")))
                diagnostics_open_ = true;
            ImGui::EndMenu();
        }
        ImGui::EndMenuBar();
    }
    if(update_notice_) {
        if(ImGui::SmallButton(tr("Update available"))){updates_open_=true;update_notice_=false;}
        ImGui::SameLine();if(ImGui::SmallButton(tr("Dismiss")))update_notice_=false;
    }
    const protocol::ServerProfile* active = nullptr;
    if (state.servers) {
        if (!state.servers->selected_id.empty())
            preferred_server_ = state.servers->selected_id;
        for (const auto& p : state.servers->profiles)
            if (p.id == preferred_server_)
                active = &p;
        if (!active && !state.servers->profiles.empty())
            active = &state.servers->profiles.front();
    }
    const bool connection_requested = state.servers && !state.servers->selected_id.empty();
    const auto top = ImGui::GetCursorScreenPos();
    const auto strip_width = ImGui::GetContentRegionAvail().x;
    ImGui::GetWindowDrawList()->AddRectFilled(top, ImVec2(top.x + strip_width, top.y + design::px(106)),
                                              ImGui::GetColorU32(design::raised), design::px(3));
    ImGui::SetCursorScreenPos(ImVec2(top.x + design::px(12), top.y + design::px(12)));
    if (logo_)
        ImGui::Image(logo_, design::size(36, 36));
    else
        ImGui::Dummy(design::size(36, 36));
    ImGui::SameLine(0, design::px(10));
    ImGui::BeginGroup();
    design::emphasis("LanLink");
    design::status(connected               ? tr("Connected")
                   : connection_error      ? tr("Connection error")
                   : !state.service_online ? tr("Service unavailable")
                   : connection_requested  ? tr("Connecting")
                                           : tr("Disconnected"),
                   connected, connection_error);
    ImGui::EndGroup();
    if (!state.service_online) {
        ImGui::SameLine();
        if (ImGui::SmallButton(tr("Retry")))
            attempt([&] {
                start_service_();
                next_diagnostics_ = {};
            });
    }
    ImGui::SetCursorScreenPos(ImVec2(top.x + design::px(12), top.y + design::px(62)));
    ImGui::SetNextItemWidth(strip_width - design::px(112));
    if (ImGui::BeginCombo("##active-server", active ? active->name.c_str() : tr("Select server"))) {
        if (state.servers)
            for (const auto& p : state.servers->profiles) {
                ImGui::PushID(p.id.c_str());
                ImGui::BeginDisabled(state.busy);
                if (ImGui::Selectable(p.name.c_str(), active == &p)) {
                    preferred_server_ = p.id;
                    if (!p.has_credential)
                        servers_.edit_server(p);
                    else
                        attempt([&] {
                            protocol::ServerRequest request;
                            request.action = protocol::ServerAction::connect;
                            request.profile.id = p.id;
                            networks_.submit(protocol::LocalCommand::server_profiles,
                                             protocol::encode_server_request(request));
                        });
                }
                ImGui::EndDisabled();
                ImGui::PopID();
            }
        ImGui::Separator();
        if (ImGui::Selectable(tr("Add server")))
            servers_.add_server();
        if (ImGui::Selectable(tr("Use invitation")))
            servers_.paste_invitation();
        ImGui::EndCombo();
    }
    if (active && ImGui::IsItemHovered())
        ImGui::SetTooltip("%s\n%s:%u", active->name.c_str(), active->host.c_str(), active->port);
    ImGui::SameLine();
    ImGui::BeginDisabled(state.busy || !active);
    if (design::button(tr(connection_requested ? "Disconnect" : "Connect"), ImVec2(80, 0),
                       !connection_requested))
        attempt([&] {
            if (!connection_requested && active && !active->has_credential) {
                servers_.edit_server(*active);
                return;
            }
            protocol::ServerRequest request;
            request.action =
                connection_requested ? protocol::ServerAction::disconnect : protocol::ServerAction::connect;
            if (active)
                request.profile.id = active->id;
            networks_.submit(protocol::LocalCommand::server_profiles,
                             protocol::encode_server_request(request));
        });
    ImGui::EndDisabled();
    ImGui::SetCursorScreenPos(ImVec2(top.x, top.y + design::px(120)));

    const auto selected =
        std::find_if(state.networks.begin(), state.networks.end(),
                     [&](const auto& network) { return selected_ && network.network_id == *selected_; });
    ImGui::AlignTextToFramePadding();
    design::emphasis(tr("Network"));
    if (!state.networks.empty()) {
        ImGui::SameLine();
        ImGui::SetNextItemWidth(-1);
        if (ImGui::BeginCombo("##networks", selected != state.networks.end() ? selected->name.c_str()
                                                                             : tr("Your networks"))) {
            for (const auto& network : state.networks)
                if (ImGui::Selectable(network.name.c_str(), selected_ == network.network_id)) {
                    selected_ = network.network_id;
                    attempt([&] {
                        networks_.submit(protocol::LocalCommand::peers,
                                         protocol::encode_network_selection_request({network.network_id}));
                    });
                }
            ImGui::EndCombo();
        }
    }
    if (ImGui::BeginChild("workspace", ImVec2(0, -ImGui::GetFrameHeightWithSpacing()),
                          ImGuiChildFlags_Borders)) {
        if (state.servers && !state.servers->store_error.empty()) {
            ImGui::TextWrapped(
                "%s",
                tr("Server profiles could not be read. The service is running; recover the profile index before connecting."));
            if (design::button(tr("Profile recovery")))
                servers_.open_recovery();
        } else if (selected == state.networks.end()) {
            ImGui::TextDisabled("%s", !state.service_online ? tr("Service unavailable")
                                      : !connected          ? tr("No server connected")
                                                            : tr("No networks yet"));
            if (state.service_online && !connected) {
                if (design::button(tr("Add server"), ImVec2(0, 32), true))
                    servers_.add_server();
                ImGui::SameLine();
                if (design::button(tr("Use invitation"), ImVec2(0, 32)))
                    servers_.paste_invitation();
            } else if (connected) {
                ImGui::BeginDisabled(state.busy);
                if (design::button(tr("Create network"), ImVec2(0, 32), true))
                    create_dialog_ = true;
                ImGui::SameLine();
                if (design::button(tr("Join network"), ImVec2(0, 32)))
                    join_dialog_ = true;
                ImGui::EndDisabled();
            }

        } else {
            render_network(state, &*selected, now);
        }
    }
    ImGui::EndChild();
    const char* notice = !local_error_.empty()                             ? tr(local_error_.c_str())
                         : !state.server_error.empty()                     ? tr(state.server_error.c_str())
                         : !state.error.empty()                            ? tr(state.error.c_str())
                         : !state.service_error.empty()                    ? tr(state.service_error.c_str())
                         : state.busy                                      ? tr("Updating...")
                         : !state.message.empty()                          ? tr(state.message.c_str())
                         : state.servers && !state.servers->notice.empty() ? tr(state.servers->notice.c_str())
                                                                           : "";
    if (*notice) {
        const auto p = ImGui::GetCursorScreenPos();
        const float width = ImGui::GetContentRegionAvail().x;
        const ImVec4 clip(p.x, p.y, p.x + width, p.y + ImGui::GetTextLineHeight());
        ImGui::GetWindowDrawList()->AddText(ImGui::GetFont(), ImGui::GetFontSize(), p,
                                            ImGui::GetColorU32(design::muted), notice, nullptr, 0, &clip);
        ImGui::Dummy(ImVec2(width, ImGui::GetTextLineHeight()));
        if (ImGui::IsItemHovered())
            ImGui::SetTooltip("%s", notice);
    }
}

} // namespace lanlink::ui
