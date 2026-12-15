#include "desktop_view.hpp"
#include "design.hpp"
#include <chrono>
#include <ctime>
#ifdef _WIN32
#include <windows.h>
#include <shellapi.h>
#else
#include <SDL3/SDL.h>
#endif
namespace lanlink::ui {
namespace {
std::int64_t now_seconds() {
    return std::chrono::duration_cast<std::chrono::seconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}
void open_official(const std::string& url) {
    constexpr std::string_view prefix = "https://github.com/Koreapanda4444/LanLink/releases/";
    if (!url.starts_with(prefix) || url.find_first_of("\r\n\\ ") != url.npos)
        throw std::runtime_error("Untrusted update link.");
#ifdef _WIN32
    const std::wstring wide(url.begin(), url.end());
    if (reinterpret_cast<std::intptr_t>(
            ShellExecuteW(nullptr, L"open", wide.c_str(), nullptr, nullptr, SW_SHOWNORMAL)) <= 32)
        throw std::runtime_error("Cannot open the official download.");
#else
    if (!SDL_OpenURL(url.c_str()))
        throw std::runtime_error("Cannot open the official download.");
#endif
}
const char* status_text(update::Status status) {
    switch (status) {
    case update::Status::idle:
        return "Not checked yet";
    case update::Status::checking:
        return "Checking for updates...";
    case update::Status::current:
        return "You are up to date.";
    case update::Status::available:
        return "A new official version is available.";
    case update::Status::ahead:
        return "The installed build is newer than the public release.";
    case update::Status::failed:
        return "The internet or GitHub request failed.";
    case update::Status::unavailable:
        return "Release information or a platform package is unavailable.";
    }
    return "Not checked yet";
}
} // namespace
void DesktopView::begin_update_check() {
    if (!updates_.request())
        return;
    preferences_.last_update_check = now_seconds();
    try {
        save_update_preferences(preferences_);
    } catch (const std::exception& error) {
        update_error_ = error.what();
    }
}
void DesktopView::poll_updates() {
    if (!update_started_) {
        update_started_ = true;
        const auto now = now_seconds();
        if (update::automatic_due(preferences_.automatic_updates, preferences_.last_update_check, now))
            begin_update_check();
    }
    const auto result = updates_.snapshot();
    if (result.status == update::Status::available && preferences_.notified_update != result.version) {
        preferences_.notified_update = result.version;
        update_notice_ = true;
        try {
            save_update_preferences(preferences_);
        } catch (const std::exception& error) {
            update_error_ = error.what();
        }
    }
}
void DesktopView::render_updates() {
    if (updates_open_) {
        ImGui::OpenPopup(tr("Check for updates"));
        updates_open_ = false;
    }
    design::prepare_popup(460);
    bool visible = true;
    if (!ImGui::BeginPopupModal(tr("Check for updates"), &visible,
                                ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove))
        return;
    const auto result = updates_.snapshot();
    const auto& installed = updates_.installed();
    ImGui::TextUnformatted(tr("Installed version"));
    ImGui::Text("%s  /  %s %llu", installed.version.c_str(), tr("Build"),
                static_cast<unsigned long long>(installed.build));
    if (!result.version.empty()) {
        ImGui::TextUnformatted(tr("Latest official release"));
        ImGui::Text("%s  /  %s %llu", result.version.c_str(), tr("Build"),
                    static_cast<unsigned long long>(result.build));
    }
    ImGui::Separator();
    ImGui::TextWrapped("%s", tr(status_text(result.status)));
    if (!result.error.empty())
        ImGui::TextWrapped("%s", result.error.substr(0, 512).c_str());
    if (preferences_.last_update_check > 0) {
        const auto value = static_cast<std::time_t>(preferences_.last_update_check);
        std::tm tm{};
#ifdef _WIN32
        localtime_s(&tm, &value);
#else
        localtime_r(&value, &tm);
#endif
        char text[64]{};
        std::strftime(text, sizeof(text), "%Y-%m-%d %H:%M", &tm);
        ImGui::Text("%s: %s", tr("Last check"), text);
    }
    bool automatic = preferences_.automatic_updates;
    if (ImGui::Checkbox(tr("Automatically check for updates"), &automatic)) {
        preferences_.automatic_updates = automatic;
        try {
            save_update_preferences(preferences_);
        } catch (const std::exception& error) {
            update_error_ = error.what();
        }
    }
    ImGui::TextWrapped(
        "%s", tr("Automatic checks run at most once every 24 hours. Manual checks remain available."));
    ImGui::BeginDisabled(result.status == update::Status::checking);
    if (design::button(tr("Check now"), ImVec2(-1, 34), true))
        begin_update_check();
    ImGui::EndDisabled();
    if (!result.notes.empty()) {
        ImGui::SeparatorText(tr("Release notes"));
        const float height = (std::min)(design::px(210), ImGui::GetMainViewport()->WorkSize.y * .28f);
        if (ImGui::BeginChild("release-notes", ImVec2(0, height), ImGuiChildFlags_Borders)) {
            ImGui::PushTextWrapPos(0);
            ImGui::TextUnformatted(result.notes.c_str());
            if (result.notes_truncated)
                ImGui::TextWrapped("%s", tr("Open the official release for the complete notes."));
            ImGui::PopTextWrapPos();
        }
        ImGui::EndChild();
    }
    if (design::button(tr("Open official release"), ImVec2(-1, 34)))
        attempt([&] {
            open_official(result.page_url.empty()
                              ? "https://github.com/Koreapanda4444/LanLink/releases/latest"
                              : result.page_url);
        });
    ImGui::BeginDisabled(result.status == update::Status::ahead);
    if (!result.download_url.empty() && design::button(tr("Download for this platform"), ImVec2(-1, 34),
                                                       result.status == update::Status::available))
        attempt([&] { open_official(result.download_url); });
    ImGui::EndDisabled();
    ImGui::TextWrapped(
        "%s",
        tr("Download opens the official asset in your browser. Run the installer yourself; LanLink keeps the connection running."));
    if (!update_error_.empty())
        ImGui::TextWrapped("%s", update_error_.c_str());
    if (design::button(tr("Close"), ImVec2(-1, 34)))
        ImGui::CloseCurrentPopup();
    ImGui::EndPopup();
}
} // namespace lanlink::ui
