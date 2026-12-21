#include "design.hpp"
#include "desktop_view.hpp"
#include "device_display.hpp"
#include "peer_diagnostics.hpp"
namespace lanlink::ui {
void DesktopView::render_peer_diagnostics(const NetworkSnapshot &state) {
    if (!ImGui::CollapsingHeader(tr("Peer connection diagnostics"), ImGuiTreeNodeFlags_DefaultOpen))
        return;
    if (!selected_) {
        ImGui::TextWrapped("%s", tr("Select a network to diagnose one of its members."));
        return;
    }
    if (diagnostic_network_ != *selected_) {
        diagnostic_network_ = *selected_;
        diagnostic_peer_.reset();
    }
    std::vector<auth::DeviceId> devices;
    if (state.member_directory && state.member_directory->network_id == diagnostic_network_)
        for (const auto &d : state.member_directory->devices)
            if (!d.pending)
                devices.push_back(d.device_id);
    if (devices.empty() && state.peers && state.peers->network_id == diagnostic_network_) {
        devices.push_back(state.activity.device_id);
        for (const auto &p : state.peers->peers)
            devices.push_back(p.device_id);
    }
    if (!diagnostic_peer_ && !devices.empty()) {
        diagnostic_peer_ = devices.front();
        for (const auto &d : devices)
            if (d != state.activity.device_id) {
                diagnostic_peer_ = d;
                break;
            }
    }
    ImGui::TextUnformatted(tr("Selected peer"));
    ImGui::SetNextItemWidth(-1);
    const auto label = diagnostic_peer_ ? device_display_name(state, diagnostic_network_, *diagnostic_peer_)
                                        : std::string(tr("Select a device"));
    if (member_combo("##diagnostic-peer", label)) {
        for (const auto &d : devices) {
            if (clipped_member(device_display_name(state, diagnostic_network_, d),
                               ("##peer-" + hex_id(d)).c_str(), diagnostic_peer_ == d))
                diagnostic_peer_ = d;
            if (ImGui::IsItemHovered())
                device_tooltip(state, diagnostic_network_, d);
        }
        ImGui::EndCombo();
    }
    if (ImGui::Button(tr("Refresh peer diagnostics")))
        next_diagnostics_ = {};
    if (!diagnostic_peer_) {
        ImGui::TextWrapped("%s", tr("Waiting for network member information."));
        return;
    }
    const auto result = diagnose_peer(state, diagnostic_network_, *diagnostic_peer_, preferences_.language,
                                      std::chrono::steady_clock::now());
    ImGui::SameLine();
    if (ImGui::Button(tr("Copy diagnostic report")))
        ImGui::SetClipboardText(result.report.c_str());
    const auto height = (std::min)(design::px(300), ImGui::GetMainViewport()->WorkSize.y * .42f);
    if (ImGui::BeginChild("peer-findings", ImVec2(0, height), ImGuiChildFlags_Borders)) {
        for (const auto &finding : result.findings) {
            const auto color = finding.state == DiagnosticState::normal    ? design::green
                               : finding.state == DiagnosticState::error   ? ImVec4(1, .45f, .43f, 1)
                               : finding.state == DiagnosticState::waiting ? design::accent
                                                                           : design::muted;
            ImGui::TextColored(color, "%s", tr(diagnostic_state_name(finding.state)));
            ImGui::SameLine();
            ImGui::TextUnformatted(finding.label.c_str());
            ImGui::TextWrapped("%s", finding.detail.c_str());
            ImGui::Spacing();
        }
    }
    ImGui::EndChild();
}
} // namespace lanlink::ui
