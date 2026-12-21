#pragma once
#include "lanlink/core/localization.hpp"
#include "network_model.hpp"
namespace lanlink::ui {
enum class DiagnosticState { normal, error, waiting, unavailable, not_applicable };
struct DiagnosticFinding {
    std::string label, detail;
    DiagnosticState state = DiagnosticState::unavailable;
};
struct PeerDiagnosis {
    std::vector<DiagnosticFinding> findings;
    std::string report;
};
[[nodiscard]] const char *diagnostic_state_name(DiagnosticState) noexcept;
[[nodiscard]] PeerDiagnosis diagnose_peer(const NetworkSnapshot &, const protocol::NetworkId &,
                                          const auth::DeviceId &, core::UiLanguage,
                                          std::chrono::steady_clock::time_point now);
} // namespace lanlink::ui
