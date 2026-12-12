#pragma once
#include "network_model.hpp"
#include "lanlink/core/localization.hpp"
#include "lanlink/protocol/policy_preview.hpp"
#include <array>
namespace lanlink::ui {
class ManagementPanel {
  public:
    void draw(NetworkModel& model, const NetworkSnapshot& state, const protocol::NetworkSummary& selected,
              core::UiLanguage language, bool force_open = false);

  private:
    struct View;
    void render_topology(const View& view, bool& show_local);
    void render_rules(const View& view);
    void render_members(const View& view);
    void render_gateways(const View& view, NetworkModel& model);
    void render_audit(const View& view, NetworkModel& model);
    protocol::NetworkId network_{};
    protocol::NetworkPolicy draft_, pending_;
    protocol::PolicyPreview preview_;
    protocol::PolicySubject first_, second_;
    auth::DeviceId route_gateway_{};
    std::string route_group_, error_;
    std::array<char, 33> group_{};
    std::array<char, 40> subnet_{};
    std::array<bool, 2> local_options_{};
    bool dirty_ = false, local_dirty_ = false, open_ = false, forced_ = false, awaiting_ = false;
    std::uint64_t generation_ = 0, operation_generation_ = 0;
    std::chrono::steady_clock::time_point refresh_{};
};
} // namespace lanlink::ui
