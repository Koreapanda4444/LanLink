#include "management_panel.hpp"
#include "design.hpp"
#include "format.hpp"
#include "device_display.hpp"
#include <imgui.h>
#include <algorithm>
#include <ctime>
#include <cstdio>
namespace lanlink::ui {
namespace {
using namespace protocol;
std::string timestamp(std::uint64_t value) {
    const auto seconds = static_cast<std::time_t>(value / 1000);
    std::tm tm{};
#ifdef _WIN32
    gmtime_s(&tm, &seconds);
#else
    gmtime_r(&seconds, &tm);
#endif
    char text[32]{};
    std::strftime(text, sizeof(text), "%m-%d %H:%M:%S", &tm);
    return text;
}
} // namespace
struct ManagementPanel::View {
    const NetworkSnapshot& state;
    const NetworkSummary& selected;
    const NetworkPolicy& draft;
    core::UiLanguage language;
    const auth::DeviceId& own;
    const NetworkPeerState* peers;
    const std::vector<auth::DeviceId>& devices;
    const ManagementResult* current;
    bool connected, owner, manager;
    const char* tr(const char* text) const {
        return core::localized_text(language, text).data();
    }
    std::string device_label(const auth::DeviceId& device) const {
        auto label=device_display_name(state,selected.network_id,device);
        if(device==own)label+=" ("+std::string(tr("This device"))+")";
        std::uint32_t address=0;
        if(const auto* entry=member_display(state,selected.network_id,device))address=entry->ipv4_address;
        if(!address && peers){if(device==own)address=peers->own_address;else for(const auto& peer:peers->peers)if(peer.device_id==device)address=peer.ipv4_address;}
        if(address)label+=" / "+format_ipv4(address);
        return label+" / "+hex_id(device).substr(0,10);
    }
    std::string subject_label(const PolicySubject& subject) const {
        return subject.device != auth::DeviceId{} ? device_label(subject.device)
               : subject.group.empty()            ? std::string(tr("All members"))
                                                  : subject.group;
    }
    void subject_combo(const char* id, PolicySubject& subject) const {
        if (member_combo(id, subject_label(subject))) {
            if (ImGui::Selectable(tr("All members"), subject == PolicySubject{}))
                subject = {};
            for (const auto& group : std::vector<std::string>{"members"})
                if (ImGui::Selectable(group.c_str(), subject.group == group))
                    subject = {{}, group};
            for (const auto& group : draft.groups)
                if (ImGui::Selectable(group.c_str(), subject.group == group))
                    subject = {{}, group};
            for (const auto& device : devices) {
                ImGui::PushID(hex_id(device).c_str());
                if(clipped_member(device_label(device),"##subject-device",subject.device==device))subject={device,{}};
                if(ImGui::IsItemHovered())device_tooltip(state,selected.network_id,device);
                ImGui::PopID();
            }
            ImGui::EndCombo();
        }
    }
    bool group_combo(const char* id, std::string& value, bool any) const {
        bool changed = false;
        if (ImGui::BeginCombo(id, value.empty() ? tr("All permitted groups") : value.c_str())) {
            if (any && ImGui::Selectable(tr("All permitted groups"), value.empty())) {
                value.clear();
                changed = true;
            }
            for (const auto& group : std::vector<std::string>{"members"})
                if (ImGui::Selectable(group.c_str(), value == group)) {
                    value = group;
                    changed = true;
                }
            for (const auto& group : draft.groups)
                if (ImGui::Selectable(group.c_str(), value == group)) {
                    value = group;
                    changed = true;
                }
            ImGui::EndCombo();
        }
        return changed;
    }
};

void ManagementPanel::render_topology(const View& view, bool& show_local) {
    if (ImGui::BeginTabItem(view.tr("Topology"))) {
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "Managed networks use default deny. A matching allow is required; every matching deny takes priority."));
        ImGui::BeginDisabled(!view.manager || !view.current);
        bool managed = draft_.managed;
        ImGui::BeginDisabled(!view.owner);
        if (ImGui::Checkbox(view.tr("Enable managed policy"), &managed)) {
            const auto revision = draft_.revision;
            draft_ = {};
            draft_.revision = revision;
            draft_.managed = managed;
            dirty_ = true;
        }
        ImGui::EndDisabled();
        ImGui::BeginDisabled(!draft_.managed);
        const char* topology =
            draft_.topology == NetworkTopology::mesh ? view.tr("Mesh") : view.tr("Hub and spoke");
        if (ImGui::BeginCombo(view.tr("Topology"), topology)) {
            for (const auto choice : {NetworkTopology::mesh, NetworkTopology::hub_spoke})
                if (ImGui::Selectable(choice == NetworkTopology::mesh ? view.tr("Mesh")
                                                                      : view.tr("Hub and spoke"),
                                      draft_.topology == choice)) {
                    draft_.topology = choice;
                    if (choice == NetworkTopology::mesh)
                        draft_.hubs.clear();
                    dirty_ = true;
                }
            ImGui::EndCombo();
        }
        if (draft_.topology == NetworkTopology::hub_spoke) {
            ImGui::TextWrapped(
                "%s",
                view.tr(
                    "Select hubs. Two spokes cannot communicate, even with an allow rule or an offline hub."));
            for (const auto& d : view.devices) {
                bool hub = std::find(draft_.hubs.begin(), draft_.hubs.end(), d) != draft_.hubs.end();
                if (member_checkbox(view.device_label(d), ("##hub-" + hex_id(d)).c_str(), &hub)) {
                    if (hub)
                        draft_.hubs.push_back(d);
                    else
                        std::erase(draft_.hubs, d);
                    dirty_ = true;
                }
                if (ImGui::IsItemHovered())
                    device_tooltip(view.state, view.selected.network_id, d);
            }
        }
        ImGui::EndDisabled();
        ImGui::EndDisabled();
        ImGui::SeparatorText(view.tr("This device"));
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "Local routing is optional and applies to approved networks on this device until the service restarts."));
        ImGui::BeginDisabled(!view.connected || !view.state.routing_options);
        if (ImGui::Checkbox(view.tr("Accept approved private subnet routes"), &local_options_[0]))
            local_dirty_ = true;
#ifndef _WIN32
        local_options_[1] = false;
        ImGui::BeginDisabled();
#endif
        if (ImGui::Checkbox(view.tr("Forward approved gateway traffic"), &local_options_[1]))
            local_dirty_ = true;
#ifndef _WIN32
        ImGui::EndDisabled();
        ImGui::TextDisabled("%s", view.tr("Gateway forwarding is available on Windows."));
#endif
        ImGui::BeginDisabled(!local_dirty_ || view.state.busy);
        if (ImGui::Button(view.tr("Review local routing")))
            show_local = true;
        ImGui::EndDisabled();
        ImGui::EndDisabled();
        ImGui::EndTabItem();
    }
}

void ManagementPanel::render_rules(const View& view) {
    if (ImGui::BeginTabItem(view.tr("Access rules"))) {
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "Rules permit or deny device pairs and groups in both directions. Hub restrictions also apply."));
        ImGui::BeginDisabled(!view.manager || !draft_.managed);
        for (std::size_t i = 0; i < draft_.rules.size(); ++i) {
            auto& rule = draft_.rules[i];
            ImGui::PushID(static_cast<int>(i));
            bool allow = rule.allow;
            if (ImGui::Checkbox(view.tr("Allow"), &allow)) {
                rule.allow = allow;
                dirty_ = true;
            }
            ImGui::SameLine();
            ImGui::TextWrapped("%s / %s", view.subject_label(rule.first).c_str(),
                               view.subject_label(rule.second).c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton(view.tr("Remove rule"))) {
                draft_.rules.erase(draft_.rules.begin() + static_cast<std::ptrdiff_t>(i));
                dirty_ = true;
                ImGui::PopID();
                break;
            }
            ImGui::PopID();
        }
        ImGui::SetNextItemWidth(-1);
        view.subject_combo("##first-subject", first_);
        ImGui::SetNextItemWidth(-1);
        view.subject_combo("##second-subject", second_);
        ImGui::BeginDisabled(draft_.rules.size() >= 64);
        if (ImGui::Button(view.tr("Add allow rule"))) {
            draft_.rules.push_back({first_, second_, true});
            dirty_ = true;
        }
        ImGui::SameLine();
        if (ImGui::Button(view.tr("Add deny rule"))) {
            draft_.rules.push_back({first_, second_, false});
            dirty_ = true;
        }
        ImGui::EndDisabled();
        ImGui::EndDisabled();
        ImGui::EndTabItem();
    }
}

void ManagementPanel::render_members(const View& view) {
    if (ImGui::BeginTabItem(view.tr("Groups and roles"))) {
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "Only the owner assigns roles. Restricted members cannot use gateways or discovery fanout; their restriction survives rejoining."));
        ImGui::BeginDisabled(!view.manager || !draft_.managed);
        for (std::size_t i = 0; i < draft_.groups.size(); ++i) {
            const auto group = draft_.groups[i];
            bool used = false;
            for (const auto& m : draft_.members)
                used |= m.group == group;
            for (const auto& r : draft_.rules)
                used |= r.first.group == group || r.second.group == group;
            for (const auto& r : draft_.routes)
                used |= r.group == group;
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextUnformatted(group.c_str());
            ImGui::SameLine();
            ImGui::BeginDisabled(used);
            if (ImGui::SmallButton(view.tr("Remove group"))) {
                draft_.groups.erase(draft_.groups.begin() + static_cast<std::ptrdiff_t>(i));
                dirty_ = true;
                ImGui::EndDisabled();
                ImGui::PopID();
                break;
            }
            ImGui::EndDisabled();
            ImGui::PopID();
        }
        ImGui::InputTextWithHint("##group-name", view.tr("Group name (letters, numbers, _ or -)"),
                                 group_.data(), group_.size());
        ImGui::SameLine();
        ImGui::BeginDisabled(draft_.groups.size() >= 16 || !group_[0]);
        if (ImGui::Button(view.tr("Add group"))) {
            draft_.groups.emplace_back(group_.data());
            dirty_ = true;
            group_.fill(0);
        }
        ImGui::EndDisabled();
        auto listed = view.devices;
        for (const auto& m : draft_.members)
            if (std::find(listed.begin(), listed.end(), m.device) == listed.end())
                listed.push_back(m.device);
        for (const auto& d : listed) {
            ImGui::PushID(hex_id(d).c_str());
            ImGui::Separator();
            ImGui::TextUnformatted(view.device_label(d).c_str());
            if(ImGui::IsItemHovered())device_tooltip(view.state,view.selected.network_id,d);
            auto role = policy_role(draft_, d);
            std::string group(policy_group(draft_, d));
            bool changed = false;
            ImGui::BeginDisabled(!view.owner || d == view.selected.owner_device_id);
            const auto role_name = [&](AccessRole r) {
                return r == AccessRole::administrator ? view.tr("Administrator")
                       : r == AccessRole::restricted  ? view.tr("Restricted member")
                                                      : view.tr("Member");
            };
            ImGui::TextUnformatted(view.tr("Role"));
            ImGui::SetNextItemWidth(-1);
            if (ImGui::BeginCombo("##member-role",
                                  d == view.selected.owner_device_id ? view.tr("Owner") : role_name(role))) {
                for (const auto r : {AccessRole::member, AccessRole::administrator, AccessRole::restricted})
                    if (ImGui::Selectable(role_name(r), role == r)) {
                        role = r;
                        changed = true;
                    }
                ImGui::EndCombo();
            }
            ImGui::EndDisabled();
            ImGui::TextUnformatted(view.tr("Group"));
            ImGui::SetNextItemWidth(-1);
            changed |= view.group_combo("##member-group", group, false);
            if (changed) {
                auto found = std::find_if(draft_.members.begin(), draft_.members.end(),
                                          [&](const auto& m) { return m.device == d; });
                if (found == draft_.members.end())
                    draft_.members.push_back({d, role, group});
                else {
                    found->role = role;
                    found->group = group;
                }
                dirty_ = true;
            }
            if (view.owner && std::any_of(draft_.members.begin(), draft_.members.end(),
                                          [&](const auto& m) { return m.device == d; })) {
                ImGui::SameLine();
                if (ImGui::SmallButton(view.tr("Clear assignment"))) {
                    std::erase_if(draft_.members, [&](const auto& m) { return m.device == d; });
                    dirty_ = true;
                }
            }
            ImGui::PopID();
        }
        ImGui::EndDisabled();
        ImGui::EndTabItem();
    }
}

void ManagementPanel::render_gateways(const View& view, NetworkModel& model) {
    if (ImGui::BeginTabItem(view.tr("Gateways and routes"))) {
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "A device requests gateway status before an administrator approves it. Approval alone does not enable routing."));
        ImGui::BeginDisabled(!view.connected || view.state.busy || !view.current ||
                             !view.current->policy.managed ||
                             policy_role(view.current->policy, view.own) == AccessRole::restricted);
        if (ImGui::Button(view.tr("Request gateway for this device"))) {
            ManagementRequest q;
            q.network_id = network_;
            q.action = ManagementAction::request_gateway;
            q.policy.revision = view.current->policy.revision;
            model.submit(LocalCommand::network_management, encode_management_request(q));
        }
        ImGui::EndDisabled();
        ImGui::BeginDisabled(!view.manager || !draft_.managed);
        for (std::size_t i = 0; i < draft_.gateways.size(); ++i) {
            auto& g = draft_.gateways[i];
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextUnformatted(view.device_label(g.device).c_str());
            if (ImGui::IsItemHovered())
                device_tooltip(view.state, view.selected.network_id, g.device);
            ImGui::SameLine();
            bool approved = g.approved;
            if (ImGui::Checkbox(view.tr("Approved"), &approved)) {
                g.approved = approved;
                if (!approved)
                    std::erase_if(draft_.routes, [&](const auto& r) { return r.gateway == g.device; });
                dirty_ = true;
            }
            ImGui::SameLine();
            if (ImGui::SmallButton(view.tr("Revoke gateway"))) {
                const auto device = g.device;
                std::erase_if(draft_.routes, [&](const auto& r) { return r.gateway == device; });
                draft_.gateways.erase(draft_.gateways.begin() + static_cast<std::ptrdiff_t>(i));
                dirty_ = true;
                ImGui::PopID();
                break;
            }
            ImGui::PopID();
        }
        ImGui::SeparatorText(view.tr("Routed private subnets"));
        for (std::size_t i = 0; i < draft_.routes.size(); ++i) {
            const auto route = draft_.routes[i];
            ImGui::PushID(static_cast<int>(i));
            ImGui::TextWrapped("%s/%u / %s / %s", format_ipv4(route.address).c_str(),
                               static_cast<unsigned>(route.prefix), view.device_label(route.gateway).c_str(),
                               route.group.empty() ? view.tr("All permitted groups") : route.group.c_str());
            ImGui::SameLine();
            if (ImGui::SmallButton(view.tr("Remove route"))) {
                draft_.routes.erase(draft_.routes.begin() + static_cast<std::ptrdiff_t>(i));
                dirty_ = true;
                ImGui::PopID();
                break;
            }
            ImGui::PopID();
        }
        ImGui::SetNextItemWidth(-1);
        if (member_combo(view.tr("Gateway"), route_gateway_ == auth::DeviceId{}
                                                      ? view.tr("Select approved gateway")
                                                      : view.device_label(route_gateway_).c_str())) {
            for (const auto& g : draft_.gateways)
                if (g.approved &&
                    clipped_member(view.device_label(g.device), ("##gateway-" + hex_id(g.device)).c_str(),
                                   route_gateway_ == g.device))
                    route_gateway_ = g.device;
            ImGui::EndCombo();
        }
        ImGui::InputTextWithHint("##private-cidr", "192.168.50.0/24", subnet_.data(), subnet_.size());
        ImGui::SetNextItemWidth(-1);
        view.group_combo(view.tr("Allowed group"), route_group_, true);
        ImGui::BeginDisabled(draft_.routes.size() >= 32 || !subnet_[0] || route_gateway_ == auth::DeviceId{});
        if (ImGui::Button(view.tr("Add private subnet"))) {
            try {
                const auto [address, prefix] = parse_private_cidr(subnet_.data());
                draft_.routes.push_back({route_gateway_, address, prefix, route_group_});
                dirty_ = true;
                error_.clear();
            } catch (const std::exception& e) {
                error_ = e.what();
            }
        }
        ImGui::EndDisabled();
        ImGui::EndDisabled();
        ImGui::TextWrapped(
            "%s",
            view.tr(
                "Only private subnets are supported. LAN return routes and forwarding must be configured locally. Internet default routes and DNS are unchanged."));
        ImGui::EndTabItem();
    }
}

void ManagementPanel::render_audit(const View& view, NetworkModel& model) {
    if (ImGui::BeginTabItem(view.tr("Audit and approvals"))) {
        if (view.manager && view.current) {
            for (const auto& d : view.current->pending_requests) {
                ImGui::PushID(hex_id(d).c_str());
                ImGui::TextUnformatted(view.device_label(d).c_str());
            if(ImGui::IsItemHovered())device_tooltip(view.state,view.selected.network_id,d);
                ImGui::SameLine();
                ImGui::BeginDisabled(!view.connected || view.state.busy);
                if (ImGui::SmallButton(view.tr("Approve")))
                    model.submit(LocalCommand::approve, encode_network_member_request({network_, d}));
                ImGui::EndDisabled();
                ImGui::PopID();
            }
            if (view.current->audit_write_failures)
                ImGui::TextWrapped(view.tr("Audit write failures in this relay session: %llu"),
                                   static_cast<unsigned long long>(view.current->audit_write_failures));
            ImGui::TextWrapped(
                "%s",
                view.tr(
                    "Recent history: up to 64 events. The relay retains at most 256 per network for 30 days. No secrets or packet contents are recorded."));
            if (ImGui::BeginTable("audit-events", 3, ImGuiTableFlags_BordersInnerH | ImGuiTableFlags_RowBg)) {
                ImGui::TableSetupColumn(view.tr("Time (UTC)"), ImGuiTableColumnFlags_WidthFixed, 125);
                ImGui::TableSetupColumn(view.tr("Action"));
                ImGui::TableSetupColumn(view.tr("Result"), ImGuiTableColumnFlags_WidthFixed, 130);
                ImGui::TableHeadersRow();
                for (const auto& event : view.current->audit_events) {
                    ImGui::TableNextRow();
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(timestamp(event.timestamp_ms).c_str());
                    ImGui::TableNextColumn();
                    ImGui::TextWrapped("%s", view.tr(audit_kind_name(event.kind).data()));
                    if (ImGui::IsItemHovered())
                        device_tooltip(view.state,view.selected.network_id,event.actor);
                    ImGui::TableNextColumn();
                    ImGui::TextUnformatted(view.tr(network_result_code_name(event.result).data()));
                }
                ImGui::EndTable();
            }
        } else
            ImGui::TextWrapped(
                "%s", view.tr("Audit history and join approvals are available to network administrators."));
        ImGui::EndTabItem();
    }
}

void ManagementPanel::draw(NetworkModel& model, const NetworkSnapshot& state,
                           const protocol::NetworkSummary& selected, core::UiLanguage language,
                           bool force_open) {
    using namespace protocol;
    const auto tr = [&](const char* s) { return core::localized_text(language, s).data(); };
    const auto now = std::chrono::steady_clock::now();
    const auto own = state.activity.device_id;
    const bool connected = state.diagnostics && state.diagnostics->authenticated;
    if (force_open && !forced_) {
        open_ = true;
        forced_ = true;
    }
    if (ImGui::Button(tr("Network management")))
        open_ = true;
    if (open_) {
        ImGui::OpenPopup("Network management###management");
        open_ = false;
        refresh_ = {};
    }
    design::prepare_popup(820);
    const auto size = ImGui::GetMainViewport()->WorkSize;
    ImGui::SetNextWindowSize(ImVec2((std::min)(design::px(820), size.x - design::px(40)),
                                    (std::min)(design::px(650), size.y - design::px(60))),
                             ImGuiCond_FirstUseEver);
    const auto title = std::string(tr("Network management")) + "###management";
    if (!ImGui::BeginPopupModal(title.c_str(), nullptr, ImGuiWindowFlags_NoSavedSettings))
        return;
    if (network_ != selected.network_id) {
        network_ = selected.network_id;
        draft_ = {};
        dirty_ = false;
        awaiting_ = false;
        generation_ = 0;
        operation_generation_ = state.management_operation_generation;
        refresh_ = {};
        route_gateway_ = {};
        error_.clear();
    }
    if (operation_generation_ != state.management_operation_generation) {
        operation_generation_ = state.management_operation_generation;
        const auto& result = state.last_management_operation;
        if (awaiting_ && result && result->network_id == network_) {
            awaiting_ = false;
            if (result->code == NetworkResultCode::success) {
                draft_ = result->policy;
                dirty_ = false;
                error_.clear();
            } else {
                error_ = state.error.empty() ? tr(network_result_code_name(result->code).data())
                                             : tr(state.error.c_str());
            }
        }
    }
    const auto inspect = [&] {
        ManagementRequest q;
        q.network_id = network_;
        model.submit(LocalCommand::network_management, encode_management_request(q));
    };
    if (connected && now >= refresh_) {
        if (state.management_supported)
            inspect();
        model.submit(LocalCommand::routing_options);
        refresh_ = now + std::chrono::seconds(2);
    }
    const auto* current = state.management && state.management->network_id == network_ &&
                                  state.management->code == NetworkResultCode::success
                              ? &*state.management
                              : nullptr;
    if (current && generation_ != state.management_generation) {
        generation_ = state.management_generation;
        if (!dirty_) {
            draft_ = current->policy;
        }
    }
    if (state.routing_options && !local_dirty_)
        local_options_ = *state.routing_options;
    const bool owner = own == selected.owner_device_id;
    const bool manager = owner || (current && current->policy.managed &&
                                   policy_role(current->policy, own) == AccessRole::administrator);
    const bool fresh = current && now - state.management_updated_at < std::chrono::seconds(6) &&
                       ((state.peers && state.peers->network_id == network_ &&
                         now - state.peers_updated_at < std::chrono::seconds(6)) ||
                        (network_catalog_fresh(state, now) && network_use_entry(state, network_) &&
                         network_use_entry(state, network_)->info.membership == NetworkResultCode::success));
    const bool stale = current && draft_.revision != current->policy.revision;
    ImGui::TextUnformatted(selected.name.c_str());
    ImGui::SameLine();
    if (ImGui::SmallButton(tr("Refresh settings")))
        inspect();
    if (!state.management_supported)
        ImGui::TextWrapped("%s", tr("Management unavailable. Update the client and relay, then reconnect."));
    else if (!current)
        ImGui::TextWrapped("%s", tr("Waiting for network settings."));
    if (current)
        ImGui::TextDisabled(tr("Policy revision: %llu / %s"),
                            static_cast<unsigned long long>(current->policy.revision),
                            manager ? tr("Administrator") : tr("Read only"));
    const auto* peers = state.peers && state.peers->network_id == network_ ? &*state.peers : nullptr;
    std::vector<auth::DeviceId> devices;
    if (own != auth::DeviceId{})
        devices.push_back(own);
    if (peers)
        for (const auto& peer : peers->peers)
            devices.push_back(peer.device_id);
    if (state.member_directory && state.member_directory->network_id == network_)
        for (const auto &d : state.member_directory->devices)
            if (!d.pending && std::find(devices.begin(), devices.end(), d.device_id) == devices.end())
                devices.push_back(d.device_id);
    const View view{state,   selected, draft_,    language, own,    peers,
                    devices, current,  connected, owner,    manager};
    bool show_preview = false, show_local = false;
    ImGui::BeginChild("management-body", design::size(0, -100), ImGuiChildFlags_Borders);
    if (ImGui::BeginTabBar("management-tabs")) {
        render_topology(view, show_local);
        render_rules(view);
        render_members(view);
        render_gateways(view, model);
        render_audit(view, model);
        ImGui::EndTabBar();
    }
    ImGui::EndChild();
    if (stale)
        ImGui::TextWrapped("%s", tr("Settings changed on the relay. Reload before applying your draft."));
    ImGui::BeginDisabled(!current);
    if (ImGui::Button(tr("Reload draft"))) {
        draft_ = current->policy;
        dirty_ = false;
        error_.clear();
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    ImGui::BeginDisabled(!manager || !dirty_ || stale || !fresh || !connected || state.busy);
    if (ImGui::Button(tr("Preview changes"))) {
        try {
            preview_ = preview_network_policy(*peers, own, draft_);
            pending_ = draft_;
            show_preview = true;
            error_.clear();
        } catch (const std::exception& e) {
            error_ = e.what();
        }
    }
    ImGui::EndDisabled();
    ImGui::SameLine();
    if (ImGui::Button(tr("Close")))
        ImGui::CloseCurrentPopup();
    if (state.management && state.management->network_id == network_ &&
        state.management->code != NetworkResultCode::success)
        ImGui::TextWrapped("%s", tr(network_result_code_name(state.management->code).data()));
    if (!error_.empty())
        ImGui::TextWrapped("%s", tr(error_.c_str()));
    if (show_preview)
        ImGui::OpenPopup("Confirm policy###apply-policy");
    const auto confirm_title = std::string(tr("Confirm policy")) + "###apply-policy";
    if (ImGui::BeginPopupModal(confirm_title.c_str(), nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextWrapped(
            "%s",
            tr("Applying this policy rotates network keys and closes existing direct sessions. Older clients cannot use managed networks."));
        ImGui::Text(tr("Allowed pairs: %u / Blocked pairs: %u"), preview_.allowed_pairs,
                    preview_.blocked_pairs);
        ImGui::Text(tr("Approved gateways: %u / Routes: %u / Role changes: %u"), preview_.gateways,
                    preview_.routes, preview_.changed_roles);
        ImGui::TextWrapped(
            "%s",
            tr("Check the allowed pairs and routes. A policy with no matching allow blocks all member traffic."));
        ImGui::BeginDisabled(!fresh || stale || state.busy);
        if (ImGui::Button(tr("Apply policy"))) {
            ManagementRequest q;
            q.action = ManagementAction::replace_policy;
            q.network_id = network_;
            q.policy = pending_;
            model.submit(LocalCommand::network_management, encode_management_request(q));
            awaiting_ = true;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel")))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    if (show_local)
        ImGui::OpenPopup("Local routing###local-routing");
    const auto routing_title = std::string(tr("Local routing")) + "###local-routing";
    if (ImGui::BeginPopupModal(routing_title.c_str(), nullptr, ImGuiWindowFlags_AlwaysAutoResize)) {
        ImGui::TextWrapped(
            "%s",
            tr("Allowing private routes changes how this PC reaches approved LAN subnets. Gateway forwarding exposes approved LAN hosts to permitted members."));
        ImGui::TextWrapped(
            "%s",
            tr("These options apply to approved networks on this PC until service restart. LAN forwarding and return routes require local administrator setup."));
        ImGui::BeginDisabled(!connected || state.busy);
        if (ImGui::Button(tr("Apply local routing"))) {
            model.submit(LocalCommand::routing_options, {local_options_[0] ? std::byte{1} : std::byte{0},
                                                         local_options_[1] ? std::byte{1} : std::byte{0}});
            local_dirty_ = false;
            ImGui::CloseCurrentPopup();
        }
        ImGui::EndDisabled();
        ImGui::SameLine();
        if (ImGui::Button(tr("Cancel")))
            ImGui::CloseCurrentPopup();
        ImGui::EndPopup();
    }
    ImGui::EndPopup();
}
} // namespace lanlink::ui
