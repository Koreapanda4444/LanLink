#pragma once
#include "format.hpp"
#include "network_model.hpp"
#include <algorithm>
namespace lanlink::ui {
inline const protocol::NetworkUseEntry *network_use_entry(const NetworkSnapshot &state,
                                                          const protocol::NetworkId &id) {
    if (state.usage)
        for (const auto &e : state.usage->networks)
            if (e.info.network.network_id == id)
                return &e;
    return nullptr;
}
inline bool network_catalog_fresh(const NetworkSnapshot &state, std::chrono::steady_clock::time_point now) {
    return state.usage && state.usage->fresh && state.usage->age_ms &&
           *state.usage->age_ms +
                   static_cast<std::uint64_t>(
                       (std::max)(std::int64_t{0}, std::chrono::duration_cast<std::chrono::milliseconds>(
                                                       now - state.usage_updated_at)
                                                       .count())) <
               6000;
}
inline const protocol::AccountDevice *
member_display(const NetworkSnapshot &state, const protocol::NetworkId &network, const auth::DeviceId &id) {
    if (state.member_directory && state.member_directory->network_id == network)
        for (const auto &d : state.member_directory->devices)
            if (d.device_id == id)
                return &d;
    return nullptr;
}
inline std::string device_display_name(const NetworkSnapshot &state, const protocol::NetworkId &network,
                                       const auth::DeviceId &id) {
    if (const auto *d = member_display(state, network, id); d && !d->label.empty())
        return d->label;
    if (id == state.activity.device_id && !state.device_name.empty())
        return state.device_name;
    return hex_id(id).substr(0, 10);
}
} // namespace lanlink::ui
