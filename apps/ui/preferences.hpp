#pragma once
#include "lanlink/core/localization.hpp"
#include <cstdint>
#include <string>
namespace lanlink::ui {
struct Preferences {
    core::UiLanguage language=core::UiLanguage::english;
    bool close_to_tray=true;
    bool ui_autostart=false;
    bool automatic_updates=true;
    std::int64_t last_update_check=0;
    std::string notified_update;
};
[[nodiscard]] Preferences load_preferences();
void save_preferences(const Preferences& preferences);
void save_update_preferences(const Preferences& preferences);
}
