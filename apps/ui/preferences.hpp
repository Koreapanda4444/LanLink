#pragma once
#include "lanlink/core/localization.hpp"
namespace lanlink::ui {
struct Preferences {
    core::UiLanguage language=core::UiLanguage::english;
    bool close_to_tray=true;
    bool ui_autostart=false;
};
[[nodiscard]] Preferences load_preferences();
void save_preferences(const Preferences& preferences);
}
