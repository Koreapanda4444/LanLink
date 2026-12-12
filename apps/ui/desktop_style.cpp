#include "desktop_style.hpp"
#include "design.hpp"

namespace lanlink::ui {
void configure_desktop_style(float scale) {
    design::dpi_scale = scale;
    ImGui::GetStyle() = ImGuiStyle{};
    ImGui::StyleColorsDark();
    ImGui::GetIO().IniFilename = nullptr;
    ImGui::GetIO().ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    auto& style = ImGui::GetStyle();
    style.WindowPadding = ImVec2(14, 12);
    style.FramePadding = ImVec2(10, 7);
    style.ItemSpacing = ImVec2(8, 9);
    style.CellPadding = ImVec2(7, 9);
    style.WindowRounding = 0;
    style.ChildRounding = 3;
    style.FrameRounding = 3;
    style.PopupRounding = 4;
    style.FrameBorderSize = 1;
    style.WindowBorderSize = 1;
    style.PopupBorderSize = 1;
    style.ScrollbarSize = 12;
    style.ScrollbarRounding = 3;
    style.Colors[ImGuiCol_WindowBg] = design::surface;
    style.Colors[ImGuiCol_ChildBg] = ImVec4(.055f, .075f, .115f, 1);
    style.Colors[ImGuiCol_PopupBg] = ImVec4(.09f, .12f, .18f, 1);
    style.Colors[ImGuiCol_Text] = design::ink;
    style.Colors[ImGuiCol_TextDisabled] = design::muted;
    style.Colors[ImGuiCol_Border] = design::border;
    style.Colors[ImGuiCol_FrameBg] = ImVec4(.045f, .065f, .10f, 1);
    style.Colors[ImGuiCol_FrameBgHovered] = ImVec4(.10f, .16f, .24f, 1);
    style.Colors[ImGuiCol_FrameBgActive] = ImVec4(.11f, .20f, .31f, 1);
    style.Colors[ImGuiCol_Button] = ImVec4(.12f, .20f, .30f, 1);
    style.Colors[ImGuiCol_ButtonHovered] = ImVec4(.13f, .30f, .46f, 1);
    style.Colors[ImGuiCol_ButtonActive] = ImVec4(.07f, .36f, .58f, 1);
    style.Colors[ImGuiCol_Header] = ImVec4(.09f, .24f, .38f, 1);
    style.Colors[ImGuiCol_HeaderHovered] = ImVec4(.10f, .31f, .48f, 1);
    style.Colors[ImGuiCol_HeaderActive] = ImVec4(.08f, .38f, .60f, 1);
    style.Colors[ImGuiCol_MenuBarBg] = ImVec4(.055f, .075f, .115f, 1);
    style.Colors[ImGuiCol_TitleBg] = ImVec4(.055f, .075f, .115f, 1);
    style.Colors[ImGuiCol_TitleBgActive] = design::raised;
    style.Colors[ImGuiCol_TableHeaderBg] = ImVec4(.10f, .14f, .21f, 1);
    style.Colors[ImGuiCol_TableRowBg] = ImVec4(.055f, .075f, .115f, 1);
    style.Colors[ImGuiCol_TableRowBgAlt] = ImVec4(.07f, .095f, .14f, 1);
    style.Colors[ImGuiCol_TableBorderLight] = design::border;
    style.Colors[ImGuiCol_Separator] = design::border;
    style.Colors[ImGuiCol_Tab] = design::surface;
    style.Colors[ImGuiCol_TabHovered] = ImVec4(.12f, .27f, .42f, 1);
    style.Colors[ImGuiCol_TabSelected] = design::raised;
    style.Colors[ImGuiCol_TabSelectedOverline] = design::accent;
    style.Colors[ImGuiCol_ScrollbarBg] = ImVec4(.055f, .075f, .115f, 1);
    style.Colors[ImGuiCol_ScrollbarGrab] = ImVec4(.20f, .29f, .40f, 1);
    style.Colors[ImGuiCol_ScrollbarGrabHovered] = ImVec4(.26f, .38f, .52f, 1);
    style.Colors[ImGuiCol_CheckMark] = design::accent;
    style.Colors[ImGuiCol_SliderGrab] = design::accent;
    style.Colors[ImGuiCol_SliderGrabActive] = ImVec4(.25f, .76f, 1, 1);
    style.Colors[ImGuiCol_TextSelectedBg] = ImVec4(.08f, .40f, .68f, .65f);
    style.Colors[ImGuiCol_ModalWindowDimBg] = ImVec4(0, 0, 0, .55f);
    style.ScaleAllSizes(scale);
}
} // namespace lanlink::ui
