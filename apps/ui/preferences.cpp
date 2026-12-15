#include "preferences.hpp"
#include <windows.h>
#include <stdexcept>
namespace lanlink::ui {
namespace {
void write_update_preferences(HKEY key,const Preferences& preferences) {
    const DWORD automatic=preferences.automatic_updates?1:0;
    const ULONGLONG checked=static_cast<ULONGLONG>(preferences.last_update_check);
    const auto third=RegSetValueExW(key,L"AutomaticUpdates",0,REG_DWORD,reinterpret_cast<const BYTE*>(&automatic),sizeof(automatic));
    const auto fourth=RegSetValueExW(key,L"LastUpdateCheck",0,REG_QWORD,reinterpret_cast<const BYTE*>(&checked),sizeof(checked));
    const auto fifth=RegSetValueExA(key,"NotifiedUpdate",0,REG_SZ,reinterpret_cast<const BYTE*>(preferences.notified_update.c_str()),static_cast<DWORD>(preferences.notified_update.size()+1));
    if(third!=ERROR_SUCCESS || fourth!=ERROR_SUCCESS || fifth!=ERROR_SUCCESS)throw std::runtime_error("Cannot save update preferences.");
}
}
void save_update_preferences(const Preferences& preferences) {
    HKEY key=nullptr;
    if(RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\LanLink",0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)
        throw std::runtime_error("Cannot save update preferences.");
    try{write_update_preferences(key,preferences);}catch(...){RegCloseKey(key);throw;}
    RegCloseKey(key);
}

Preferences load_preferences() {
    Preferences result;
    result.language=PRIMARYLANGID(GetUserDefaultUILanguage())==LANG_KOREAN ? core::UiLanguage::korean : core::UiLanguage::english;
    DWORD language=0,size=sizeof(language);
    if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\LanLink",L"UiLanguage",RRF_RT_REG_DWORD,nullptr,&language,&size)==ERROR_SUCCESS)
        result.language=language==1 ? core::UiLanguage::korean : core::UiLanguage::english;
    DWORD close=1;size=sizeof(close);
    if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\LanLink",L"CloseToTray",RRF_RT_REG_DWORD,nullptr,&close,&size)==ERROR_SUCCESS)
        result.close_to_tray=close!=0;
    DWORD automatic=1;size=sizeof(automatic);
    if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\LanLink",L"AutomaticUpdates",RRF_RT_REG_DWORD,nullptr,&automatic,&size)==ERROR_SUCCESS)result.automatic_updates=automatic!=0;
    ULONGLONG checked=0;size=sizeof(checked);
    if(RegGetValueW(HKEY_CURRENT_USER,L"Software\\LanLink",L"LastUpdateCheck",RRF_RT_REG_QWORD,nullptr,&checked,&size)==ERROR_SUCCESS && checked<=0x7fffffffffffffffULL)result.last_update_check=static_cast<std::int64_t>(checked);
    char notified[128]{};size=sizeof(notified);
    if(RegGetValueA(HKEY_CURRENT_USER,"Software\\LanLink","NotifiedUpdate",RRF_RT_REG_SZ,nullptr,notified,&size)==ERROR_SUCCESS)result.notified_update=notified;
    size=0;
    result.ui_autostart=RegGetValueW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",L"LanLink",RRF_RT_REG_SZ,nullptr,nullptr,&size)==ERROR_SUCCESS;
    return result;
}
void save_preferences(const Preferences& preferences) {
    HKEY key=nullptr;
    if(RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\LanLink",0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)
        throw std::runtime_error("Cannot save desktop preferences.");
    const DWORD language=preferences.language==core::UiLanguage::korean ? 1 : 0;
    const auto first=RegSetValueExW(key,L"UiLanguage",0,REG_DWORD,reinterpret_cast<const BYTE*>(&language),sizeof(language));
    const DWORD close=preferences.close_to_tray?1:0;
    const auto second=RegSetValueExW(key,L"CloseToTray",0,REG_DWORD,reinterpret_cast<const BYTE*>(&close),sizeof(close));
    try { write_update_preferences(key,preferences); } catch(...) { RegCloseKey(key);throw; }
    RegCloseKey(key);
    if(first!=ERROR_SUCCESS || second!=ERROR_SUCCESS)throw std::runtime_error("Cannot save desktop preferences.");
    if(RegCreateKeyExW(HKEY_CURRENT_USER,L"Software\\Microsoft\\Windows\\CurrentVersion\\Run",0,nullptr,0,KEY_SET_VALUE,nullptr,&key,nullptr)!=ERROR_SUCCESS)
        throw std::runtime_error("Cannot save UI startup preference.");
    LSTATUS startup=ERROR_SUCCESS;
    if(preferences.ui_autostart) {
        wchar_t executable[32768]{};
        const auto length=GetModuleFileNameW(nullptr,executable,32768);
        if(!length || length>=32768){RegCloseKey(key);throw std::runtime_error("Cannot locate LanLink for UI startup.");}
        const std::wstring command=L"\""+std::wstring(executable)+L"\" --start-hidden";
        startup=RegSetValueExW(key,L"LanLink",0,REG_SZ,reinterpret_cast<const BYTE*>(command.c_str()),static_cast<DWORD>((command.size()+1)*sizeof(wchar_t)));
    }else {
        startup=RegDeleteValueW(key,L"LanLink");
        if(startup==ERROR_FILE_NOT_FOUND)startup=ERROR_SUCCESS;
    }
    RegCloseKey(key);
    if(startup!=ERROR_SUCCESS)throw std::runtime_error("Cannot save UI startup preference.");
}
}
