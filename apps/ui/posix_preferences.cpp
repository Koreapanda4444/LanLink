#include "preferences.hpp"
#include <sys/stat.h>
#include <unistd.h>
#include <cstdlib>
#include <charconv>
#include <filesystem>
#include <fstream>
#include <stdexcept>
namespace lanlink::ui {
namespace {
std::filesystem::path path() {
    const auto* home=std::getenv("HOME");
    if(!home || !std::filesystem::path(home).is_absolute())throw std::runtime_error("cannot locate desktop preferences");
#ifdef __APPLE__
    return std::filesystem::path(home)/"Library/Application Support/LanLink/ui.conf";
#else
    const auto* xdg=std::getenv("XDG_CONFIG_HOME");
    if(xdg && std::filesystem::path(xdg).is_absolute())return std::filesystem::path(xdg)/"lanlink/ui.conf";
    return std::filesystem::path(home)/".config/lanlink/ui.conf";
#endif
}
}
Preferences load_preferences() {
    Preferences result;
    const char* locale=std::getenv("LC_ALL");if(!locale || !*locale)locale=std::getenv("LC_MESSAGES");if(!locale || !*locale)locale=std::getenv("LANG");
    if(locale && std::string_view(locale).starts_with("ko"))result.language=core::UiLanguage::korean;
    std::ifstream input(path());std::string line;
    while(std::getline(input,line)) {
        if(line=="language=ko")result.language=core::UiLanguage::korean;
        else if(line=="language=en")result.language=core::UiLanguage::english;
        else if(line=="automatic_updates=0")result.automatic_updates=false;
        else if(line=="automatic_updates=1")result.automatic_updates=true;
        else if(line.starts_with("last_update_check=")){const auto text=std::string_view(line).substr(18);std::int64_t value=0;const auto parsed=std::from_chars(text.data(),text.data()+text.size(),value);if(parsed.ec==std::errc{} && parsed.ptr==text.data()+text.size() && value>=0)result.last_update_check=value;}
        else if(line.starts_with("notified_update=")){const auto value=line.substr(16);if(value.size()<128 && value.find_first_not_of("0123456789.")==value.npos)result.notified_update=value;}
    }
    return result;
}
void save_preferences(const Preferences& value) {
    const auto target=path();std::filesystem::create_directories(target.parent_path());
    const auto temporary=target.string()+".tmp-"+std::to_string(getpid());
    try {
        std::ofstream output(temporary,std::ios::trunc);
        output<<"language="<<(value.language==core::UiLanguage::korean?"ko":"en")<<'\n'<<"automatic_updates="<<(value.automatic_updates?1:0)<<'\n'<<"last_update_check="<<value.last_update_check<<'\n'<<"notified_update="<<value.notified_update<<'\n';
        output.close();if(!output)throw std::runtime_error("cannot save desktop preferences");
        if(chmod(temporary.c_str(),0600)<0)throw std::runtime_error("cannot protect desktop preferences");
        std::filesystem::rename(temporary,target);
    }catch(...){std::filesystem::remove(temporary);throw;}
}
void save_update_preferences(const Preferences& value){save_preferences(value);}

}
