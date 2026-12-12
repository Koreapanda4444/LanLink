#include "lanlink/client/profile_store.hpp"
#include "lanlink/auth/access_secret.hpp"
#include "lanlink/protocol/binary.hpp"
#include "../auth/secret_store.hpp"
#include <limits>
#include <set>

namespace lanlink::client {
namespace {
using Profiles=std::map<std::string,StoredProfile>;
struct Snapshot {
    Profiles profiles;
    std::string selected;
    std::uint64_t revision=1,epoch=1;
    bool auto_connect=true;
};
bool identifier(std::string_view s){return s.size()==40 && s.find_first_not_of("0123456789abcdef")==s.npos;}
void put(protocol::BinaryWriter& w,std::string_view s) {
    if(s.size()>128)throw std::invalid_argument("Invalid private profile field");
    w.put<std::uint16_t>(static_cast<std::uint16_t>(s.size()));
    w.append({reinterpret_cast<const std::byte*>(s.data()),s.size()});
}
std::string get_text(protocol::BinaryReader& r) {
    const auto n=r.get<std::uint16_t>();
    if(n>128)throw std::invalid_argument("Invalid private profile field");
    const auto s=r.bytes(n);return {reinterpret_cast<const char*>(s.data()),s.size()};
}
Snapshot decode(std::span<const std::byte> data) {
    protocol::BinaryReader r(data);
    if(r.get<std::uint32_t>()!=0x4c4c5031)throw std::runtime_error("Invalid server profile store");
    const auto n=r.get<std::uint32_t>();const auto state=protocol::decode_server_state(r.bytes(n));
    if(!state.revision || !state.connection_epoch || state.revision==std::numeric_limits<std::uint64_t>::max() || state.connection_epoch==std::numeric_limits<std::uint64_t>::max())throw std::runtime_error("Invalid profile counters");
    if(!state.store_error.empty())throw std::runtime_error("Invalid persisted profile state");
    Snapshot result;result.selected=state.selected_id;result.revision=state.revision;
    result.epoch=state.connection_epoch;result.auto_connect=state.auto_connect;
    for(auto profile:state.profiles) {
        auto identity=get_text(r),credential=get_text(r);
        if(!identifier(identity) || (!credential.empty()&&!identifier(credential)) ||
           profile.has_credential!=!credential.empty())throw std::runtime_error("Invalid profile credential reference");
        auto id=profile.id;result.profiles.emplace(id,StoredProfile{std::move(profile),std::move(identity),std::move(credential)});
    }
    r.finish();return result;
}
std::vector<std::byte> encode(const Profiles& profiles,std::string_view selected,
        std::uint64_t revision,std::uint64_t epoch,bool auto_connect) {
    protocol::ServerState s;s.revision=revision;s.connection_epoch=epoch;s.selected_id=selected;s.auto_connect=auto_connect;
    for(const auto& [id,p]:profiles){static_cast<void>(id);s.profiles.push_back(p.profile);}
    const auto encoded=protocol::encode_server_state(s);protocol::BinaryWriter w;
    w.put<std::uint32_t>(0x4c4c5031);w.put<std::uint32_t>(static_cast<std::uint32_t>(encoded.size()));w.append(encoded);
    for(const auto& [id,p]:profiles){static_cast<void>(id);put(w,p.identity);put(w,p.credential);}
    return std::move(w).finish();
}
}
ProfileStore::ProfileStore(std::filesystem::path directory):directory_(std::move(directory)) {
    try{reload();}catch(const std::exception&){}
}
void ProfileStore::require_available() const {
    if(!available())throw std::runtime_error("Profile store unavailable. Reload it, restore its backup, or explicitly reset the profile list.");
}
void ProfileStore::reload() {
    try {
        Snapshot next;
        const auto file=directory_/"servers.state";
        if(std::filesystem::exists(file))next=decode(auth::detail::read_private_blob(file));
        profiles_=std::move(next.profiles);selected_=std::move(next.selected);
        revision_=next.revision;epoch_=next.epoch;auto_connect_=next.auto_connect;error_.clear();
    }catch(const std::exception& e){error_=std::string("Cannot read server profiles: ")+e.what();throw;}
}
protocol::ServerState ProfileStore::state()const {
    protocol::ServerState s;s.revision=revision_;s.connection_epoch=epoch_;s.auto_connect=auto_connect_;
    if(!available()) {
        s.store_error=error_.substr(0,512);
        try{static_cast<void>(decode(auth::detail::read_private_blob(directory_/"servers.state.backup")));s.can_restore_backup=true;}catch(const std::exception&){}
    } else {
        s.selected_id=selected_;
        for(const auto& [id,p]:profiles_){static_cast<void>(id);s.profiles.push_back(p.profile);}
    }
    return s;
}
void ProfileStore::persist(const Profiles& profiles,std::string_view selected,std::uint64_t revision,std::uint64_t epoch,bool auto_connect) {
    require_available();
    if(!revision || revision==std::numeric_limits<std::uint64_t>::max() || !epoch)throw std::runtime_error("Profile revision exhausted");
    const auto file=directory_/"servers.state";
    if(std::filesystem::exists(file)) {
        std::vector<std::byte> previous;
        try{previous=auth::detail::read_private_blob(file);static_cast<void>(decode(previous));}
        catch(const std::exception& e){error_=std::string("Profile store changed or became unreadable: ")+e.what();throw;}
        auth::detail::write_private_blob(directory_/"servers.state.backup",previous);
    }
    auth::detail::write_private_blob(file,encode(profiles,selected,revision,epoch,auto_connect));
}
void ProfileStore::recover(std::span<const std::byte> data) {
    static_cast<void>(decode(data));
    const auto file=directory_/"servers.state";
    const auto archive=directory_/("servers.state.saved-"+auth::random_access_code());
    const bool existed=std::filesystem::exists(file);
    if(existed)std::filesystem::rename(file,archive);
    try{auth::detail::write_private_blob(file,data);}
    catch(...){
        if(existed && !std::filesystem::exists(file)){std::error_code ignored;std::filesystem::rename(archive,file,ignored);}
        throw;
    }
    reload();
}
void ProfileStore::restore_backup() {
    const auto data=auth::detail::read_private_blob(directory_/"servers.state.backup");
    recover(data);
}
void ProfileStore::reset() {
    // Only the profile index is replaced. The original index and all device files
    // remain private and available for recovery; no credential directory is erased.
    recover(encode({},"",1,epoch_+1,false));
}
void ProfileStore::set_auto_connect(bool enabled) {
    require_available();
    persist(profiles_,selected_,revision_+1,epoch_,enabled);
    ++revision_;auto_connect_=enabled;prune_secrets();
}
StoredProfile ProfileStore::get(std::string_view id)const {
    require_available();const auto i=profiles_.find(std::string(id));
    if(i==profiles_.end())throw std::invalid_argument("Server profile not found");return i->second;
}
std::filesystem::path ProfileStore::identity_path(std::string_view id)const{return directory_/std::string(id)/(get(id).identity+".identity");}
std::filesystem::path ProfileStore::credential_path(std::string_view id)const {
    const auto p=get(id);return p.credential.empty()?std::filesystem::path{}:directory_/std::string(id)/(p.credential+".credential");
}
std::string ProfileStore::save(protocol::ServerProfile p,std::string_view credential,bool retain_identity) {
    require_available();protocol::validate_server_profile(p);
    if(p.id.empty())p.id=auth::random_access_code();
    auto next=profiles_;const auto previous=next.find(p.id);StoredProfile record{p,auth::random_access_code(),{}};
    bool endpoint_changed=false;
    if(previous!=next.end()) {
        record=previous->second;
        endpoint_changed=record.profile.host!=p.host || record.profile.port!=p.port || record.profile.public_key_pin!=p.public_key_pin;
        if(endpoint_changed && !retain_identity){record.identity=auth::random_access_code();record.credential.clear();}
        record.profile=p;
    } else if(next.size()>=32)throw std::invalid_argument("At most 32 server profiles may be saved");
    std::filesystem::path created;
    try {
        if(!credential.empty()) {
            record.credential=auth::random_access_code();created=directory_/p.id/(record.credential+".credential");
            auth::AuthToken::store_credential(created,credential);
        }
        record.profile.has_credential=!record.credential.empty();
        const bool changes_connection=selected_==p.id && (endpoint_changed || previous==next.end() ||
            previous->second.identity!=record.identity || previous->second.credential!=record.credential);
        next[p.id]=record;const auto epoch=epoch_+(changes_connection?1U:0U);
        persist(next,selected_,revision_+1,epoch,auto_connect_);
        profiles_=std::move(next);++revision_;epoch_=epoch;
    }catch(...){if(!created.empty()){std::error_code ignored;std::filesystem::remove(created,ignored);}throw;}
    prune_secrets();return p.id;
}
void ProfileStore::save_device_credential(std::string_view id,std::string_view secret){static_cast<void>(save(get(id).profile,secret));}
void ProfileStore::erase(std::string_view id) {
    static_cast<void>(get(id));auto next=profiles_;next.erase(std::string(id));
    auto selected=selected_==id?std::string{}:selected_;const auto epoch=epoch_+(selected_==id?1U:0U);
    persist(next,selected,revision_+1,epoch,auto_connect_);
    profiles_=std::move(next);selected_=std::move(selected);++revision_;epoch_=epoch;prune_secrets();
}
void ProfileStore::select(std::string_view id) {
    require_available();if(!id.empty())static_cast<void>(get(id));
    persist(profiles_,id,revision_+1,epoch_+1,auto_connect_);
    selected_=id;++revision_;++epoch_;prune_secrets();
}
void ProfileStore::prune_secrets() noexcept {
    try {
        // An explicit recovery archive can contain references no longer readable
        // from the damaged index. Retain device files until explicit data removal.
        for(const auto& p:std::filesystem::directory_iterator(directory_))
            if(p.path().filename().string().starts_with("servers.state.saved-"))return;
        std::set<std::filesystem::path> keep;
        const auto collect=[&](const Profiles& profiles) {
            for(const auto& [id,p]:profiles) {
                keep.insert(directory_/id/(p.identity+".identity"));
                if(!p.credential.empty())keep.insert(directory_/id/(p.credential+".credential"));
            }
        };
        collect(profiles_);
        const auto backup=directory_/"servers.state.backup";
        if(std::filesystem::exists(backup))collect(decode(auth::detail::read_private_blob(backup)).profiles);
        for(const auto& folder:std::filesystem::directory_iterator(directory_)) {
            if(folder.is_symlink() || !folder.is_directory() || !identifier(folder.path().filename().string()))continue;
            for(const auto& item:std::filesystem::directory_iterator(folder.path())) {
                const auto name=item.path();
                if(identifier(name.stem().string()) && (name.extension()==".identity" || name.extension()==".credential") && !keep.contains(name)) {
                    std::error_code ignored;std::filesystem::remove(name,ignored);
                }
            }
        }
    }catch(const std::exception&){}
}
}
