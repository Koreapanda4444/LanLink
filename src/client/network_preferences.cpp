#include "lanlink/client/network_preferences.hpp"
#include "../auth/secret_store.hpp"
#include "lanlink/auth/access_secret.hpp"
#include "lanlink/protocol/binary.hpp"
#include <algorithm>
#include <stdexcept>

namespace lanlink::client {
NetworkPreferences::Entries NetworkPreferences::decode(std::span<const std::byte> bytes) {
    protocol::BinaryReader r(bytes);
    if (r.get<std::uint32_t>() != 0x4c4c4e31)
        throw std::runtime_error("Invalid network preference file");
    const auto count = r.get<std::uint16_t>();
    if (count > protocol::max_network_list_entries)
        throw std::runtime_error("Too many network preferences");
    Entries out;
    for (unsigned i = 0; i < count; ++i) {
        const auto id = r.array<16>();
        const auto enabled = r.get<std::uint8_t>(), automatic = r.get<std::uint8_t>();
        if (enabled > 1 || automatic > 1 ||
            std::all_of(id.begin(), id.end(), [](auto b) { return b == std::byte{}; }) ||
            !out.emplace(id, NetworkPreference{enabled != 0, automatic != 0}).second)
            throw std::runtime_error("Invalid network preference entry");
    }
    r.finish();
    return out;
}
std::vector<std::byte> NetworkPreferences::encode(const Entries &entries) {
    if (entries.size() > protocol::max_network_list_entries)
        throw std::runtime_error("Too many network preferences");
    protocol::BinaryWriter w;
    w.put<std::uint32_t>(0x4c4c4e31);
    w.put<std::uint16_t>(static_cast<std::uint16_t>(entries.size()));
    for (const auto &[id, p] : entries) {
        w.append(id);
        w.put<std::uint8_t>(p.enabled ? 1 : 0);
        w.put<std::uint8_t>(p.automatic ? 1 : 0);
    }
    auto bytes = std::move(w).finish();
    static_cast<void>(decode(bytes));
    return bytes;
}
NetworkPreferences::NetworkPreferences(std::filesystem::path file) : file_(std::move(file)) {
    try {
        load_locked();
    } catch (const std::exception &) {
    }
}
void NetworkPreferences::load_locked() {
    try {
        Entries next;
        if (std::filesystem::exists(file_))
            next = decode(auth::detail::read_private_blob(file_));
        entries_ = std::move(next);
        session_.clear();
        error_.clear();
    } catch (const std::exception &) {
        error_ = "Network preferences could not be read. Reload or restore their backup; the original file "
                 "and device credentials are preserved.";
        throw;
    }
}
void NetworkPreferences::reload() {
    std::lock_guard lock(mutex_);
    load_locked();
}
void NetworkPreferences::restore_backup() {
    std::lock_guard lock(mutex_);
    const auto bytes = auth::detail::read_private_blob(file_.string() + ".backup");
    const auto next = decode(bytes);
    const auto archive = file_.string() + ".saved-" + auth::random_access_code();
    const bool existed = std::filesystem::exists(file_);
    if (existed)
        std::filesystem::rename(file_, archive);
    try {
        auth::detail::write_private_blob(file_, bytes);
    } catch (...) {
        if (existed) {
            std::error_code ignored;
            std::filesystem::rename(archive, file_, ignored);
        }
        throw;
    }
    entries_ = next;
    session_.clear();
    error_.clear();
}
void NetworkPreferences::save_locked(const Entries &entries) {
    if (!error_.empty())
        throw std::runtime_error(error_);
    const auto bytes = encode(entries);
    if (std::filesystem::exists(file_)) {
        const auto previous = auth::detail::read_private_blob(file_);
        static_cast<void>(decode(previous));
        auth::detail::write_private_blob(file_.string() + ".backup", previous);
    }
    auth::detail::write_private_blob(file_, bytes);
}
NetworkPreference NetworkPreferences::preference(const protocol::NetworkId &id) const {
    std::lock_guard lock(mutex_);
    const auto i = entries_.find(id);
    return i == entries_.end() ? NetworkPreference{} : i->second;
}
bool NetworkPreferences::enabled_locked(const protocol::NetworkId &id) const {
    if (!error_.empty())
        return false;
    if (const auto i = session_.find(id); i != session_.end())
        return i->second;
    if (const auto i = entries_.find(id); i != entries_.end())
        return i->second.enabled && i->second.automatic;
    return true;
}
bool NetworkPreferences::enabled(const protocol::NetworkId &id) const {
    std::lock_guard lock(mutex_);
    return enabled_locked(id);
}
std::string NetworkPreferences::error() const {
    std::lock_guard lock(mutex_);
    return error_;
}
void NetworkPreferences::session_reset() {
    std::lock_guard lock(mutex_);
    session_.clear();
}
void NetworkPreferences::set_enabled(const protocol::NetworkId &id, bool enabled) {
    std::lock_guard lock(mutex_);
    auto next = entries_;
    next[id].enabled = enabled;
    save_locked(next);
    entries_ = std::move(next);
    session_[id] = enabled;
}
void NetworkPreferences::set_automatic(const protocol::NetworkId &id, bool automatic) {
    std::lock_guard lock(mutex_);
    const auto current = enabled_locked(id);
    auto next = entries_;
    next[id].automatic = automatic;
    save_locked(next);
    entries_ = std::move(next);
    session_[id] = current;
}
} // namespace lanlink::client
