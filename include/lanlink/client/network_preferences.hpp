#pragma once
#include "lanlink/protocol/network_messages.hpp"
#include <filesystem>
#include <map>
#include <mutex>

namespace lanlink::client {
struct NetworkPreference {
    bool enabled = true, automatic = true;
    bool operator==(const NetworkPreference &) const = default;
};
class NetworkPreferences {
  public:
    explicit NetworkPreferences(std::filesystem::path file);
    [[nodiscard]] NetworkPreference preference(const protocol::NetworkId &) const;
    [[nodiscard]] bool enabled(const protocol::NetworkId &) const;
    [[nodiscard]] std::string error() const;
    void set_enabled(const protocol::NetworkId &, bool);
    void set_automatic(const protocol::NetworkId &, bool);
    void session_reset();
    void reload();
    void restore_backup();

  private:
    using Entries = std::map<protocol::NetworkId, NetworkPreference>;
    static Entries decode(std::span<const std::byte>);
    static std::vector<std::byte> encode(const Entries &);
    bool enabled_locked(const protocol::NetworkId &) const;
    void save_locked(const Entries &);
    void load_locked();
    std::filesystem::path file_;
    mutable std::mutex mutex_;
    Entries entries_;
    std::map<protocol::NetworkId, bool> session_;
    std::string error_;
};
} // namespace lanlink::client
