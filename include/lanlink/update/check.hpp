#pragma once
#include <cstdint>
#include <compare>
#include <functional>
#include <string>
#include <string_view>
#include <vector>
namespace lanlink::update {
struct Version {
    std::uint32_t major = 0, minor = 0, patch = 0;
    auto operator<=>(const Version&) const = default;
    static Version parse(std::string_view text);
};
struct Installed {
    std::string version, source_commit;
    std::uint64_t build = 0;
};
enum class Status { idle, checking, current, available, ahead, failed, unavailable };
struct Release {
    Status status = Status::idle;
    std::string version, source_commit, notes, page_url, download_url, error;
    std::uint64_t build = 0;
    bool notes_truncated = false;
};
using Fetch = std::function<std::string(const std::string&, bool)>;
[[nodiscard]] Installed installed_build();
[[nodiscard]] bool automatic_due(bool enabled, std::int64_t last, std::int64_t now);
[[nodiscard]] std::string platform_package(std::string_view version, std::string_view platform,
                                           std::string_view architecture);
[[nodiscard]] Release inspect(const Installed&, const std::string& latest_json,
                              const std::string& manifest_json, std::string_view platform,
                              std::string_view architecture);
[[nodiscard]] Release check(const Installed&, const Fetch& fetch = {});
[[nodiscard]] std::string fetch_official(const std::string& url, bool asset);
[[nodiscard]] bool official_url(std::string_view url, bool redirect = false);
} // namespace lanlink::update
