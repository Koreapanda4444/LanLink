#include "lanlink/update/check.hpp"
#include <nlohmann/json.hpp>
#include <algorithm>
#include <charconv>
#include <limits>
#include <stdexcept>
#include <tuple>
namespace lanlink::update {
namespace {
using Json = nlohmann::json;
constexpr std::string_view repo = "https://github.com/Koreapanda4444/LanLink";
void require(bool ok, const char* message) {
    if (!ok)
        throw std::runtime_error(message);
}
Json parse(const std::string& text) {
    require(text.size() <= 1024 * 1024, "Release response is too large.");
    return Json::parse(text, [](int depth, Json::parse_event_t, Json&) {
        require(depth <= 32, "Release JSON is nested too deeply.");
        return true;
    });
}
std::uint64_t positive(const Json& value) {
    require(value.is_number_integer() && !value.is_number_float(), "Invalid release build or asset size.");
    if (value.is_number_unsigned()) {
        const auto number = value.get<std::uint64_t>();
        require(number > 0, "Invalid release build or asset size.");
        return number;
    }
    const auto number = value.get<std::int64_t>();
    require(number > 0, "Invalid release build or asset size.");
    return static_cast<std::uint64_t>(number);
}
bool hex(std::string_view text, std::size_t length) {
    return text.size() == length && std::all_of(text.begin(), text.end(), [](char c) {
               return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f');
           });
}
std::string asset_url(const Json& asset, const std::string& tag) {
    const auto name = asset.at("name").get<std::string>();
    require(!name.empty() && name.size() < 160 && name.find_first_of("/\\?#%\r\n") == name.npos,
            "Invalid official asset name.");
    const auto expected = std::string(repo) + "/releases/download/" + tag + "/" + name;
    require(asset.at("browser_download_url") == expected,
            "Download does not belong to the official release.");
    return expected;
}
const Json& stable(const Json& release) {
    require(release.is_object() && release.at("draft") == false && release.at("prerelease") == false,
            "A stable official release is unavailable.");
    const auto tag = release.at("tag_name").get<std::string>();
    require(tag.starts_with('v'), "Invalid official release tag.");
    static_cast<void>(Version::parse(std::string_view(tag).substr(1)));
    require(release.at("html_url") == std::string(repo) + "/releases/tag/" + tag,
            "Release page does not belong to LanLink.");
    require(release.at("assets").is_array() && release.at("assets").size() <= 128, "Invalid release assets.");
    return release;
}
} // namespace
Version Version::parse(std::string_view text) {
    Version out;
    std::uint32_t* parts[]{&out.major, &out.minor, &out.patch};
    for (unsigned i = 0; i < 3; ++i) {
        const auto end = i == 2 ? text.size() : text.find('.');
        require(end != text.npos && end > 0, "Invalid stable semantic version.");
        const auto part = text.substr(0, end);
        require(part.size() == 1 || part.front() != '0', "Invalid stable semantic version.");
        const auto result = std::from_chars(part.data(), part.data() + part.size(), *parts[i]);
        require(result.ec == std::errc{} && result.ptr == part.data() + part.size(),
                "Invalid stable semantic version.");
        if (i < 2)
            text.remove_prefix(end + 1);
    }
    return out;
}
bool automatic_due(bool enabled, std::int64_t last, std::int64_t now) {
    return enabled && now >= 0 &&
           (last <= 0 || (now >= last && now - last >= 86400) || (last > now && last - now > 86400));
}
Installed installed_build() { return {LANLINK_UPDATE_VERSION, LANLINK_UPDATE_COMMIT, LANLINK_UPDATE_BUILD}; }
std::string platform_package(std::string_view version, std::string_view platform,
                             std::string_view architecture) {
    if (platform == "windows" && architecture == "x64")
        return "LanLink-Setup-" + std::string(version) + "-windows-x64.exe";
    if (platform == "linux" && architecture == "x64")
        return "LanLink-" + std::string(version) + "-linux-x64.tar.gz";
    if (platform == "macos" && (architecture == "arm64" || architecture == "x64"))
        return "LanLink-" + std::string(version) + "-macos-" + std::string(architecture) + ".zip";
    return {};
}
Release inspect(const Installed& installed, const std::string& latest_json, const std::string& manifest_json,
                std::string_view platform, std::string_view architecture) {
    Release out;
    try {
        const auto latest = stable(parse(latest_json));
        const auto tag = latest.at("tag_name").get<std::string>();
        out.version = tag.substr(1);
        out.page_url = latest.at("html_url").get<std::string>();
        out.notes = latest.contains("body") && latest.at("body").is_string()
                        ? latest.at("body").get<std::string>()
                        : std::string{};
        if (out.notes.size() > 128 * 1024) {
            std::size_t cut = 128 * 1024;
            while (cut > 0 && (static_cast<unsigned char>(out.notes[cut]) & 0xc0) == 0x80)
                --cut;
            out.notes.resize(cut);
            out.notes_truncated = true;
        }
        const auto manifest = parse(manifest_json);
        out.build = positive(manifest.at("build_number"));
        out.source_commit = manifest.at("source_commit").get<std::string>();
        require(out.build > 0 && out.build <= std::numeric_limits<std::uint32_t>::max() &&
                    manifest.at("version") == out.version && hex(out.source_commit, 40),
                "Release manifest identity is invalid.");
        const auto expected = platform_package(out.version, platform, architecture);
        require(!expected.empty(), "No official package supports this platform.");
        const Json* remote = nullptr;
        const Json* entry = nullptr;
        for (const auto& asset : latest.at("assets"))
            if (asset.at("name") == expected) {
                require(remote == nullptr, "Duplicate release asset.");
                remote = &asset;
            }
        require(manifest.at("assets").is_array() && manifest.at("assets").size() <= 128,
                "Invalid manifest assets.");
        for (const auto& asset : manifest.at("assets"))
            if (asset.at("name") == expected) {
                require(entry == nullptr, "Duplicate manifest asset.");
                entry = &asset;
            }
        require(remote && entry, "The platform download or its manifest entry is unavailable.");
        out.download_url = asset_url(*remote, tag);
        require(positive(remote->at("size")) == positive(entry->at("size_bytes")) &&
                    hex(entry->at("sha256").get<std::string>(), 64),
                "Release asset metadata does not match the manifest.");
        const auto& build = entry->at("build");
        const std::string expected_system = platform == "windows" ? "Windows"
                                            : platform == "macos" ? "Darwin"
                                                                  : "Linux";
        require(build.at("system") == expected_system &&
                    build.at("architecture").get<std::string>() == architecture,
                "Release package platform metadata does not match the download.");
        if (build.contains("source_clean"))
            require(build.at("source_clean") == true, "Release package was built from modified sources.");
        require(build.at("version") == out.version && build.at("source_commit") == out.source_commit &&
                    positive(build.at("build_number")) == out.build,
                "Release asset provenance does not match the manifest.");
        if (remote->contains("digest") && remote->at("digest").is_string())
            require(remote->at("digest") == "sha256:" + entry->at("sha256").get<std::string>(),
                    "Release asset digest does not match the manifest.");
        const auto local = Version::parse(installed.version), published = Version::parse(out.version);
        require(installed.build > 0, "Installed build information is unavailable.");
        if (published > local)
            out.status = Status::available;
        else if (published < local)
            out.status = Status::ahead;
        else if (out.build > installed.build)
            out.status = Status::available;
        else if (out.build < installed.build)
            out.status = Status::ahead;
        else {
            require(installed.source_commit == out.source_commit,
                    "The same version and build refer to different source commits.");
            out.status = Status::current;
        }
    } catch (const std::exception& error) {
        out.status = Status::unavailable;
        out.download_url.clear();
        out.error = error.what();
    }
    return out;
}
Release check(const Installed& installed, const Fetch& source) {
    bool network = false;
    Release out;
    try {
        const auto fetch = source ? source : Fetch{fetch_official};
        network = true;
        const auto text = fetch("https://api.github.com/repos/Koreapanda4444/LanLink/releases/latest", false);
        network = false;
        const auto latest = stable(parse(text));
        const auto tag = latest.at("tag_name").get<std::string>();
        const Json* manifest = nullptr;
        for (const auto& asset : latest.at("assets"))
            if (asset.at("name") == "release-manifest.json") {
                require(manifest == nullptr, "Duplicate release manifest.");
                manifest = &asset;
            }
        require(manifest, "Official release manifest is unavailable.");
        static_cast<void>(asset_url(*manifest, tag));
        const auto id = positive(manifest->at("id"));
        require(id > 0, "Invalid manifest asset ID.");
        network = true;
        const auto manifest_text =
            fetch("https://api.github.com/repos/Koreapanda4444/LanLink/releases/assets/" + std::to_string(id),
                  true);
#ifdef _WIN32
        constexpr std::string_view platform = "windows";
#elif defined(__APPLE__)
        constexpr std::string_view platform = "macos";
#else
        constexpr std::string_view platform = "linux";
#endif
#if defined(_M_ARM64) || defined(__aarch64__) || defined(__arm64__)
        constexpr std::string_view arch = "arm64";
#elif defined(_M_X64) || defined(__x86_64__)
        constexpr std::string_view arch = "x64";
#else
        constexpr std::string_view arch = "unsupported";
#endif
        return inspect(installed, text, manifest_text, platform, arch);
    } catch (const std::exception& error) {
        out.status = network ? Status::failed : Status::unavailable;
        out.error = error.what();
        return out;
    }
}
} // namespace lanlink::update
