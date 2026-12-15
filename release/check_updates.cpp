#include "lanlink/update/check.hpp"
#include "update_model.hpp"
#include <nlohmann/json.hpp>
#include <chrono>
#include <condition_variable>
#include <future>
#include <iostream>
#include <stdexcept>
#include <thread>
#include <tuple>
#ifndef _WIN32
#include "signal_guard.hpp"
#include <cerrno>
#include <sys/wait.h>
#include <unistd.h>
#endif
using namespace lanlink;
using Json = nlohmann::json;
namespace {
void expect(bool ok, const char* message) {
    if (!ok)
        throw std::runtime_error(message);
}
#ifndef _WIN32
void check_closed_socket_signal() {
    const auto child = fork();
    expect(child >= 0, "closed-socket check could not start");
    if (child == 0) {
        signal(SIGPIPE, SIG_DFL);
        sigset_t unblocked;
        sigemptyset(&unblocked);
        pthread_sigmask(SIG_SETMASK, &unblocked, nullptr);
        int descriptors[2];
        if (pipe(descriptors) != 0)
            _exit(2);
        close(descriptors[0]);
        {
            const update::detail::SignalGuard signals;
            if (write(descriptors[1], "x", 1) != -1 || errno != EPIPE)
                _exit(3);
        }
        close(descriptors[1]);
        sigset_t restored;
        pthread_sigmask(SIG_SETMASK, nullptr, &restored);
        _exit(sigismember(&restored, SIGPIPE) == 0 ? 0 : 4);
    }
    int status = 0;
    expect(waitpid(child, &status, 0) == child && WIFEXITED(status) && WEXITSTATUS(status) == 0,
           "closed update socket terminated the process or changed its signal mask");
}
#endif
std::pair<Json, Json> fixture(const std::string& version, std::uint64_t build) {
    const std::string source(40, 'a'), hash(64, 'b');
    const auto tag = "v" + version;
    Json release = {{"tag_name", tag},
                    {"html_url", "https://github.com/Koreapanda4444/LanLink/releases/tag/" + tag},
                    {"body", "기기 이름과 업데이트 확인"},
                    {"draft", false},
                    {"prerelease", false},
                    {"assets", Json::array()}};
    Json manifest = {
        {"version", version}, {"source_commit", source}, {"build_number", build}, {"assets", Json::array()}};
    unsigned id = 1;
    for (const auto& platform : {"windows", "linux", "macos"}) {
        const auto name =
            update::platform_package(version, platform, platform == std::string("macos") ? "arm64" : "x64");
        release["assets"].push_back(
            {{"id", id++},
             {"name", name},
             {"size", 1234},
             {"digest", "sha256:" + hash},
             {"browser_download_url",
              "https://github.com/Koreapanda4444/LanLink/releases/download/" + tag + "/" + name}});
        manifest["assets"].push_back({{"name", name},
                                      {"size_bytes", 1234},
                                      {"sha256", hash},
                                      {"build",
                                       {{"version", version},
                                        {"source_commit", source},
                                        {"system", platform == std::string("windows") ? "Windows"
                                                   : platform == std::string("macos") ? "Darwin"
                                                                                      : "Linux"},
                                        {"architecture", platform == std::string("macos") ? "arm64" : "x64"},
                                        {"build_number", build}}}});
    }
    release["assets"].push_back(
        {{"id", 99},
         {"name", "release-manifest.json"},
         {"size", 4096},
         {"browser_download_url",
          "https://github.com/Koreapanda4444/LanLink/releases/download/" + tag + "/release-manifest.json"}});
    return {release, manifest};
}
} // namespace
int main(int argc, char** argv) {
    if (argc == 2 && std::string_view(argv[1]) == "--online") {
        const auto result = update::check(update::installed_build());
        std::cout << "Official GitHub update status=" << static_cast<int>(result.status)
                  << " latest=" << result.version << " build=" << result.build
                  << " download=" << result.download_url << " error=" << result.error << '\n';
        return result.status == update::Status::failed || result.status == update::Status::unavailable ? 2
                                                                                                       : 0;
    }
    try {
#ifndef _WIN32
        check_closed_socket_signal();
#endif
        expect(!update::automatic_due(false, 0, 100000), "disabled automatic check ran");
        expect(update::automatic_due(true, 0, 100000), "first automatic check did not run");
        expect(!update::automatic_due(true, 100000, 186399) && update::automatic_due(true, 100000, 186400),
               "24-hour interval is wrong");
        expect(update::Version::parse("1.10.0") > update::Version::parse("1.9.0"),
               "semantic numeric ordering failed");
        for (const auto& version : {"1.1", "1.1.0.0", "01.1.0", "1.1.0-rc.1", "-1.0.0"}) {
            bool rejected = false;
            try {
                static_cast<void>(update::Version::parse(version));
            } catch (...) {
                rejected = true;
            }
            expect(rejected, "invalid stable version accepted");
        }
        auto [release, manifest] = fixture("1.10.0", 20);
        update::Installed local{"1.9.0", std::string(40, 'a'), 10};
        const auto inspect = [&](std::string_view platform = "windows", std::string_view arch = "x64") {
            return update::inspect(local, release.dump(), manifest.dump(), platform, arch);
        };
        expect(inspect().status == update::Status::available, "new version not offered");
        local.version = "1.10.0";
        local.build = 20;
        expect(inspect().status == update::Status::current, "equal release not recognized");
        local.build = 21;
        expect(inspect().status == update::Status::ahead, "newer installed build not recognized");
        local.build = 19;
        expect(inspect().status == update::Status::available, "newer public build not recognized");
        local.version = "1.11.0";
        local.build = 1;
        expect(inspect().status == update::Status::ahead, "older product offered as an update");
        local.version = "1.10.0";
        local.build = 20;
        local.source_commit = std::string(40, 'c');
        expect(inspect().status == update::Status::unavailable, "source conflict at equal build accepted");
        local.source_commit = std::string(40, 'a');
        expect(inspect("linux", "arm64").status == update::Status::unavailable,
               "unsupported platform offered a package");
        expect(inspect("macos", "arm64").download_url.ends_with("macos-arm64.zip"),
               "wrong native macOS package");
        expect(inspect("linux", "x64").download_url.ends_with("linux-x64.tar.gz"),
               "wrong native Linux package");
        release["assets"][0]["browser_download_url"] = "https://example.invalid/setup.exe";
        expect(inspect().status == update::Status::unavailable, "foreign asset accepted");
        std::tie(release, manifest) = fixture("1.10.0", 20);
        release["prerelease"] = true;
        expect(inspect().status == update::Status::unavailable, "candidate release accepted");
        std::tie(release, manifest) = fixture("1.10.0", 20);
        manifest["assets"][0]["build"]["source_commit"] = std::string(40, 'd');
        expect(inspect().status == update::Status::unavailable, "mismatched asset source accepted");
        expect(update::check(
                   local,
                   [](const auto&, bool) -> std::string {
                       throw std::runtime_error("fixture offline");
                   }).status == update::Status::failed,
               "request failure not distinguished");
        expect(update::check(local, [](const auto&, bool) { return std::string("{}"); }).status ==
                   update::Status::unavailable,
               "missing release metadata not distinguished");
        expect(update::official_url("https://api.github.com/repos/Koreapanda4444/LanLink/releases/latest"),
               "official API rejected");
        for (const auto& url :
             {"http://api.github.com/x", "https://api.github.com.evil/x", "https://user@api.github.com/x",
              "https://api.github.com:444/x", "https://example.invalid/x"})
            expect(!update::official_url(url, true), "untrusted URL accepted");
        std::mutex mutex;
        std::condition_variable cv;
        bool entered = false, finish = false, done = false;
        auto model = std::make_unique<ui::UpdateModel>([&](const auto&, bool) -> std::string {
            std::unique_lock lock(mutex);
            entered = true;
            cv.notify_all();
            cv.wait(lock, [&] { return finish; });
            done = true;
            cv.notify_all();
            throw std::runtime_error("fixture cancelled");
        });
        expect(model->request(), "background request did not start");
        {
            std::unique_lock lock(mutex);
            expect(cv.wait_for(lock, std::chrono::seconds(2), [&] { return entered; }),
                   "background request did not run");
        }
        expect(!model->request(), "duplicate request was started");
        const auto start = std::chrono::steady_clock::now();
        model.reset();
        expect(std::chrono::steady_clock::now() - start < std::chrono::milliseconds(200),
               "UI exit waited for the network");
        {
            std::unique_lock lock(mutex);
            finish = true;
            cv.notify_all();
            expect(cv.wait_for(lock, std::chrono::seconds(2), [&] { return done; }),
                   "detached worker did not settle");
        }
        std::this_thread::sleep_for(std::chrono::milliseconds(30));
        std::cout
            << "Updates: semantic/build ordering, provenance, platform assets, failures, redirects, closed sockets and nonblocking shutdown passed\n";
        return 0;
    } catch (const std::exception& error) {
        std::cerr << error.what() << '\n';
        return 1;
    }
}
