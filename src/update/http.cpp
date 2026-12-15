#include "lanlink/update/check.hpp"
#include <algorithm>
#include <array>
#include <charconv>
#include <chrono>
#include <memory>
#include <filesystem>
#include <stdexcept>
#include <string_view>
#ifdef _WIN32
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>
#include <winhttp.h>
#else
#include "signal_guard.hpp"
#include <openssl/ssl.h>
#include <sys/select.h>
#endif
namespace lanlink::update {
namespace {
struct Url {
    std::string host, path;
};
Url parse(const std::string& url) {
    if (!url.starts_with("https://") || url.size() > 8192 || url.find_first_of(" \r\n\t\\#@") != url.npos ||
        url.find('\0') != url.npos)
        throw std::runtime_error("Untrusted update URL.");
    const auto slash = url.find('/', 8);
    if (slash == url.npos)
        throw std::runtime_error("Invalid update URL.");
    return {url.substr(8, slash - 8), url.substr(slash)};
}
struct Response {
    unsigned status = 0;
    std::string body, location;
};
#ifndef _WIN32
std::string lower(std::string text) {
    std::transform(text.begin(), text.end(), text.begin(),
                   [](unsigned char c) { return static_cast<char>(c >= 'A' && c <= 'Z' ? c + 32 : c); });
    return text;
}
#endif
Response request(const Url& url, bool asset) {
#ifdef _WIN32
    using Handle = std::unique_ptr<void, decltype(&WinHttpCloseHandle)>;
    const auto wide = [](const std::string& s) { return std::wstring(s.begin(), s.end()); };
    Handle session(WinHttpOpen(L"LanLink-update/1", WINHTTP_ACCESS_TYPE_AUTOMATIC_PROXY,
                               WINHTTP_NO_PROXY_NAME, WINHTTP_NO_PROXY_BYPASS, 0),
                   WinHttpCloseHandle);
    if (!session || !WinHttpSetTimeouts(session.get(), 4000, 4000, 4000, 4000))
        throw std::runtime_error("Update HTTPS initialization failed.");
    Handle connection(WinHttpConnect(session.get(), wide(url.host).c_str(), 443, 0), WinHttpCloseHandle);
    if (!connection)
        throw std::runtime_error("Update HTTPS connection failed.");
    Handle message(WinHttpOpenRequest(connection.get(), L"GET", wide(url.path).c_str(), nullptr,
                                      WINHTTP_NO_REFERER, WINHTTP_DEFAULT_ACCEPT_TYPES, WINHTTP_FLAG_SECURE),
                   WinHttpCloseHandle);
    DWORD redirect = WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    const auto accept =
        asset ? L"Accept: application/octet-stream\r\n" : L"Accept: application/vnd.github+json\r\n";
    if (!message ||
        !WinHttpSetOption(message.get(), WINHTTP_OPTION_REDIRECT_POLICY, &redirect, sizeof(redirect)) ||
        !WinHttpSendRequest(message.get(), accept, static_cast<DWORD>(-1), WINHTTP_NO_REQUEST_DATA, 0, 0,
                            0) ||
        !WinHttpReceiveResponse(message.get(), nullptr))
        throw std::runtime_error("GitHub HTTPS request failed.");
    DWORD status = 0, size = sizeof(status);
    if (!WinHttpQueryHeaders(message.get(), WINHTTP_QUERY_STATUS_CODE | WINHTTP_QUERY_FLAG_NUMBER,
                             WINHTTP_HEADER_NAME_BY_INDEX, &status, &size, WINHTTP_NO_HEADER_INDEX))
        throw std::runtime_error("GitHub HTTP status unavailable.");
    Response result;
    result.status = status;
    if (status >= 300 && status < 400) {
        size = 0;
        WinHttpQueryHeaders(message.get(), WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX, nullptr,
                            &size, WINHTTP_NO_HEADER_INDEX);
        if (size == 0 || size > 32768)
            throw std::runtime_error("Invalid GitHub redirect.");
        std::wstring location(size / sizeof(wchar_t), L'\0');
        if (!WinHttpQueryHeaders(message.get(), WINHTTP_QUERY_LOCATION, WINHTTP_HEADER_NAME_BY_INDEX,
                                 location.data(), &size, WINHTTP_NO_HEADER_INDEX))
            throw std::runtime_error("GitHub redirect unavailable.");
        location.resize(wcslen(location.c_str()));
        result.location.reserve(location.size());
        for (const auto character : location) {
            if (character < 0x21 || character > 0x7e)
                throw std::runtime_error("Invalid GitHub redirect characters.");
            result.location.push_back(static_cast<char>(character));
        }
        return result;
    }
    std::array<char, 4096> bytes{};
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(10);
    for (;;) {
        DWORD n = 0;
        if (std::chrono::steady_clock::now() > deadline ||
            !WinHttpReadData(message.get(), bytes.data(), static_cast<DWORD>(bytes.size()), &n))
            throw std::runtime_error("GitHub response timed out.");
        if (!n)
            break;
        if (result.body.size() + n > 1024 * 1024)
            throw std::runtime_error("GitHub response exceeds the update limit.");
        result.body.append(bytes.data(), n);
    }
    return result;
#else
    const detail::SignalGuard signals;
    using Context = std::unique_ptr<SSL_CTX, decltype(&SSL_CTX_free)>;
    using Bio = std::unique_ptr<BIO, decltype(&BIO_free_all)>;
    Context context(SSL_CTX_new(TLS_client_method()), SSL_CTX_free);
    if (!context || SSL_CTX_set_default_verify_paths(context.get()) != 1)
        throw std::runtime_error("Update certificate trust store unavailable.");
    // vcpkg's compiled certificate path need not exist on the installed machine.
    // Add the platform CA bundle while retaining normal certificate and host checks.
    for (const auto* bundle :
         {"/etc/ssl/certs/ca-certificates.crt", "/etc/pki/tls/certs/ca-bundle.crt", "/etc/ssl/cert.pem"}) {
        std::error_code error;
        if (std::filesystem::is_regular_file(bundle, error))
            static_cast<void>(SSL_CTX_load_verify_file(context.get(), bundle));
    }
    SSL_CTX_set_verify(context.get(), SSL_VERIFY_PEER, nullptr);
    SSL_CTX_set_min_proto_version(context.get(), TLS1_2_VERSION);
    Bio bio(BIO_new_ssl_connect(context.get()), BIO_free_all);
    SSL* ssl = nullptr;
    if (!bio)
        throw std::runtime_error("Update TLS initialization failed.");
    BIO_get_ssl(bio.get(), &ssl);
    if (!ssl || SSL_set_tlsext_host_name(ssl, url.host.c_str()) != 1 ||
        SSL_set1_host(ssl, url.host.c_str()) != 1)
        throw std::runtime_error("Update TLS hostname validation failed.");
    const auto target = url.host + ":443";
    BIO_set_conn_hostname(bio.get(), target.c_str());
    BIO_set_nbio(bio.get(), 1);
    const auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(12);
    const auto retry = [&] {
        if (std::chrono::steady_clock::now() > deadline)
            throw std::runtime_error("GitHub HTTPS request timed out.");
        if (!BIO_should_retry(bio.get()))
            throw std::runtime_error("GitHub HTTPS request failed.");
        int fd = -1;
        BIO_get_fd(bio.get(), &fd);
        if (fd < 0 || fd >= FD_SETSIZE)
            throw std::runtime_error("GitHub update socket unavailable.");
        fd_set read, write;
        FD_ZERO(&read);
        FD_ZERO(&write);
        if (BIO_should_read(bio.get()))
            FD_SET(fd, &read);
        else
            FD_SET(fd, &write);
        timeval wait{0, 100000};
        static_cast<void>(select(fd + 1, &read, &write, nullptr, &wait));
    };
    while (BIO_do_connect(bio.get()) <= 0)
        retry();
    const auto outgoing = "GET " + url.path + " HTTP/1.0\r\nHost: " + url.host +
                          "\r\nUser-Agent: LanLink-update/1\r\nAccept: " +
                          (asset ? "application/octet-stream" : "application/vnd.github+json") +
                          "\r\nConnection: close\r\n\r\n";
    std::size_t offset = 0;
    while (offset < outgoing.size()) {
        const auto n =
            BIO_write(bio.get(), outgoing.data() + offset, static_cast<int>(outgoing.size() - offset));
        if (n <= 0)
            retry();
        else
            offset += static_cast<std::size_t>(n);
    }
    std::string raw;
    std::array<char, 4096> bytes{};
    for (;;) {
        const auto n = BIO_read(bio.get(), bytes.data(), static_cast<int>(bytes.size()));
        if (n > 0)
            raw.append(bytes.data(), static_cast<std::size_t>(n));
        else if (BIO_should_retry(bio.get()))
            retry();
        else if (n == 0)
            break;
        else
            throw std::runtime_error("GitHub response truncated.");
        if (raw.size() > 1024 * 1024 + 16384 || std::chrono::steady_clock::now() > deadline)
            throw std::runtime_error("GitHub response exceeds the update limit.");
    }
    const auto split = raw.find("\r\n\r\n");
    if (split == raw.npos || split > 16384 ||
        (!raw.starts_with("HTTP/1.0 ") && !raw.starts_with("HTTP/1.1 ")))
        throw std::runtime_error("Invalid GitHub HTTP response.");
    Response result;
    const auto status = std::from_chars(raw.data() + 9, raw.data() + 12, result.status);
    if (status.ec != std::errc{} || status.ptr != raw.data() + 12)
        throw std::runtime_error("Invalid GitHub status.");
    bool chunked = false;
    std::size_t expected = 0;
    bool sized = false;
    for (auto pos = raw.find("\r\n") + 2; pos < split;) {
        const auto end = raw.find("\r\n", pos);
        const auto colon = raw.find(':', pos);
        if (colon == raw.npos || colon >= end)
            throw std::runtime_error("Invalid GitHub headers.");
        const auto key = lower(raw.substr(pos, colon - pos));
        auto value = raw.substr(colon + 1, end - colon - 1);
        while (!value.empty() && value.front() == ' ')
            value.erase(0, 1);
        if (key == "location")
            result.location = value;
        if (key == "transfer-encoding") {
            if (lower(value) != "chunked")
                throw std::runtime_error("Unsupported HTTP encoding.");
            chunked = true;
        }
        if (key == "content-length") {
            const auto n = std::from_chars(value.data(), value.data() + value.size(), expected);
            if (sized || n.ec != std::errc{} || n.ptr != value.data() + value.size() ||
                expected > 1024 * 1024)
                throw std::runtime_error("Invalid GitHub content length.");
            sized = true;
        }
        pos = end + 2;
    }
    const auto body = std::string_view(raw).substr(split + 4);
    if (chunked) {
        if (sized)
            throw std::runtime_error("Ambiguous GitHub body length.");
        for (std::size_t pos = 0;;) {
            const auto end = body.find("\r\n", pos);
            if (end == body.npos)
                throw std::runtime_error("Truncated GitHub chunk.");
            const auto number = body.substr(pos, end - pos);
            std::size_t count = 0;
            const auto n = std::from_chars(number.data(), number.data() + number.size(), count, 16);
            if (n.ec != std::errc{} || n.ptr != number.data() + number.size() ||
                count > 1024 * 1024 - result.body.size())
                throw std::runtime_error("Invalid GitHub chunk.");
            pos = end + 2;
            if (count == 0)
                break;
            if (count > body.size() - pos || body.substr(pos + count, 2) != "\r\n")
                throw std::runtime_error("Truncated GitHub chunk.");
            result.body.append(body.substr(pos, count));
            pos += count + 2;
        }
    } else {
        if ((sized && expected != body.size()) || body.size() > 1024 * 1024)
            throw std::runtime_error("Incomplete GitHub body.");
        result.body = body;
    }
    return result;
#endif
}
} // namespace
bool official_url(std::string_view url, bool redirect) {
    try {
        const auto target = parse(std::string(url));
        return target.host == "api.github.com" ||
               (redirect && (target.host == "release-assets.githubusercontent.com" ||
                             target.host == "objects.githubusercontent.com"));
    } catch (...) {
        return false;
    }
}
std::string fetch_official(const std::string& url, bool asset) {
    auto current = url;
    for (unsigned attempt = 0; attempt < 4; ++attempt) {
        if (!official_url(current, attempt != 0))
            throw std::runtime_error("Untrusted update redirect.");
        const auto target = parse(current);
        const auto result = request(target, asset);
        if (result.status == 200)
            return result.body;
        if (asset && (result.status == 301 || result.status == 302 || result.status == 303 ||
                      result.status == 307 || result.status == 308)) {
            current = result.location;
            continue;
        }
        throw std::runtime_error("GitHub update request failed (HTTP " + std::to_string(result.status) +
                                 ").");
    }
    throw std::runtime_error("Too many GitHub update redirects.");
}
} // namespace lanlink::update
