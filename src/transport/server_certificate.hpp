#pragma once
#include <openssl/x509.h>
#include <cstddef>
#include <span>
#include <string>
#include <string_view>

namespace lanlink::transport::detail {
std::string public_key_fingerprint(X509* certificate);
bool pinned_leaf_valid(X509* certificate,std::string_view host,std::string_view pin) noexcept;
bool pinned_chain_error_allowed(int error) noexcept;
bool verify_pinned_der(std::span<const std::byte> certificate,std::span<const std::byte> chain,
                       std::string_view host,std::string_view pin) noexcept;
}
