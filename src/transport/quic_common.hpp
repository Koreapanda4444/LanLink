#pragma once

#include "lanlink/protocol/message.hpp"
#include "lanlink/transport/resource_limits.hpp"
#include <msquic.h>
#include <chrono>
#include <string>
#include <vector>

namespace lanlink::core { class Logger; enum class LogLevel; }
namespace lanlink::transport::quic_detail {
inline constexpr QUIC_UINT62 application_shutdown_code = 0;
inline constexpr QUIC_UINT62 authentication_shutdown_code = 1;

std::string status_text(QUIC_STATUS status);
[[noreturn]] void throw_status(const std::string& operation, QUIC_STATUS status);
QUIC_BUFFER alpn_buffer() noexcept;
QUIC_STATUS send_frame(const QUIC_API_TABLE* api, HQUIC stream, const protocol::Frame& frame,
    SendBudget& budget, HQUIC connection=nullptr, bool shutdown_after_send=false) noexcept;
void complete_send(QUIC_STREAM_EVENT* event) noexcept;
QUIC_STATUS send_datagram(const QUIC_API_TABLE* api, HQUIC connection,
    std::vector<std::byte> payload, SendBudget& budget) noexcept;
void complete_datagram_send(const QUIC_CONNECTION_EVENT* event) noexcept;
QUIC_STATUS enable_authenticated_connection(const QUIC_API_TABLE* api, HQUIC connection,
    std::chrono::milliseconds idle_timeout, std::uint32_t keep_alive_interval_ms) noexcept;
void log_noexcept(core::Logger& logger, core::LogLevel level, const std::string& message) noexcept;
}
