#include "quic_common.hpp"
#include "lanlink/core/logger.hpp"
#include "lanlink/protocol/codec.hpp"
#include <iomanip>
#include <memory>
#include <sstream>
#include <stdexcept>
#include <utility>

namespace lanlink::transport::quic_detail {
namespace {
struct PendingSend {
    PendingSend(std::vector<std::byte> encoded,
                const QUIC_API_TABLE* api_table,
                const HQUIC connection_handle,
                const bool shutdown, SendBudget::Ticket reservation)
        : bytes(std::move(encoded)),
          api(api_table),
          connection(connection_handle),
          shutdown_after_send(shutdown), ticket(std::move(reservation)) {
        buffer.Length = static_cast<std::uint32_t>(bytes.size());
        buffer.Buffer = reinterpret_cast<std::uint8_t*>(bytes.data());
    }

    std::vector<std::byte> bytes;
    QUIC_BUFFER buffer{};
    const QUIC_API_TABLE* api;
    HQUIC connection;
    bool shutdown_after_send;
    SendBudget::Ticket ticket;
};

struct PendingDatagram {
    PendingDatagram(std::vector<std::byte> encoded, SendBudget::Ticket reservation)
        : bytes(std::move(encoded)), ticket(std::move(reservation)) {
        buffer.Length = static_cast<std::uint32_t>(bytes.size());
        buffer.Buffer = reinterpret_cast<std::uint8_t*>(bytes.data());
    }

    std::vector<std::byte> bytes;
    QUIC_BUFFER buffer{};
    SendBudget::Ticket ticket;
};

}

std::string status_text(const QUIC_STATUS status) {
    std::ostringstream output;
    output << "0x" << std::hex << std::uppercase << static_cast<std::uint32_t>(status);
    return output.str();
}

[[noreturn]] void throw_status(const std::string& operation, const QUIC_STATUS status) {
    throw std::runtime_error(operation + " failed with " + status_text(status));
}

QUIC_BUFFER alpn_buffer() noexcept {
    return {
        static_cast<std::uint32_t>(protocol::protocol_alpn.size()),
        reinterpret_cast<std::uint8_t*>(const_cast<char*>(protocol::protocol_alpn.data())),
    };
}

QUIC_STATUS send_frame(const QUIC_API_TABLE* api,
                       const HQUIC stream,
                       const protocol::Frame& frame,
                       SendBudget& budget,
                       const HQUIC connection,
                       const bool shutdown_after_send) noexcept {
    try {
        if (frame.payload.size() > protocol::max_payload_size) {
            return QUIC_STATUS_INVALID_PARAMETER;
        }
        const bool control = frame.type != protocol::MessageType::network_packet_send &&
                             frame.type != protocol::MessageType::network_packet_forward;
        auto ticket = budget.reserve(protocol::frame_header_size + frame.payload.size(), control);
        if (!ticket) {
            return QUIC_STATUS_OUT_OF_MEMORY;
        }
        auto pending = std::make_unique<PendingSend>(
            protocol::encode_frame(frame), api, connection, shutdown_after_send, std::move(*ticket));
        auto* const raw = pending.release();
        const auto status = api->StreamSend(stream,
                                            &raw->buffer,
                                            1,
                                            QUIC_SEND_FLAG_NONE,
                                            raw);

        if (QUIC_FAILED(status)) {
            delete raw;
        }

        return status;
    } catch (...) {
        return QUIC_STATUS_OUT_OF_MEMORY;
    }
}

void complete_send(QUIC_STREAM_EVENT* event) noexcept {
    auto pending = std::unique_ptr<PendingSend>(
        static_cast<PendingSend*>(event->SEND_COMPLETE.ClientContext));

    if (pending && pending->shutdown_after_send && pending->connection != nullptr) {
        pending->api->ConnectionShutdown(pending->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
    }
}

QUIC_STATUS send_datagram(const QUIC_API_TABLE* api,
                          const HQUIC connection,
                          std::vector<std::byte> payload, SendBudget& budget) noexcept {
    try {
        auto ticket = budget.reserve(payload.size(), false);
        if (!ticket) {
            return QUIC_STATUS_OUT_OF_MEMORY;
        }
        auto pending = std::make_unique<PendingDatagram>(std::move(payload), std::move(*ticket));
        auto* const raw = pending.release();
        const auto status = api->DatagramSend(connection, &raw->buffer, 1,
                                              QUIC_SEND_FLAG_NONE, raw);
        if (QUIC_FAILED(status)) {
            delete raw;
        }
        return status;
    } catch (...) {
        return QUIC_STATUS_OUT_OF_MEMORY;
    }
}

void complete_datagram_send(const QUIC_CONNECTION_EVENT* event) noexcept {
    if (QUIC_DATAGRAM_SEND_STATE_IS_FINAL(event->DATAGRAM_SEND_STATE_CHANGED.State)) {
        delete static_cast<PendingDatagram*>(
            event->DATAGRAM_SEND_STATE_CHANGED.ClientContext);
    }
}

QUIC_STATUS enable_authenticated_connection(const QUIC_API_TABLE* api,
                                            const HQUIC connection,
                                            const std::chrono::milliseconds idle_timeout,
                                            const std::uint32_t keep_alive_interval_ms) noexcept {
    QUIC_SETTINGS settings{};
    settings.IdleTimeoutMs = static_cast<std::uint64_t>(idle_timeout.count());
    settings.IsSet.IdleTimeoutMs = TRUE;
    settings.KeepAliveIntervalMs = keep_alive_interval_ms;
    settings.IsSet.KeepAliveIntervalMs = TRUE;
    return api->SetParam(connection, QUIC_PARAM_CONN_SETTINGS, sizeof(settings), &settings);
}

void log_noexcept(core::Logger& logger,
                  const core::LogLevel level,
                  const std::string& message) noexcept {
    try {
        logger.log(level, message);
    } catch (...) {
    }
}

}
