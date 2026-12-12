#include "lanlink/transport/quic_version.hpp"
#include "lanlink/auth/relay_health.hpp"
#include "lanlink/transport/relay_pool.hpp"
#include "lanlink/transport/relay_bridge.hpp"
#include "lanlink/transport/quic.hpp"
#include "lanlink/protocol/ipv4_fanout.hpp"

#include "lanlink/auth/handshake.hpp"
#include "lanlink/auth/identity.hpp"
#include "lanlink/core/logger.hpp"
#include "lanlink/protocol/codec.hpp"
#include "lanlink/protocol/message.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/packet_messages.hpp"
#include "lanlink/protocol/stream_decoder.hpp"
#include "lanlink/relay/network_control_channel.hpp"
#include "lanlink/transport/reconnect.hpp"
#include "lanlink/transport/tls.hpp"
#include "server_certificate.hpp"

#ifdef _WIN32
#include "windows_certificate.hpp"
#endif

#include <msquic.h>

#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdlib>
#include <cstddef>
#include <cstdint>
#include <deque>
#include <functional>
#include <iomanip>
#include <memory>
#include <map>
#include <mutex>
#include <new>
#include <optional>
#include <sstream>
#include <span>
#include <stdexcept>
#include <string>
#include <string_view>
#include <thread>
#include <unordered_map>
#include <utility>
#include <variant>
#include <vector>

namespace lanlink::transport {
namespace {

constexpr QUIC_UINT62 application_shutdown_code = 0;
constexpr QUIC_UINT62 authentication_shutdown_code = 1;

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
                       const HQUIC connection = nullptr,
                       const bool shutdown_after_send = false) noexcept {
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

void clear_session_id(std::optional<auth::SessionId>& session_id) noexcept {
    if (session_id) {
        session_id->fill(std::byte{0});
        session_id.reset();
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

void validate_server_options(const QuicServerOptions& options) {
    if (options.max_connections == 0 || options.max_connections > 4096 ||
        options.max_tls_handshakes == 0 || options.max_tls_handshakes > options.max_connections ||
        options.control_requests_per_second == 0 || !options.health_requests_per_second || options.health_requests_per_second>1000) {
        throw std::invalid_argument("invalid relay resource limits");
    }
    if(options.upstream) {
        const auto& home=*options.upstream;
        if(home.host.empty() || !home.port || home.health_key==auth::PublicKey{} || home.authority!=options.authority ||
           home.protocol_version!=protocol::protocol_version || !home.capacity || options.health_identity_file.empty() ||
           (home.host==options.listen_host && home.port==options.port))throw std::invalid_argument("invalid regional authority configuration");
    }
    static_cast<void>(SendBudget(options.send_queue));
    if (options.listen_host.empty()) {
        throw std::invalid_argument("QUIC listen host is empty");
    }

    if (options.port == 0) {
        throw std::invalid_argument("QUIC listen port must be non-zero");
    }

    if (options.certificate_file.empty() || options.private_key_file.empty()) {
        throw std::invalid_argument("QUIC relay certificate and private key are required");
    }

    if (!options.upstream && options.auth_token_file.empty()) {
        throw std::invalid_argument("QUIC relay authentication token is required");
    }

    if (options.handshake_timeout <= std::chrono::milliseconds::zero() ||
        options.authentication_timeout <= std::chrono::milliseconds::zero() ||
        options.idle_timeout <= std::chrono::milliseconds::zero() ||
        options.keep_alive_interval_ms == 0 ||
        options.keep_alive_interval_ms >=
            static_cast<std::uint64_t>(options.idle_timeout.count())) {
        throw std::invalid_argument("invalid QUIC server timeout settings");
    }
}

void validate_client_options(const QuicClientOptions& options) {
    if (options.relay_host.empty()) {
        throw std::invalid_argument("QUIC relay host is empty");
    }

    if (options.port == 0) {
        throw std::invalid_argument("QUIC relay port must be non-zero");
    }

    if (options.identity_file.empty() || options.auth_token_file.empty()) {
        throw std::invalid_argument("QUIC client identity and authentication token are required");
    }

    if (options.handshake_timeout <= std::chrono::milliseconds::zero() ||
        options.authentication_timeout <= std::chrono::milliseconds::zero() ||
        options.idle_timeout <= std::chrono::milliseconds::zero() ||
        options.keep_alive_interval_ms == 0 ||
        options.keep_alive_interval_ms >=
            static_cast<std::uint64_t>(options.idle_timeout.count())) {
        throw std::invalid_argument("invalid QUIC client timeout settings");
    }

    if (options.reconnect_initial_delay <= std::chrono::milliseconds::zero() ||
        options.reconnect_maximum_delay < options.reconnect_initial_delay ||
        options.tcp_probe_interval <= std::chrono::milliseconds::zero()) {
        throw std::invalid_argument("invalid QUIC reconnect settings");
    }
}

}

class QuicRelayServer::Impl {
public:
    Impl(QuicServerOptions options,
         core::Logger& logger,
         relay::NetworkControlChannel* control_channel)
        : options_(std::move(options)),
          health_rate_(options_.health_requests_per_second),
          logger_(logger),
          control_channel_(control_channel) {
        validate_server_options(options_);
        if(!options_.upstream && !control_channel_)throw std::invalid_argument("standalone relay requires a control authority");

        try {
            auth_token_=std::make_unique<auth::AuthToken>(options_.upstream?
                auth::AuthToken::from_secret(auth::hex_encode(auth::random_nonce())):auth::AuthToken::load(options_.auth_token_file));
            if(!options_.health_identity_file.empty()) {
                if(options_.relay_id.empty() || options_.authority.empty())throw std::invalid_argument("regional relay identity is incomplete");
                health_identity_=std::make_unique<auth::DeviceIdentity>(auth::DeviceIdentity::load_or_create(options_.health_identity_file));
            }
            initialize();
        } catch (...) {
            release();
            throw;
        }
    }

    ~Impl() {
        stop();
        release();
    }

    void start() {
        std::lock_guard lock(lifecycle_mutex_);

        if (running_.load()) {
            return;
        }

        if (shutdown_started_) {
            throw std::logic_error("QUIC relay cannot be restarted after stop");
        }

        if (options_.enable_quic) {
            start_quic_listener();
        }
        try {
            tls_listener_->start();
        } catch (...) {
            if (listener_ != nullptr) {
                api_->ListenerClose(listener_);
                listener_ = nullptr;
            }
            throw;
        }

        running_.store(true);
        if(options_.device_allowed)revocation_monitor_=std::jthread([this](std::stop_token stop){
            while(!stop.stop_requested()) {
                {
                    std::lock_guard lock(active_control_streams_mutex_);
                    for(const auto& active:active_control_streams_) {
                        bool allowed=false;try{allowed=options_.device_allowed(active.device_id);}catch(...){}
                        if(allowed)continue;
                        if(active.tcp)active.tcp->stop();
                        else if(active.connection && active.context && !active.context->closed.load())api_->ConnectionShutdown(active.connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,authentication_shutdown_code);
                    }
                }
                for(unsigned n=0;n<10 && !stop.stop_requested();++n)std::this_thread::sleep_for(std::chrono::milliseconds(20));
            }
        });
        if(options_.upstream)authority_monitor_=std::jthread([this](std::stop_token stop){monitor_authority(stop);});
        log_noexcept(logger_, core::LogLevel::info,
                     "relay listening on TLS TCP" +
                         std::string(options_.enable_quic ? " and QUIC UDP " : " ") +
                         options_.listen_host + ":" + std::to_string(options_.port));
    }

    void enable_quic() {
        std::lock_guard lock(lifecycle_mutex_);
        if (!running_.load() || shutdown_started_) {
            throw std::logic_error("relay must be running to enable QUIC");
        }
        if (listener_ == nullptr) {
            start_quic_listener();
        }
    }

    void start_quic_listener() {
        QUIC_ADDR address{};
        if (!QuicAddrFromString(options_.listen_host.c_str(), options_.port, &address)) {
            throw std::invalid_argument("listen_host must be an IPv4 or IPv6 address");
        }
        auto status = api_->ListenerOpen(registration_, listener_callback, this, &listener_);

        if (QUIC_FAILED(status)) {
            listener_ = nullptr;
            throw_status("ListenerOpen", status);
        }

        auto alpn = alpn_buffer();
        status = api_->ListenerStart(listener_, &alpn, 1, &address);

        if (QUIC_FAILED(status)) {
            api_->ListenerClose(listener_);
            listener_ = nullptr;
            throw_status("ListenerStart", status);
        }

    }

    void stop() noexcept {
        std::lock_guard lock(lifecycle_mutex_);

        bridge_stopping_=true;
        revocation_monitor_.request_stop();if(revocation_monitor_.joinable())revocation_monitor_.join();
        authority_monitor_.request_stop();
        if(authority_monitor_.joinable())authority_monitor_.join();
        if (tls_listener_)tls_listener_->stop();
        if (listener_ != nullptr) {
            api_->ListenerClose(listener_);
            listener_ = nullptr;
        }

        running_.store(false);
        std::vector<std::shared_ptr<RelayBridge>> bridges;
        {std::lock_guard lock(bridges_mutex_);bridges=bridges_;}
        for(const auto& bridge:bridges)bridge->stop();
        for(const auto& bridge:bridges)bridge->join();

        if (!shutdown_started_ && registration_ != nullptr) {
            shutdown_started_ = true;
            api_->RegistrationShutdown(registration_,
                                       QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                       application_shutdown_code);
        }
    }

    [[nodiscard]] bool running() const noexcept {
        return running_.load();
    }

private:
    struct RegionalTarget {
        std::mutex mutex;HQUIC connection=nullptr,stream=nullptr;
        std::atomic<std::uint16_t> max_datagram=0;
        bool closed=false;SendBudget sends;
        explicit RegionalTarget(SendQueueLimits limits):sends(limits){}
    };
    std::shared_ptr<RelayBridge> make_bridge(RelayBridge::Delivery delivery,std::function<void()> closed) {
        std::lock_guard lock(bridges_mutex_);
        std::erase_if(bridges_,[](const auto& b){return b->finished();});
        if(bridge_stopping_.load() || !authority_verified_.load() || bridges_.size()>=options_.max_connections)
            throw std::runtime_error("regional authority unavailable or at capacity");
        auto bridge=std::make_shared<RelayBridge>(*options_.upstream,options_.handshake_timeout,
            options_.authentication_timeout,options_.send_queue,std::move(delivery),std::move(closed));
        bridges_.push_back(bridge);return bridge;
    }
    void monitor_authority(std::stop_token stop)noexcept {
        while(!stop.stop_requested() && !bridge_stopping_.load()) {
            try {
                const auto sample=probe_relay(*options_.upstream,std::chrono::seconds(2),bridge_stopping_);
                authority_rtt_us_=static_cast<std::uint32_t>((std::min)(sample.rtt.count(),std::int64_t{10'000'000}));
                authority_ready_=sample.health.ready;authority_verified_=true;
            }catch(const std::exception&) {
                authority_verified_=false;authority_ready_=false;
                std::vector<std::shared_ptr<RelayBridge>> bridges;
                {std::lock_guard lock(bridges_mutex_);bridges=bridges_;}
                for(const auto& bridge:bridges)bridge->stop();
            }
            for(unsigned n=0;n<50 && !stop.stop_requested() && !bridge_stopping_.load();++n)
                std::this_thread::sleep_for(std::chrono::milliseconds(100));
        }
    }
    struct ConnectionContext {
        ConnectionContext(Impl* owner_value, const HQUIC connection, SendBudget::Ticket slot)
            : owner(owner_value),
              handshake(*owner_value->auth_token_,
                        reinterpret_cast<std::uintptr_t>(connection),
                        auth::ServerHandshake::Clock::now() +
                            owner_value->options_.authentication_timeout, owner_value->options_.verify_device),
              sends(owner_value->options_.send_queue), admission(std::move(slot)),
              control_rate(owner_value->options_.control_requests_per_second) {
        }

        Impl* owner;
        std::mutex handshake_mutex;
        auth::ServerHandshake handshake;
        std::atomic_bool control_stream_started = false;
        std::atomic_bool closed = false;
        std::atomic<std::uint16_t> max_datagram_send_length = 0;
        SendBudget sends;
        SendBudget::Ticket admission;
        ControlRateLimit control_rate;
        std::shared_ptr<RelayBridge> bridge;
        std::shared_ptr<RegionalTarget> regional_target;
    };

    struct StreamContext {
        StreamContext(Impl* owner_value,
                      const HQUIC connection_value,
                      ConnectionContext* connection_context_value)
            : owner(owner_value),
              connection(connection_value),
              connection_context(connection_context_value) {
        }

        Impl* owner;
        HQUIC connection;
        ConnectionContext* connection_context;
        protocol::FrameStreamDecoder decoder;
    };

    struct ActiveControlStream {
        auth::DeviceId device_id{};
        HQUIC connection = nullptr;
        HQUIC stream = nullptr;
        ConnectionContext* context = nullptr;
        std::shared_ptr<TlsChannel> tcp;
    };

    struct TcpContext {
        TcpContext(Impl* owner, std::shared_ptr<TlsChannel> socket)
            : channel(std::move(socket)),
              handshake(*owner->auth_token_,
                        reinterpret_cast<std::uintptr_t>(channel.get()),
                        auth::ServerHandshake::Clock::now() +
                            owner->options_.authentication_timeout, owner->options_.verify_device),
              control_rate(owner->options_.control_requests_per_second) {}

        std::shared_ptr<TlsChannel> channel;
        auth::ServerHandshake handshake;
        bool rejected = false;
        ControlRateLimit control_rate;
        std::shared_ptr<RelayBridge> bridge;
    };

    bool register_control_stream(ConnectionContext* const context,
                                 const HQUIC connection,
                                 const HQUIC stream,
                                 const auth::DeviceId& device_id) {
        std::lock_guard lock(active_control_streams_mutex_);

        if (context->closed.load()) {
            return false;
        }

        for (auto it = active_control_streams_.begin();
             it != active_control_streams_.end();) {
            if (it->device_id != device_id) {
                ++it;
            } else if (it->tcp) {
                it->tcp->stop();
                it = active_control_streams_.erase(it);
            } else {
                return false;
            }
        }

        active_control_streams_.push_back({device_id, connection, stream, context, nullptr});
        return true;
    }

    bool register_tcp(const std::shared_ptr<TlsChannel>& channel,
                      const auth::DeviceId& device_id) {
        std::lock_guard lock(active_control_streams_mutex_);
        if (std::any_of(active_control_streams_.begin(), active_control_streams_.end(),
                        [&](const auto& active) { return active.device_id == device_id; })) {
            return false;
        }
        active_control_streams_.push_back({device_id, nullptr, nullptr, nullptr, channel});
        return true;
    }

    protocol::Frame health_response(const protocol::Frame& request) {
        const bool accounting=request.payload.size()==auth::nonce_size+1 && request.payload.back()==std::byte{2};
        if(!health_identity_ || !request.request_id || (request.payload.size()!=auth::nonce_size && !accounting))
            throw std::runtime_error("relay health endpoint is unavailable or malformed");
        {std::lock_guard lock(health_mutex_);if(!health_rate_.allow())throw std::runtime_error("relay health rate limit");}
        auth::RelayHealth health;std::copy_n(request.payload.begin(),auth::nonce_size,health.nonce.begin());
        health.relay_id=options_.relay_id;health.authority=options_.authority;health.capacity=static_cast<std::uint32_t>(options_.max_connections);
        health.issued_ms=static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
        health.uptime_ms=static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now()-started_at_).count());
        {std::lock_guard lock(active_control_streams_mutex_);health.active_connections=static_cast<std::uint32_t>(active_control_streams_.size());}
        health.forwarded_packets=forwarded_packets_.load();health.forwarded_bytes=forwarded_bytes_.load();health.dropped_packets=dropped_packets_.load();
        if(options_.upstream) {
            std::lock_guard lock(bridges_mutex_);
            health.active_connections=static_cast<std::uint32_t>(std::count_if(bridges_.begin(),bridges_.end(),[](const auto& b){return b->authenticated() && !b->finished();}));
            health.upstream_rtt_us=authority_rtt_us_.load();
        }
        if(accounting && control_channel_) {
            health.accounting_available=true;
            const auto metrics=control_channel_->forwarding_metrics();
            health.admitted_deliveries=metrics.admitted_deliveries;health.admitted_bytes=metrics.admitted_bytes;
            health.quota_rejections=metrics.quota_rejections;health.control_rejections=metrics.control_rejections;
        }
        health.ready=running_.load() && health.active_connections<health.capacity &&
            (!options_.upstream || (authority_verified_.load() && authority_ready_.load()));
        return {protocol::MessageType::relay_health_result,request.request_id,auth::sign_relay_health(health,*health_identity_)};
    }

    void handle_tcp_frame(TcpContext& context, const protocol::Frame& frame) {
        if(options_.upstream) {
            if(!context.bridge && frame.type==protocol::MessageType::relay_health_request) {
                if(!context.channel->enqueue(health_response(frame)))throw std::runtime_error("health backpressure");
                context.rejected=true;return;
            }
            if(!context.bridge) {
                const std::weak_ptr<TlsChannel> weak=context.channel;
                context.bridge=make_bridge([this,weak](const protocol::Frame& reply){
                    if(auto channel=weak.lock()) {
                        const bool accepted=channel->enqueue(reply);
                        if(reply.type==protocol::MessageType::network_packet_forward) {
                            if(accepted){forwarded_packets_.fetch_add(1);forwarded_bytes_.fetch_add(reply.payload.size());}else note_packet_drop();
                        }
                        return accepted;
                    }
                    return false;
                },[]{}); // The listener drains queued replies when the upstream finishes.
            }
            if(frame.type!=protocol::MessageType::network_packet_send && !context.control_rate.allow())throw std::runtime_error("regional control rate exceeded");
            if(!context.bridge->send(frame))throw std::runtime_error("regional upstream backpressure");
            return;
        }
        if (context.handshake.expire()) {
            throw std::runtime_error("TLS TCP authentication expired");
        }
        if(context.handshake.authenticated() && options_.device_allowed && !options_.device_allowed(context.handshake.device_id()))throw std::runtime_error("Device access revoked");
        if(frame.type==protocol::MessageType::device_register_request && !context.handshake.authenticated()) {
            if(!options_.register_device || !frame.request_id || !context.control_rate.allow())throw std::runtime_error("Device registration unavailable");
            if(!context.channel->enqueue({protocol::MessageType::device_register_result,frame.request_id,options_.register_device(frame.payload)}))throw std::runtime_error("Registration response queue overflow");
            context.rejected=true;return;
        }
        if (!context.handshake.authenticated()) {
            if(frame.type==protocol::MessageType::relay_health_request) {
                if(!context.channel->enqueue(health_response(frame)))throw std::runtime_error("relay health response backpressure");
                context.rejected=true;return;
            }
            protocol::Frame reply;
            if (frame.type == protocol::MessageType::client_hello) {
                reply = context.handshake.handle_hello(frame);
            } else if (frame.type == protocol::MessageType::client_auth) {
                reply = context.handshake.handle_proof(frame);
                context.rejected = context.handshake.rejected();
            } else {
                throw std::runtime_error("unexpected TLS TCP authentication frame");
            }
            if (!context.channel->enqueue(reply)) {
                throw std::runtime_error("TLS TCP authentication response queue overflow");
            }
            if (context.handshake.authenticated()) {
                if (!register_tcp(context.channel, context.handshake.device_id())) {
                    throw std::runtime_error("duplicate TLS TCP device connection");
                }
                const auto events = control_channel_->note_authenticated(
                    context.handshake.device_id(), context.handshake.session_id(),
                    context.handshake.signed_device_key());
                route_control_events(events);
            }
            return;
        }
        if (frame.type == protocol::MessageType::network_packet_send) {
            if (frame.request_id != 0) {
                throw std::runtime_error("encrypted packet request id must be zero");
            }
            const auto routed = control_channel_->route_encrypted_packet(
                context.handshake.device_id(), frame.payload);
            for (const auto& delivery : routed) {
                route_encrypted_packet(delivery);
            }
            return;
        }
        if (!context.control_rate.allow()) {
            throw std::runtime_error("TLS TCP control request rate exceeded");
        }
        auto result = control_channel_->handle_authenticated(context.handshake.device_id(), frame);
        if (!context.channel->enqueue(result.response)) {
            throw std::runtime_error("TLS TCP control response queue overflow");
        }
        route_control_events(result.events);
    }

    void close_tcp(const TcpContext& context) noexcept {
        if(context.bridge){context.bridge->stop();return;}
        if (!context.handshake.authenticated()) {
            return;
        }
        {
            std::lock_guard lock(active_control_streams_mutex_);
            std::erase_if(active_control_streams_,
                          [&](const auto& entry) {
                              return entry.tcp == context.channel;
                          });
        }
        try {
            route_control_events(control_channel_->note_disconnected(
                context.handshake.device_id(), context.handshake.session_id()));
        } catch (const std::exception&) {
            log_noexcept(logger_, core::LogLevel::warning,
                         "TLS TCP peer cleanup failed");
        }
    }

    void close_control_stream(const HQUIC stream, const bool app_close) noexcept {
        std::lock_guard lock(active_control_streams_mutex_);
        std::erase_if(active_control_streams_, [stream](const auto& active) {
            return active.stream == stream;
        });

        if (!app_close) {
            api_->StreamClose(stream);
        }
    }

    void route_control_events(const std::vector<relay::RoutedControlFrame>& events) noexcept {
        std::lock_guard lock(active_control_streams_mutex_);

        for (const auto& routed : events) {
            for (const auto& active : active_control_streams_) {
                if (active.device_id != routed.recipient_device_id) {
                    continue;
                }

                const auto delivered = active.tcp
                    ? active.tcp->enqueue(routed.frame)
                    : QUIC_SUCCEEDED(send_frame(api_, active.stream, routed.frame, active.context->sends));
                if (!delivered) {
                    if (active.tcp) {
                        active.tcp->stop();
                    } else {
                        api_->ConnectionShutdown(active.connection,
                            QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, application_shutdown_code);
                    }
                    log_noexcept(logger_,
                                 core::LogLevel::warning,
                                 "network event send failed");
                }
            }
        }
    }

    void route_encrypted_packet(const relay::RoutedEncryptedPacket& routed) noexcept {
        try {
            auto payload = protocol::encode_forwarded_network_packet(routed.delivery);
            const auto payload_size=payload.size();
            std::lock_guard lock(active_control_streams_mutex_);
            for (const auto& active : active_control_streams_) {
                if (active.device_id != routed.recipient_device_id) {
                    continue;
                }
                if (active.tcp) {
                    if (!active.tcp->enqueue(
                            {protocol::MessageType::network_packet_forward, 0,
                             std::move(payload)})) {
                        note_packet_drop();
                    } else {forwarded_packets_.fetch_add(1);forwarded_bytes_.fetch_add(payload_size);}
                    break;
                }
                const auto max_length = active.context->max_datagram_send_length.load();
                const auto status = max_length != 0 && payload.size() <= max_length
                    ? send_datagram(api_, active.connection, std::move(payload), active.context->sends)
                    : send_frame(api_, active.stream,
                        {protocol::MessageType::network_packet_forward, 0,
                         std::move(payload)}, active.context->sends);
                if (QUIC_FAILED(status)) {
                    note_packet_drop();
                } else {forwarded_packets_.fetch_add(1);forwarded_bytes_.fetch_add(payload_size);}
                break;
            }
        } catch (const std::exception&) {
            log_noexcept(logger_, core::LogLevel::warning,
                         "encrypted packet forwarding failed");
        }
    }

    void initialize() {
        admissions_ = std::make_shared<SendBudget>(SendQueueLimits{
            options_.max_connections, options_.max_connections, 0, 0});
        auto status = MsQuicOpen2(&api_);

        if (QUIC_FAILED(status)) {
            api_ = nullptr;
            throw_status("MsQuicOpen2", status);
        }

        require_secure_quic(api_);

        const QUIC_REGISTRATION_CONFIG registration_config{
            "lanlink-relay",
            QUIC_EXECUTION_PROFILE_LOW_LATENCY,
        };
        status = api_->RegistrationOpen(&registration_config, &registration_);

        if (QUIC_FAILED(status)) {
            registration_ = nullptr;
            throw_status("RegistrationOpen", status);
        }

        QUIC_SETTINGS settings{};
        settings.HandshakeIdleTimeoutMs =
            static_cast<std::uint64_t>(options_.handshake_timeout.count());
        settings.IsSet.HandshakeIdleTimeoutMs = TRUE;
        settings.IdleTimeoutMs = static_cast<std::uint64_t>((options_.upstream?options_.idle_timeout:options_.authentication_timeout).count());
        if(options_.upstream){settings.KeepAliveIntervalMs=options_.keep_alive_interval_ms;settings.IsSet.KeepAliveIntervalMs=TRUE;}
        settings.IsSet.IdleTimeoutMs = TRUE;
        settings.PeerBidiStreamCount = 1;
        settings.IsSet.PeerBidiStreamCount = TRUE;
        settings.DatagramReceiveEnabled = TRUE;
        settings.IsSet.DatagramReceiveEnabled = TRUE;

        auto alpn = alpn_buffer();
        status = api_->ConfigurationOpen(registration_,
                                         &alpn,
                                         1,
                                         &settings,
                                         sizeof(settings),
                                         nullptr,
                                         &configuration_);

        if (QUIC_FAILED(status)) {
            configuration_ = nullptr;
            throw_status("ConfigurationOpen", status);
        }

        QUIC_CREDENTIAL_CONFIG credentials{};
        credentials.Flags = QUIC_CREDENTIAL_FLAG_NONE;
#ifdef _WIN32
        certificate_ = std::make_unique<SchannelCertificate>(
            options_.certificate_file, options_.private_key_file);
        credentials.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_CONTEXT;
        credentials.CertificateContext = certificate_->context();
#else
        const auto certificate_path = options_.certificate_file.string();
        const auto private_key_path = options_.private_key_file.string();
        QUIC_CERTIFICATE_FILE certificate{
            private_key_path.c_str(),
            certificate_path.c_str(),
        };
        credentials.Type = QUIC_CREDENTIAL_TYPE_CERTIFICATE_FILE;
        credentials.CertificateFile = &certificate;
#endif
        status = api_->ConfigurationLoadCredential(configuration_, &credentials);

        if (QUIC_FAILED(status)) {
            throw_status("ConfigurationLoadCredential", status);
        }
        tls_listener_ = std::make_unique<TlsListener>(
            options_.listen_host, options_.port, options_.certificate_file,
            options_.private_key_file, options_.handshake_timeout,
            [this](std::shared_ptr<TlsChannel> channel) {
                auto context = std::make_shared<TcpContext>(this, channel);
                return TlsListener::Handler{
                    [this, context](const protocol::Frame& frame) {
                        handle_tcp_frame(*context, frame);
                    },
                    [this,context] {
                        if(context->handshake.authenticated() && options_.device_allowed && !options_.device_allowed(context->handshake.device_id()))return false;
                        return (context->bridge?(!context->bridge->finished() || context->channel->pending_output()):!context->handshake.expire()) &&
                               (!context->rejected || context->channel->pending_output());
                    },
                    [this, context] { close_tcp(*context); },
                };
            }, TlsListenerLimits{options_.max_connections, options_.max_tls_handshakes,
                                 options_.send_queue, admissions_});
    }

    void release() noexcept {
        if (configuration_ != nullptr && api_ != nullptr) {
            api_->ConfigurationClose(configuration_);
            configuration_ = nullptr;
        }

        if (registration_ != nullptr && api_ != nullptr) {
            api_->RegistrationClose(registration_);
            registration_ = nullptr;
        }

        if (api_ != nullptr) {
            MsQuicClose(api_);
            api_ = nullptr;
        }
#ifdef _WIN32
        certificate_.reset();
#endif
    }

    static QUIC_STATUS QUIC_API listener_callback(HQUIC,
                                                   void* context,
                                                   QUIC_LISTENER_EVENT* event) {
        try {
            return static_cast<Impl*>(context)->on_listener_event(event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    static QUIC_STATUS QUIC_API connection_callback(HQUIC connection,
                                                     void* context,
                                                     QUIC_CONNECTION_EVENT* event) {
        try {
            auto* connection_context = static_cast<ConnectionContext*>(context);
            return connection_context->owner->on_connection_event(
                connection, connection_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    static QUIC_STATUS QUIC_API stream_callback(HQUIC stream,
                                                 void* context,
                                                 QUIC_STREAM_EVENT* event) {
        try {
            auto* stream_context = static_cast<StreamContext*>(context);
            return stream_context->owner->on_stream_event(stream, stream_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    QUIC_STATUS on_listener_event(QUIC_LISTENER_EVENT* event) {
        if (event->Type != QUIC_LISTENER_EVENT_NEW_CONNECTION) {
            return QUIC_STATUS_SUCCESS;
        }

        auto admission = admissions_->reserve(1, true);
        if (!admission) {
            return QUIC_STATUS_CONNECTION_REFUSED;
        }
        auto context = std::unique_ptr<ConnectionContext>(new (std::nothrow) ConnectionContext(
            this, event->NEW_CONNECTION.Connection, std::move(*admission)));

        if (!context) {
            return QUIC_STATUS_OUT_OF_MEMORY;
        }

        auto* const raw_context = context.release();
        api_->SetCallbackHandler(
            event->NEW_CONNECTION.Connection,
            reinterpret_cast<void*>(
                static_cast<QUIC_CONNECTION_CALLBACK_HANDLER>(connection_callback)),
            raw_context);
        const auto status = api_->ConnectionSetConfiguration(
            event->NEW_CONNECTION.Connection, configuration_);

        if (QUIC_FAILED(status)) {
            api_->ConnectionClose(event->NEW_CONNECTION.Connection);
            delete raw_context;
            return status;
        }

        return QUIC_STATUS_SUCCESS;
    }

    QUIC_STATUS on_connection_event(HQUIC connection,
                                    ConnectionContext* context,
                                    QUIC_CONNECTION_EVENT* event) {
        switch (event->Type) {
            case QUIC_CONNECTION_EVENT_CONNECTED:
                log_noexcept(logger_, core::LogLevel::info, "QUIC client connected");
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
                log_noexcept(logger_,
                             core::LogLevel::warning,
                             "QUIC client transport shutdown: " +
                                 status_text(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status));
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
                log_noexcept(logger_, core::LogLevel::info, "QUIC client disconnected");
                break;
            case QUIC_CONNECTION_EVENT_PEER_STREAM_STARTED: {
                if (context->control_stream_started.exchange(true)) {
                    log_noexcept(logger_,
                                 core::LogLevel::warning,
                                 "duplicate authentication stream rejected");
                    api_->ConnectionShutdown(connection,
                                             QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                             authentication_shutdown_code);
                    break;
                }

                auto stream_context = std::unique_ptr<StreamContext>(
                    new (std::nothrow) StreamContext(this, connection, context));

                if (!stream_context) {
                    api_->ConnectionShutdown(connection,
                                             QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                             authentication_shutdown_code);
                    return QUIC_STATUS_OUT_OF_MEMORY;
                }

                auto* const raw_stream_context = stream_context.release();
                api_->SetCallbackHandler(
                    event->PEER_STREAM_STARTED.Stream,
                    reinterpret_cast<void*>(
                        static_cast<QUIC_STREAM_CALLBACK_HANDLER>(stream_callback)),
                    raw_stream_context);
                break;
            }
            case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
                if(context->regional_target)context->regional_target->max_datagram=event->DATAGRAM_STATE_CHANGED.SendEnabled?event->DATAGRAM_STATE_CHANGED.MaxSendLength:0;
                context->max_datagram_send_length.store(
                    event->DATAGRAM_STATE_CHANGED.SendEnabled
                        ? event->DATAGRAM_STATE_CHANGED.MaxSendLength : 0);
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED: {
                if (context->closed.load()) {
                    break;
                }
                if(options_.upstream) {
                    if(context->bridge && context->bridge->authenticated()) {
                        const auto* buffer=event->DATAGRAM_RECEIVED.Buffer;
                        const auto* bytes=reinterpret_cast<const std::byte*>(buffer->Buffer);
                        if(!context->bridge->send({protocol::MessageType::network_packet_send,0,{bytes,bytes+buffer->Length}}))note_packet_drop();
                    }
                    break;
                }
                auth::DeviceId actor{};
                {
                    std::lock_guard lock(context->handshake_mutex);
                    if (!context->handshake.authenticated()) {
                        break;
                    }
                    actor = context->handshake.device_id();
                }
                if(options_.device_allowed && !options_.device_allowed(actor)) {
                    api_->ConnectionShutdown(connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,authentication_shutdown_code);break;
                }
                try {
                    const auto* buffer = event->DATAGRAM_RECEIVED.Buffer;
                    const auto payload = std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(buffer->Buffer),
                        buffer->Length);
                    const auto routed = control_channel_->route_encrypted_packet(actor, payload);
                    for (const auto& delivery : routed) {
                        route_encrypted_packet(delivery);
                    }
                } catch (const std::exception&) {
                    log_noexcept(logger_, core::LogLevel::warning,
                                 "invalid encrypted datagram discarded");
                }
                break;
            }
            case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
                complete_datagram_send(event);
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE: {
                if(context->regional_target){std::lock_guard lock(context->regional_target->mutex);context->regional_target->closed=true;context->regional_target->connection=nullptr;context->regional_target->stream=nullptr;}
                if(context->bridge)context->bridge->stop();
                {
                    std::lock_guard lock(active_control_streams_mutex_);
                    context->closed.store(true);
                    std::erase_if(active_control_streams_, [connection](const auto& active) {
                        return active.connection == connection;
                    });
                }

                std::optional<std::pair<auth::DeviceId, auth::SessionId>> closed_identity;
                {
                    std::lock_guard lock(context->handshake_mutex);
                    if (context->handshake.authenticated()) {
                        closed_identity = std::make_pair(context->handshake.device_id(),
                                                         context->handshake.session_id());
                    }
                    context->handshake.close();
                }

                if (closed_identity) {
                    try {
                        route_control_events(control_channel_->note_disconnected(
                            closed_identity->first, closed_identity->second));
                    } catch (const std::exception& error) {
                        log_noexcept(logger_, core::LogLevel::warning,
                                     "device key removal failed: " +
                                         std::string(error.what()));
                    }
                }

                api_->ConnectionClose(connection);
                delete context;
                break;
            }
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    QUIC_STATUS on_stream_event(HQUIC stream,
                                StreamContext* context,
                                QUIC_STREAM_EVENT* event) {
        switch (event->Type) {
            case QUIC_STREAM_EVENT_RECEIVE:
                for (std::uint32_t index = 0; index < event->RECEIVE.BufferCount; ++index) {
                    const auto& input = event->RECEIVE.Buffers[index];

                    try {
                        bool authentication_expired = false;

                        {
                            std::lock_guard lock(
                                context->connection_context->handshake_mutex);
                            authentication_expired =
                                context->connection_context->handshake.expire();
                        }

                        if (authentication_expired && !options_.upstream) {
                            log_noexcept(logger_,
                                         core::LogLevel::warning,
                                         "relay authentication deadline expired");
                            api_->ConnectionShutdown(context->connection,
                                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                     authentication_shutdown_code);
                            return QUIC_STATUS_SUCCESS;
                        }

                        const auto frames = context->decoder.push(std::span<const std::byte>(
                            reinterpret_cast<const std::byte*>(input.Buffer), input.Length));

                        for (const auto& frame : frames) {
                            if(options_.upstream) {
                                auto* connection=context->connection_context;
                                if(!connection->bridge) {
                                    auto target=std::make_shared<RegionalTarget>(options_.send_queue);
                                    target->connection=context->connection;target->stream=stream;target->max_datagram=connection->max_datagram_send_length.load();
                                    connection->regional_target=target;
                                    connection->bridge=make_bridge([this,target](const protocol::Frame& reply){
                                        std::lock_guard lock(target->mutex);
                                        if(target->closed || !target->stream)return false;
                                        const bool data=reply.type==protocol::MessageType::network_packet_forward;
                                        const auto limit=target->max_datagram.load();
                                        const auto status=data && limit && reply.payload.size()<=limit?
                                            send_datagram(api_,target->connection,reply.payload,target->sends):send_frame(api_,target->stream,reply,target->sends);
                                        if(data){if(QUIC_SUCCEEDED(status)){forwarded_packets_.fetch_add(1);forwarded_bytes_.fetch_add(reply.payload.size());}else note_packet_drop();}
                                        return QUIC_SUCCEEDED(status);
                                    },[this,target]{
                                        std::lock_guard lock(target->mutex);
                                        if(!target->closed && target->connection)api_->ConnectionShutdown(target->connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                                    });
                                }
                                if(frame.type!=protocol::MessageType::network_packet_send && !connection->control_rate.allow())throw std::runtime_error("regional control rate exceeded");
                                if(!connection->bridge->send(frame))throw std::runtime_error("regional upstream backpressure");
                                continue;
                            }
                            auth::DeviceId actor{};
                            bool authenticated = false;

                            {
                                std::lock_guard lock(
                                    context->connection_context->handshake_mutex);
                                auto& handshake = context->connection_context->handshake;
                                authenticated = handshake.authenticated();

                                if (authenticated) {
                                    actor = handshake.device_id();
                                }
                            }

                            if (authenticated) {
                                handle_control_frame(stream, context->connection_context, actor, frame);
                            } else {
                                handle_auth_frame(stream, context, frame);
                            }
                        }
                    } catch (const std::exception& error) {
                        log_noexcept(logger_,
                                     core::LogLevel::warning,
                                     "invalid authentication stream: " +
                                         std::string(error.what()));
                        api_->ConnectionShutdown(context->connection,
                                                 QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                 authentication_shutdown_code);
                        return QUIC_STATUS_SUCCESS;
                    }
                }
                break;
            case QUIC_STREAM_EVENT_SEND_COMPLETE:
                complete_send(event);
                break;
            case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
            case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
            case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
                api_->ConnectionShutdown(context->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
                break;
            case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
                if(auto target=context->connection_context->regional_target){std::lock_guard lock(target->mutex);target->stream=nullptr;}
                if(context->connection_context->bridge)context->connection_context->bridge->stop();
                close_control_stream(stream, event->SHUTDOWN_COMPLETE.AppCloseInProgress);
                delete context;
                break;
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    void handle_auth_frame(const HQUIC stream,
                           StreamContext* context,
                           const protocol::Frame& frame) {
        protocol::Frame response;
        bool shutdown_after_send = false;
        bool authenticated = false;
        auth::DeviceId authenticated_device_id{};
        auth::SessionId authenticated_session_id{};
        auth::SignedDeviceKey signed_key;
        std::string device_id;

        {
            std::lock_guard lock(context->connection_context->handshake_mutex);
            auto& handshake = context->connection_context->handshake;

            if (frame.type == protocol::MessageType::client_hello) {
                response = handshake.handle_hello(frame);
            } else if (frame.type == protocol::MessageType::client_auth) {
                response = handshake.handle_proof(frame);
                shutdown_after_send = handshake.rejected();
                authenticated = handshake.authenticated();

                if (authenticated) {
                    authenticated_device_id = handshake.device_id();
                    authenticated_session_id = handshake.session_id();
                    signed_key = handshake.signed_device_key();
                    device_id = handshake.device_id_hex();
                }
            } else {
                throw std::runtime_error("unexpected frame before authentication");
            }
        }

        if (frame.type == protocol::MessageType::client_auth) {
            if (authenticated) {
                const auto settings_status = enable_authenticated_connection(
                    api_,
                    context->connection,
                    options_.idle_timeout,
                    options_.keep_alive_interval_ms);

                if (QUIC_FAILED(settings_status)) {
                    throw std::runtime_error("authenticated connection settings failed: " +
                                             status_text(settings_status));
                }

                log_noexcept(logger_,
                             core::LogLevel::info,
                             "device authenticated: " + device_id);
            } else {
                log_noexcept(logger_, core::LogLevel::warning, "device authentication rejected");
            }
        }

        const auto status = send_frame(api_,
                                       stream,
                                       response,
                                       context->connection_context->sends,
                                       context->connection,
                                       shutdown_after_send);

        if (QUIC_FAILED(status)) {
            throw std::runtime_error("authentication response send failed: " +
                                     status_text(status));
        }

        if (authenticated &&
            !register_control_stream(context->connection_context,
                                     context->connection,
                                     stream,
                                     authenticated_device_id)) {
            throw std::runtime_error("authentication connection already closed");
        }
        if (authenticated) {
            std::vector<relay::RoutedControlFrame> key_events;
            {
                std::lock_guard lock(active_control_streams_mutex_);
                if (context->connection_context->closed.load()) {
                    throw std::runtime_error("authentication connection already closed");
                }
                key_events = control_channel_->note_authenticated(
                    authenticated_device_id, authenticated_session_id, signed_key);
            }
            route_control_events(key_events);
        }
    }

    void handle_control_frame(const HQUIC stream,
                              ConnectionContext* context,
                              const auth::DeviceId& actor,
                              const protocol::Frame& frame) {
        if(options_.device_allowed && !options_.device_allowed(actor))throw std::runtime_error("Device access revoked");
        if (frame.type == protocol::MessageType::network_packet_send) {
            if (frame.request_id != 0) {
                throw std::runtime_error("encrypted packet request id must be zero");
            }
            const auto routed = control_channel_->route_encrypted_packet(actor, frame.payload);
            for (const auto& delivery : routed) {
                route_encrypted_packet(delivery);
            }
            return;
        }
        if (!context->control_rate.allow()) {
            throw std::runtime_error("QUIC control request rate exceeded");
        }
        if(options_.device_allowed && !options_.device_allowed(actor))throw std::runtime_error("Device access revoked");
        auto dispatch = control_channel_->handle_authenticated(actor, frame);
        const auto status = send_frame(api_, stream, dispatch.response, context->sends);

        if (QUIC_FAILED(status)) {
            throw std::runtime_error("control response send failed: " + status_text(status));
        }

        route_control_events(dispatch.events);
    }

    QuicServerOptions options_;
    std::mutex bridges_mutex_;
    std::vector<std::shared_ptr<RelayBridge>> bridges_;
    std::atomic_bool bridge_stopping_=false,authority_verified_=false,authority_ready_=false;
    std::atomic<std::uint32_t> authority_rtt_us_=0;
    std::jthread authority_monitor_,revocation_monitor_;
    std::unique_ptr<auth::DeviceIdentity> health_identity_;
    std::mutex health_mutex_;
    ControlRateLimit health_rate_;
    const std::chrono::steady_clock::time_point started_at_=std::chrono::steady_clock::now();
    std::atomic<std::uint64_t> forwarded_packets_=0,forwarded_bytes_=0;
    void note_packet_drop() noexcept {
        const auto count = dropped_packets_.fetch_add(1) + 1;
        if ((count & (count - 1)) == 0) {
            log_noexcept(logger_, core::LogLevel::warning,
                         "outgoing packet backpressure drops: " + std::to_string(count));
        }
    }
    std::shared_ptr<SendBudget> admissions_;
    std::atomic<std::uint64_t> dropped_packets_ = 0;
    core::Logger& logger_;
    relay::NetworkControlChannel* control_channel_;
    std::unique_ptr<auth::AuthToken> auth_token_;
    const QUIC_API_TABLE* api_ = nullptr;
    HQUIC registration_ = nullptr;
    HQUIC configuration_ = nullptr;
    HQUIC listener_ = nullptr;
    std::unique_ptr<TlsListener> tls_listener_;
#ifdef _WIN32
    std::unique_ptr<SchannelCertificate> certificate_;
#endif
    std::mutex lifecycle_mutex_;
    std::mutex active_control_streams_mutex_;
    std::vector<ActiveControlStream> active_control_streams_;
    std::atomic_bool running_ = false;
    bool shutdown_started_ = false;
};

class QuicRelayClient::Impl {
public:
    Impl(QuicClientOptions options, core::Logger& logger)
        : options_(std::move(options)),
          logger_(logger),
          reconnect_(options_.reconnect_initial_delay, options_.reconnect_maximum_delay) {
        validate_client_options(options_);
        if(options_.relay_probe_interval<std::chrono::seconds(1))throw std::invalid_argument("relay probe interval too short");
        if(!options_.relay_pool.empty())pool_=std::make_unique<RelayPool>(options_.relay_pool);
        selected_relay_={"manual",options_.relay_host,options_.port};

        try {
            identity_ = std::make_unique<auth::DeviceIdentity>(
                auth::DeviceIdentity::load_or_create(options_.identity_file));
            auth_token_ = std::make_unique<auth::AuthToken>(
                auth::AuthToken::load(options_.auth_token_file));
            initialize();
            policy_worker_=std::jthread([this](std::stop_token stop){renew_policy_leases(stop);});
            event_worker_ = std::thread([this] { dispatch_network_events(); });
        } catch (...) {
            policy_worker_.request_stop();if(policy_worker_.joinable())policy_worker_.join();
            release();
            throw;
        }
    }

    ~Impl() {
        stop();
        policy_worker_.request_stop();if(policy_worker_.joinable())policy_worker_.join();

        {
            std::unique_lock lock(run_mutex_);
            run_complete_.wait(lock, [this] { return !running_.load(); });
        }

        {
            std::lock_guard lock(event_queue_mutex_);
            event_worker_stopping_ = true;
            event_queue_.clear();
        }
        event_queue_wake_.notify_all();
        if (event_worker_.joinable()) {
            event_worker_.join();
        }
        release();
    }

    void run(const std::stop_token stop_token) {
        if(trust_rejected_.load())throw CertificateVerificationError("Server certificate, hostname or public key verification failed; connection blocked");
        bool expected = false;

        if (!running_.compare_exchange_strong(expected, true)) {
            throw std::logic_error("QUIC relay client is already running");
        }

        stop_requested_.store(false);
        connected_.store(false);
        authenticated_.store(false);
        reconnect_count_.store(0);
        {
            std::lock_guard lock(diagnostics_mutex_);
            last_error_.clear();
            last_error_code_ = core::ErrorCode::none;
        }
        clear_peer_states();
        std::stop_callback stop_callback(stop_token, [this] { stop(); });

        try {
            run_loop();
        } catch (...) {
            finish_run();
            throw;
        }

        const bool rejected=trust_rejected_.load();
        finish_run();
        if(rejected)throw CertificateVerificationError("Server certificate, hostname or public key verification failed; connection blocked");
    }

    void stop() noexcept {
        stop_requested_.store(true);
        delay_wake_.notify_all();

        std::shared_ptr<AttemptState> state;

        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }

        if (state) {
            std::lock_guard lock(state->mutex);
            state->authenticated = false;
            fail_pending(*state, "network control connection stopped");

            if (state->tcp) {
                state->tcp->stop();
            }
            if (state->connection != nullptr && !state->shutdown_requested) {
                state->shutdown_requested = true;
                api_->ConnectionShutdown(state->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         application_shutdown_code);
            }
        }
        clear_peer_states();
    }

    [[nodiscard]] bool running() const noexcept {
        return running_.load();
    }

    [[nodiscard]] bool connected() const noexcept {
        return connected_.load();
    }

    [[nodiscard]] bool authenticated() const noexcept {
        return authenticated_.load();
    }

    [[nodiscard]] std::optional<auth::SessionId> session_id() const noexcept {
        std::lock_guard lock(session_mutex_);
        return session_id_;
    }

    [[nodiscard]] std::uint16_t max_datagram_size() const noexcept {
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) {
            return 0;
        }
        std::lock_guard lock(attempt->mutex);
        return attempt->authenticated && !stop_requested_.load()
            ? attempt->max_datagram_send_length : 0;
    }

    [[nodiscard]] std::uint64_t received_datagram_count() const noexcept {
        return received_datagrams_.load();
    }

    [[nodiscard]] bool using_tcp_fallback() const noexcept {
        std::shared_ptr<AttemptState> state;
        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }
        if (!state) {
            return false;
        }
        std::lock_guard lock(state->mutex);
        return state->authenticated && static_cast<bool>(state->tcp);
    }

    [[nodiscard]] auth::RelayEndpoint selected_relay() const {
        std::lock_guard lock(selection_mutex_);return selected_relay_;
    }

    [[nodiscard]] ClientDiagnostics diagnostics() const {
        ClientDiagnostics result;
        result.connected = connected_.load();
        result.authenticated = authenticated_.load();
        result.reconnects = reconnect_count_.load();
        result.sent_packets = data_sent_.load();
        result.received_packets = data_received_.load();
        result.dropped_packets = data_dropped_.load();
        {
            std::lock_guard lock(diagnostics_mutex_);
            result.last_error = last_error_;
            result.error = last_error_code_;
        }
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) return result;
        std::shared_ptr<OwnedConnection> connection;
        {
            std::lock_guard lock(attempt->mutex);
            if(attempt->tcp) {
                result.tcp_fallback=attempt->authenticated;
                const auto traffic=attempt->tcp->traffic();result.sent_bytes=traffic.sent_bytes;result.received_bytes=traffic.received_bytes;
            }else connection=attempt->lifetime;
        }
        // GetParam can queue work on the connection worker, whose callbacks also lock state.
        // Keep only handle ownership while waiting, so neither the callback nor close waits on us.
        if(connection) {
            QUIC_STATISTICS_V2 stats{};std::uint32_t size=sizeof(stats);
            if(QUIC_SUCCEEDED(api_->GetParam(connection->handle,QUIC_PARAM_CONN_STATISTICS_V2,&size,&stats))) {
                if(stats.Rtt)result.rtt_us=stats.Rtt;
                result.sent_bytes=stats.SendTotalBytes;result.received_bytes=stats.RecvTotalBytes;
                result.lost_packets=stats.SendSuspectedLostPackets>stats.SendSpuriousLostPackets?stats.SendSuspectedLostPackets-stats.SendSpuriousLostPackets:0;
                result.retransmittable_packets=stats.SendRetransmittablePackets;
            }
        }
        return result;
    }

    [[nodiscard]] protocol::NegotiatedCapabilities capabilities() const {
        std::lock_guard lock(peer_state_mutex_);
        return negotiated_capabilities_;
    }

    bool await_capability(protocol::Capability required,std::chrono::milliseconds timeout) {
        std::unique_lock lock(peer_state_mutex_);
        if(options_.enable_capability_negotiation && authenticated_.load() && !capabilities_received_) {
            if(!capability_wake_.wait_for(lock,timeout,[&]{return capabilities_received_ || !authenticated_.load() || stop_requested_.load();}))
                throw std::runtime_error("Server capability negotiation timed out");
        }
        return negotiated_capabilities_.supports(required);
    }

    [[nodiscard]] protocol::ManagementResult manage_network(const protocol::ManagementRequest& request,const std::chrono::milliseconds timeout) {
        if(!await_capability(protocol::Capability::managed_networks,timeout))throw std::runtime_error("Relay does not support managed networks");
        const auto frame=request_control(protocol::MessageType::network_management_request,protocol::encode_management_request(request),protocol::NetworkOperation::list,timeout);
        const auto result=protocol::decode_management_result(frame.payload);
        if(result.action!=request.action || result.network_id!=request.network_id)throw std::runtime_error("management response mismatch");
        return result;
    }
    [[nodiscard]] protocol::AccessResult access_request(const protocol::AccessRequest& request,
        const std::chrono::milliseconds timeout) {
        const auto required=(request.action>=protocol::AccessAction::invite_issue && request.action<=protocol::AccessAction::invite_revoke) ? protocol::Capability::invitation_codes :
                request.action>=protocol::AccessAction::password_set ? protocol::Capability::password_networks : protocol::Capability::user_accounts;
        if (!await_capability(required,timeout))
            throw std::runtime_error("This relay does not support the requested access feature.");
        const auto frame=request_control(protocol::MessageType::user_access_request,
            protocol::encode_access_request(request),protocol::NetworkOperation::list,timeout);
        const auto result=protocol::decode_access_result(frame.payload);
        if (result.action!=request.action) throw std::runtime_error("access response action mismatch");
        return result;
    }

    [[nodiscard]] protocol::NetworkOperationResult create_network(
        std::string name, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::create,
                                 protocol::MessageType::network_create_request,
                                 protocol::encode_network_create_request({std::move(name)}),
                                 timeout);
    }

    [[nodiscard]] NetworkListReply list_networks(const std::chrono::milliseconds timeout) {
        const auto frame = request_control(protocol::MessageType::network_list_request,
                                           protocol::encode_network_list_request(),
                                           protocol::NetworkOperation::list,
                                           timeout);
        if (frame.type == protocol::MessageType::network_list_result) {
            return {protocol::NetworkResultCode::success,
                    protocol::decode_network_list_result(frame.payload)};
        }
        const auto result = protocol::decode_network_operation_result(frame.payload);
        return {result.code, {}};
    }

    [[nodiscard]] protocol::NetworkOperationResult join_network(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::join,
                                 protocol::MessageType::network_join_request,
                                 protocol::encode_network_selection_request({id}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult leave_network(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::leave,
                                 protocol::MessageType::network_leave_request,
                                 protocol::encode_network_selection_request({id}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult invite_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::invite,
                                 protocol::MessageType::network_invite_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult approve_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::approve,
                                 protocol::MessageType::network_approve_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] protocol::NetworkOperationResult kick_member(
        const protocol::NetworkId& id,
        const protocol::NetworkDeviceId& device,
        const std::chrono::milliseconds timeout) {
        return request_operation(protocol::NetworkOperation::kick,
                                 protocol::MessageType::network_kick_request,
                                 protocol::encode_network_member_request({id, device}), timeout);
    }

    [[nodiscard]] NetworkPeerStateReply fetch_peer_state(
        const protocol::NetworkId& id, const std::chrono::milliseconds timeout) {
        const auto requested=std::chrono::steady_clock::now();
        const auto frame = request_control(
            protocol::MessageType::network_peer_state_request,
            protocol::encode_network_selection_request({id}),
            protocol::NetworkOperation::peer_state, timeout, id);
        if (frame.type == protocol::MessageType::network_peer_state_result) {
            auto state = protocol::decode_network_peer_state(frame.payload);
            verify_peer_keys(state);
            {
                std::lock_guard lock(peer_state_mutex_);
                const auto cached=peer_states_.find(id);
                // Bind renewal to the exact cached policy and request send time. A queued,
                // delayed response or unsolicited duplicate cannot extend stale authority.
                if(cached!=peer_states_.end() && cached->second==state && state.policy)
                    policy_leases_[id]=(std::max)(policy_leases_[id],requested);
            }
            return {protocol::NetworkResultCode::success, std::move(state)};
        }
        return {protocol::decode_network_operation_result(frame.payload).code, std::nullopt};
    }

    [[nodiscard]] std::optional<protocol::NetworkPeerState> cached_peer_state(
        const protocol::NetworkId& id) const {
        std::lock_guard lock(peer_state_mutex_);
        const auto found = peer_states_.find(id);
        return found == peer_states_.end() || !policy_current_locked(found->second) ? std::nullopt
                                           : std::optional{found->second};
    }

    [[nodiscard]] std::vector<protocol::NetworkPeerState> cached_peer_states() const {
        std::lock_guard lock(peer_state_mutex_);
        std::vector<protocol::NetworkPeerState> result;
        result.reserve(peer_states_.size());
        for (const auto& [id, state] : peer_states_) {
            static_cast<void>(id);
            if(policy_current_locked(state))result.push_back(state);
        }
        return result;
    }

    [[nodiscard]] std::optional<NetworkKeySnapshot> cached_network_key(
        const protocol::NetworkId& id) const {
        std::lock_guard lock(peer_state_mutex_);
        const auto found = network_keys_.find(id);
        const auto peers=peer_states_.find(id);
        if(peers!=peer_states_.end() && !policy_current_locked(peers->second))return std::nullopt;
        return found == network_keys_.end() ? std::nullopt
                                            : std::optional{found->second};
    }

    [[nodiscard]] std::optional<PacketIdentitySnapshot> cached_packet_identity() const {
        std::lock_guard lock(peer_state_mutex_);
        if (!own_signed_key_ || !authenticated_.load()) {
            return std::nullopt;
        }
        return PacketIdentitySnapshot{identity_->device_id(), *own_signed_key_};
    }

    bool publish_peer_candidates(const p2p::CandidateExchange& x) {
        if (!capabilities().supports(protocol::Capability::peer_candidates)) return false;
        auto payload=p2p::encode_candidates(x);
        std::shared_ptr<AttemptState> attempt;
        { std::lock_guard lock(active_mutex_); attempt=active_attempt_.lock(); }
        if (!attempt) return false;
        std::lock_guard lock(attempt->mutex);
        if (!attempt->authenticated || stop_requested_.load()) return false;
        protocol::Frame frame{protocol::MessageType::peer_candidates_send,0,std::move(payload)};
        return attempt->tcp ? attempt->tcp->enqueue(frame) : attempt->control_stream &&
            QUIC_SUCCEEDED(send_frame(api_,attempt->control_stream,frame,attempt->sends));
    }
    std::vector<p2p::CandidateExchange> take_peer_candidates() {
        std::lock_guard lock(peer_state_mutex_);
        auto result=std::move(candidate_inbox_); candidate_inbox_.clear(); return result;
    }

    void set_network_event_handler(
        std::function<void(const protocol::NetworkEvent&)> handler) {
        std::lock_guard lock(event_handler_mutex_);
        event_handler_ = std::move(handler);
    }

    void send_encrypted_packet(const protocol::EncryptedNetworkPacket& packet) {
        auto payload = protocol::encode_encrypted_network_packet(packet);
        {
            std::lock_guard lock(peer_state_mutex_);
            const auto state = peer_states_.find(packet.network_id);
            const auto key = network_keys_.find(packet.network_id);
            if (state == peer_states_.end() || !policy_current_locked(state->second) || key == network_keys_.end() ||
                state->second.key_epoch != packet.key_epoch ||
                key->second.epoch != packet.key_epoch ||
                state->second.own_address == packet.destination_ipv4) {
                throw std::runtime_error("encrypted packet has no active network key");
            }
        }
        std::shared_ptr<AttemptState> attempt;
        {
            std::lock_guard lock(active_mutex_);
            attempt = active_attempt_.lock();
        }
        if (!attempt) {
            throw std::runtime_error("encrypted packet connection is not authenticated");
        }
        std::lock_guard lock(attempt->mutex);
        if (!attempt->authenticated ||
            (attempt->control_stream == nullptr && !attempt->tcp) ||
            stop_requested_.load()) {
            throw std::runtime_error("encrypted packet connection is not authenticated");
        }
        const auto success = attempt->tcp
            ? attempt->tcp->enqueue(
                  {protocol::MessageType::network_packet_send, 0, std::move(payload)})
            : attempt->max_datagram_send_length != 0 &&
              payload.size() <= attempt->max_datagram_send_length
            ? QUIC_SUCCEEDED(send_datagram(api_, attempt->connection, std::move(payload), attempt->sends))
            : QUIC_SUCCEEDED(send_frame(api_, attempt->control_stream,
                  {protocol::MessageType::network_packet_send, 0, std::move(payload)}, attempt->sends));
        if (!success) {
            data_dropped_.fetch_add(1);
            record_error("encrypted packet send queue full");
            throw std::runtime_error("encrypted packet send failed");
        }
        data_sent_.fetch_add(1);
    }

    void set_encrypted_packet_handler(
        std::function<void(const protocol::ForwardedNetworkPacket&)> handler) {
        std::lock_guard lock(event_handler_mutex_);
        encrypted_packet_handler_ = std::move(handler);
    }

private:
    struct AttemptState;

    void record_error(std::string message) {
        const auto code = core::classify_error(message);
        std::lock_guard lock(diagnostics_mutex_);
        last_error_code_ = code;
        last_error_ = message.find("public key")!=message.npos ? "Server certificate or public key changed. Connection blocked." : std::string(core::error_summary(code));
    }

    static void verify_peer_keys(const protocol::NetworkPeerState& state) {
        for (const auto& peer : state.peers) {
            if (peer.signed_key &&
                !auth::verify_signed_device_key(*peer.signed_key, peer.device_id)) {
                throw std::runtime_error("network peer has an invalid signed device key");
            }
        }
    }

    void clear_peer_states() noexcept {
        std::lock_guard lock(peer_state_mutex_);
        own_signed_key_.reset();
        negotiated_capabilities_ = {};
        capabilities_received_=false;capability_wake_.notify_all();
        candidate_inbox_.clear();
        network_keys_.clear();
        peer_states_.clear();
        policy_leases_.clear();
        peer_revisions_.clear();
    }

    void apply_peer_state(const std::shared_ptr<AttemptState>& attempt,
                          const auth::DeviceEncryptionKey& own_encryption_key,
                          protocol::NetworkPeerState state) {
        verify_peer_keys(state);
        if (state.key_epoch == 0 ||
            state.owner_device_id == auth::DeviceId{}) {
            throw std::runtime_error("network peer state has no key owner or epoch");
        }

        const auto owner = state.owner_device_id == identity_->device_id();
        std::optional<auth::NetworkKey> key;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (!authenticated_.load() || stop_requested_.load()) {
                return;
            }
            const auto found = peer_revisions_.find(state.network_id);
            if (found != peer_revisions_.end() &&
                (state.revision < found->second ||
                 (state.revision == found->second &&
                  !peer_states_.contains(state.network_id)))) {
                return;
            }
            const auto current_key = network_keys_.find(state.network_id);
            if (current_key != network_keys_.end() &&
                current_key->second.epoch != state.key_epoch) {
                network_keys_.erase(current_key);
            }
            if (owner && !network_keys_.contains(state.network_id)) {
                network_keys_.emplace(state.network_id,
                                      NetworkKeySnapshot{state.key_epoch,
                                                         auth::NetworkKey::random()});
            }
            if (owner) {
                key = network_keys_.at(state.network_id).key;
            }
            const auto previous=peer_states_.find(state.network_id);
            if(state.policy && (previous==peer_states_.end() || previous->second!=state))policy_leases_.erase(state.network_id);
            peer_revisions_[state.network_id] = state.revision;
            peer_states_[state.network_id] = state;
        }

        if (!owner || state.peers.empty()) {
            return;
        }
        protocol::NetworkKeyPublishRequest publish;
        for (const auto& peer : state.peers) {
            if (!peer.signed_key) {
                continue;
            }
            try {
                publish.envelopes.push_back(auth::seal_network_key(
                    *identity_, own_encryption_key, *peer.signed_key, peer.device_id,
                    state.network_id, state.key_epoch, *key));
            } catch (const std::exception& error) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network peer key wrapping failed: " +
                                 std::string(error.what()));
            }
        }
        if (!publish.envelopes.empty() &&
            !send_client_frame(attempt,
                {protocol::MessageType::network_key_publish_request, 0,
                 protocol::encode_network_key_publish_request(publish)})) {
            throw std::runtime_error("network key publication send failed");
        }
    }

    void apply_network_key_envelope(
        const auth::DeviceEncryptionKey& own_encryption_key,
        const protocol::NetworkKeyEnvelope& envelope) {
        auth::SignedDeviceKey owner_key;
        {
            std::lock_guard lock(peer_state_mutex_);
            if (!authenticated_.load() || stop_requested_.load()) {
                return;
            }
            const auto found = peer_states_.find(envelope.network_id);
            if (found == peer_states_.end() ||
                found->second.key_epoch != envelope.epoch ||
                found->second.owner_device_id != envelope.owner_device_id) {
                return;
            }
            const auto& peers = found->second.peers;
            const auto owner = std::find_if(peers.begin(), peers.end(),
                [&](const auto& peer) {
                    return peer.device_id == envelope.owner_device_id;
                });
            if (owner == peers.end() || !owner->signed_key) {
                throw std::runtime_error("network key owner is not authenticated");
            }
            owner_key = *owner->signed_key;
        }

        auto key = auth::open_network_key(own_encryption_key, envelope,
                                           owner_key, identity_->device_id());
        std::lock_guard lock(peer_state_mutex_);
        const auto found = peer_states_.find(envelope.network_id);
        if (found == peer_states_.end() ||
            found->second.key_epoch != envelope.epoch ||
            found->second.owner_device_id != envelope.owner_device_id ||
            !authenticated_.load() || stop_requested_.load()) {
            return;
        }
        const auto current = network_keys_.find(envelope.network_id);
        if (current != network_keys_.end() && current->second.epoch == envelope.epoch) {
            if (!(current->second.key == key)) {
                throw std::runtime_error("network key conflicts with current epoch");
            }
            return;
        }
        network_keys_.insert_or_assign(envelope.network_id,
                                        NetworkKeySnapshot{envelope.epoch, std::move(key)});
    }

    void apply_peer_revocation(const protocol::NetworkPeerRevocation& revocation) {
        std::lock_guard lock(peer_state_mutex_);
        if (!authenticated_.load() || stop_requested_.load()) {
            return;
        }
        const auto found = peer_revisions_.find(revocation.network_id);
        if (found != peer_revisions_.end() && revocation.revision < found->second) {
            return;
        }
        peer_revisions_[revocation.network_id] = revocation.revision;
        network_keys_.erase(revocation.network_id);
        peer_states_.erase(revocation.network_id);
        policy_leases_.erase(revocation.network_id);
    }

    void dispatch_network_events() noexcept {
        while (true) {
            std::variant<protocol::NetworkEvent, protocol::ForwardedNetworkPacket> event;
            std::optional<SendBudget::Ticket> ticket;
            {
                std::unique_lock lock(event_queue_mutex_);
                event_queue_wake_.wait(lock, [this] {
                    return event_worker_stopping_ || !event_queue_.empty();
                });
                if (event_worker_stopping_) {
                    return;
                }
                event = std::move(event_queue_.front().message);
                ticket.emplace(std::move(event_queue_.front().ticket));
                event_queue_.pop_front();
            }

            try {
                if (const auto* network = std::get_if<protocol::NetworkEvent>(&event)) {
                    std::function<void(const protocol::NetworkEvent&)> handler;
                    {
                        std::lock_guard lock(event_handler_mutex_);
                        handler = event_handler_;
                    }
                    if (handler) {
                        handler(*network);
                    }
                } else {
                    std::function<void(const protocol::ForwardedNetworkPacket&)> handler;
                    {
                        std::lock_guard lock(event_handler_mutex_);
                        handler = encrypted_packet_handler_;
                    }
                    if (handler) {
                        handler(std::get<protocol::ForwardedNetworkPacket>(event));
                    }
                }
            } catch (const std::exception& error) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network event handler failed: " + std::string(error.what()));
            } catch (...) {
                log_noexcept(logger_, core::LogLevel::warning,
                             "network event handler failed");
            }
        }
    }

    struct PendingControl {
        protocol::MessageType request_type=protocol::MessageType::network_list_request;
        protocol::NetworkOperation operation;
        std::optional<protocol::NetworkId> network_id;
        std::condition_variable wake;
        std::optional<protocol::Frame> response;
        std::string_view failure;
        bool finished = false;
    };

    struct OwnedConnection {
        const QUIC_API_TABLE* api;HQUIC handle;
        OwnedConnection(const QUIC_API_TABLE* value,HQUIC connection):api(value),handle(connection){}
        ~OwnedConnection(){api->ConnectionClose(handle);}
    };
    struct AttemptState {
        std::shared_ptr<OwnedConnection> lifetime;
        SendBudget sends;
        std::mutex mutex;
        std::condition_variable complete_wake;
        HQUIC connection = nullptr;
        bool complete = false;
        bool ever_authenticated = false;
        bool quic_connected = false;
        bool certificate_verified = false;
        bool shutdown_requested = false;
        bool authenticated = false;
        std::uint16_t max_datagram_send_length = 0;
        HQUIC control_stream = nullptr;
        std::shared_ptr<TlsChannel> tcp;
        std::unordered_map<std::uint32_t, std::shared_ptr<PendingControl>> pending;
        std::optional<auth::SessionId> session_id;
    };

    struct ConnectionContext {
        Impl* owner;
        std::shared_ptr<AttemptState> state;
    };

    struct StreamContext {
        StreamContext(Impl* owner_value,
                      const HQUIC connection_value,
                      std::shared_ptr<AttemptState> state_value,
                      const auth::DeviceIdentity& identity,
                      const auth::AuthToken& token,
                      const auth::ServerHandshake::Clock::time_point deadline_value)
            : owner(owner_value),
              connection(connection_value),
              state(std::move(state_value)),
              handshake(identity, token),
              deadline(deadline_value) {
        }

        Impl* owner;
        HQUIC connection;
        std::shared_ptr<AttemptState> state;
        auth::ClientHandshake handshake;
        auth::ServerHandshake::Clock::time_point deadline;
        protocol::FrameStreamDecoder decoder;
    };

    static void fail_pending(AttemptState& state, const std::string_view reason) noexcept {
        for (const auto& [id, pending] : state.pending) {
            static_cast<void>(id);
            pending->failure = reason;
            pending->finished = true;
            pending->wake.notify_all();
        }
        state.pending.clear();
    }

    bool send_client_frame(const std::shared_ptr<AttemptState>& state,
                           const protocol::Frame& frame) {
        if (state->tcp) {
            return state->tcp->enqueue(frame);
        }
        return state->control_stream != nullptr &&
               QUIC_SUCCEEDED(send_frame(api_, state->control_stream, frame, state->sends));
    }

    [[nodiscard]] protocol::Frame request_control(
        const protocol::MessageType type,
        std::vector<std::byte> payload,
        const protocol::NetworkOperation operation,
        const std::chrono::milliseconds timeout,
        const std::optional<protocol::NetworkId> network_id = std::nullopt) {
        if (timeout <= std::chrono::milliseconds::zero()) {
            throw std::invalid_argument("network control timeout must be positive");
        }

        std::shared_ptr<AttemptState> state;
        {
            std::lock_guard lock(active_mutex_);
            state = active_attempt_.lock();
        }

        if (!state) {
            throw std::runtime_error("network control is not authenticated");
        }

        std::unique_lock lock(state->mutex);
        if (!state->authenticated ||
            (state->control_stream == nullptr && !state->tcp) ||
            stop_requested_.load()) {
            throw std::runtime_error("network control is not authenticated");
        }

        std::uint32_t request_id;
        do {
            request_id = next_request_id_.fetch_add(1);
        } while (request_id == 0 || request_id == protocol::capability_request_id || state->pending.contains(request_id));

        auto pending = std::make_shared<PendingControl>();
        pending->operation = operation;
        pending->request_type = type;
        pending->network_id = network_id;
        state->pending.emplace(request_id, pending);
        if (!send_client_frame(state, {type, request_id, std::move(payload)})) {
            state->pending.erase(request_id);
            throw std::runtime_error("network control send failed");
        }

        if (!pending->wake.wait_for(lock, timeout, [&] { return pending->finished; })) {
            state->pending.erase(request_id);
            throw std::runtime_error("network control request timed out");
        }
        if (!pending->failure.empty()) {
            throw std::runtime_error(std::string(pending->failure));
        }
        return std::move(*pending->response);
    }

    [[nodiscard]] protocol::NetworkOperationResult request_operation(
        const protocol::NetworkOperation operation,
        const protocol::MessageType type,
        std::vector<std::byte> payload,
        const std::chrono::milliseconds timeout) {
        const auto response = request_control(type, std::move(payload), operation, timeout);
        return protocol::decode_network_operation_result(response.payload);
    }

    void initialize() {
        auto status = MsQuicOpen2(&api_);

        if (QUIC_FAILED(status)) {
            api_ = nullptr;
            throw_status("MsQuicOpen2", status);
        }

        require_secure_quic(api_);

        const QUIC_REGISTRATION_CONFIG registration_config{
            "lanlink-service",
            QUIC_EXECUTION_PROFILE_LOW_LATENCY,
        };
        status = api_->RegistrationOpen(&registration_config, &registration_);

        if (QUIC_FAILED(status)) {
            registration_ = nullptr;
            throw_status("RegistrationOpen", status);
        }

        QUIC_SETTINGS settings{};
        settings.HandshakeIdleTimeoutMs =
            static_cast<std::uint64_t>(options_.handshake_timeout.count());
        settings.IsSet.HandshakeIdleTimeoutMs = TRUE;
        settings.IdleTimeoutMs =
            static_cast<std::uint64_t>(options_.authentication_timeout.count());
        settings.IsSet.IdleTimeoutMs = TRUE;
        settings.DatagramReceiveEnabled = TRUE;
        settings.IsSet.DatagramReceiveEnabled = TRUE;

        auto alpn = alpn_buffer();
        status = api_->ConfigurationOpen(registration_,
                                         &alpn,
                                         1,
                                         &settings,
                                         sizeof(settings),
                                         nullptr,
                                         &configuration_);

        if (QUIC_FAILED(status)) {
            configuration_ = nullptr;
            throw_status("ConfigurationOpen", status);
        }

        QUIC_CREDENTIAL_CONFIG credentials{};
        credentials.Type = QUIC_CREDENTIAL_TYPE_NONE;
        credentials.Flags = QUIC_CREDENTIAL_FLAG_CLIENT;
        if(!options_.server_public_key_pin.empty()) {
            credentials.Flags=static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_INDICATE_CERTIFICATE_RECEIVED |
                QUIC_CREDENTIAL_FLAG_DEFER_CERTIFICATE_VALIDATION |
                QUIC_CREDENTIAL_FLAG_USE_PORTABLE_CERTIFICATES);
#ifndef _WIN32
            credentials.Flags=static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION);
#endif
        }
#ifdef __APPLE__
        if (const auto* ca_file = std::getenv("SSL_CERT_FILE"); ca_file && *ca_file) {
            credentials.Flags = static_cast<QUIC_CREDENTIAL_FLAGS>(credentials.Flags |
                QUIC_CREDENTIAL_FLAG_USE_TLS_BUILTIN_CERTIFICATE_VALIDATION |
                QUIC_CREDENTIAL_FLAG_SET_CA_CERTIFICATE_FILE);
            credentials.CaCertificateFile = ca_file;
        }
#endif
        status = api_->ConfigurationLoadCredential(configuration_, &credentials);

        if (QUIC_FAILED(status)) {
            throw_status("ConfigurationLoadCredential", status);
        }
    }

    void release() noexcept {
        if (registration_ != nullptr && api_ != nullptr) {
            api_->RegistrationShutdown(registration_,
                                       QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                       application_shutdown_code);
        }

        if (configuration_ != nullptr && api_ != nullptr) {
            api_->ConfigurationClose(configuration_);
            configuration_ = nullptr;
        }

        if (registration_ != nullptr && api_ != nullptr) {
            api_->RegistrationClose(registration_);
            registration_ = nullptr;
        }

        if (api_ != nullptr) {
            MsQuicClose(api_);
            api_ = nullptr;
        }
    }

    static std::uint64_t utc_ms() {
        return static_cast<std::uint64_t>(std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch()).count());
    }
    std::optional<auth::RelayEndpoint> scan_pool() {
        const auto utc=utc_ms();
        if(options_.refresh_directory && utc+60'000>=options_.catalog_expires_ms &&
           std::chrono::steady_clock::now()>=next_directory_refresh_) {
            next_directory_refresh_=std::chrono::steady_clock::now()+std::chrono::seconds(30);
            try {
                const auto next=options_.refresh_directory();
                if(next.from_directory && next.catalog_revision>=options_.catalog_revision && next.catalog_expires_ms>utc) {
                    pool_->update(next.pool);
                    options_.catalog_revision=next.catalog_revision;options_.catalog_expires_ms=next.catalog_expires_ms;
                }
            }catch(const std::exception&){log_noexcept(logger_,core::LogLevel::warning,"relay directory refresh rejected");}
        }
        if(utc>=options_.catalog_expires_ms)return std::nullopt;
        const auto candidates=pool_->due(std::chrono::steady_clock::now());
        std::vector<std::optional<RelayProbe>> samples(candidates.size());
        std::vector<std::chrono::steady_clock::time_point> measured_at(candidates.size());std::atomic_size_t cursor=0;
        std::vector<std::jthread> probes;
        for(std::size_t n=0;n<(std::min)(candidates.size(),std::size_t{4});++n)probes.emplace_back([&]{
            for(auto i=cursor.fetch_add(1);i<candidates.size() && !stop_requested_.load();i=cursor.fetch_add(1)) {
                try{samples[i]=probe_relay(candidates[i],std::chrono::seconds(2),stop_requested_);measured_at[i]=std::chrono::steady_clock::now();}catch(const std::exception&){}
            }
        });
        for(auto& probe:probes)probe.join();
        const auto now=std::chrono::steady_clock::now();
        for(std::size_t i=0;i<candidates.size();++i) {
            if(samples[i])pool_->observe(candidates[i],*samples[i],measured_at[i]);else pool_->failed(candidates[i].id,now);
        }
        if(utc_ms()>=options_.catalog_expires_ms)return std::nullopt;
        return pool_->choose(now);
    }
    void run_loop() {
        reconnect_.reset();
        while (!stop_requested_.load()) {
            bool planned=false;udp_recovered_=false;
            if(pool_) {
                const auto selected=scan_pool();
                if(stop_requested_.load() || trust_rejected_.load())break;
                if(!selected) {
                    record_error("No verified, available relay in the current directory");
                    std::unique_lock lock(delay_mutex_);delay_wake_.wait_for(lock,std::chrono::seconds(1),[this]{return stop_requested_.load();});continue;
                }
                options_.relay_host=selected->host;options_.port=selected->port;
                {std::lock_guard lock(selection_mutex_);selected_relay_=*selected;}
                pool_->activate(selected->id,std::chrono::steady_clock::now());
                log_noexcept(logger_,core::LogLevel::info,"selected relay "+selected->id+" region "+selected->region);
            }
            if(options_.force_tls) {
                static_cast<void>(run_tcp_attempt());
                if(stop_requested_.load() || trust_rejected_.load())break;
                reconnect_count_.fetch_add(1);std::unique_lock lock(delay_mutex_);
                delay_wake_.wait_for(lock,reconnect_.next_delay(),[this]{return stop_requested_.load();});continue;
            }
            const auto state = std::make_shared<AttemptState>();
            if (start_attempt(state)) {
                std::unique_lock lock(state->mutex);
                while(!state->complete && !stop_requested_.load()) {
                    if(state->complete_wake.wait_for(lock,options_.relay_probe_interval,[&]{return state->complete || stop_requested_.load();}))break;
                    if(!pool_ || !state->authenticated)continue;
                    lock.unlock();const auto candidate=scan_pool();lock.lock();
                    if(candidate && candidate->id!=selected_relay().id && !state->complete && !state->shutdown_requested && !stop_requested_.load()) {
                        planned=true;state->shutdown_requested=true;
                        api_->ConnectionShutdown(state->connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                    }
                }
                if (stop_requested_.load() && state->connection != nullptr && !state->shutdown_requested) {
                    state->shutdown_requested = true;
                    api_->ConnectionShutdown(state->connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                }
                state->complete_wake.wait(lock, [&] { return state->complete; });
            }
            clear_active(state);
            if(trust_rejected_.load())break;
            const auto quic_succeeded = state->ever_authenticated;
            if (!state->quic_connected && !stop_requested_.load())static_cast<void>(run_tcp_attempt());
            if (quic_succeeded)reconnect_.reset();
            if (stop_requested_.load() || trust_rejected_.load())break;
            if(pool_ && !planned && !udp_recovered_)pool_->failed(selected_relay().id,std::chrono::steady_clock::now());
            reconnect_count_.fetch_add(1);
            const auto delay = planned?std::chrono::milliseconds::zero():reconnect_.next_delay();
            log_noexcept(logger_,core::LogLevel::warning,"reconnecting to relay in " + std::to_string(delay.count()) + " ms");
            std::unique_lock lock(delay_mutex_);delay_wake_.wait_for(lock, delay, [this] { return stop_requested_.load(); });
        }
    }

    bool start_attempt(const std::shared_ptr<AttemptState>& state) {
        auto context = std::unique_ptr<ConnectionContext>(
            new (std::nothrow) ConnectionContext{this, state});

        if (!context) {
            record_error("cannot allocate QUIC connection state");
            log_noexcept(logger_, core::LogLevel::error, "cannot allocate QUIC connection state");
            return false;
        }

        HQUIC connection = nullptr;
        auto status = api_->ConnectionOpen(
            registration_, connection_callback, context.get(), &connection);

        if (QUIC_FAILED(status)) {
            record_error("ConnectionOpen failed: " + status_text(status));
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "ConnectionOpen failed: " + status_text(status));
            return false;
        }

        std::shared_ptr<OwnedConnection> lifetime;
        try{lifetime=std::make_shared<OwnedConnection>(api_,connection);}catch(...){api_->ConnectionClose(connection);throw;}
        {
            std::lock_guard lock(state->mutex);
            state->connection = connection;state->lifetime=lifetime;
        }

        {
            std::lock_guard lock(active_mutex_);
            active_attempt_ = state;
        }

        ConnectionContext* raw_context = nullptr;

        {
            std::lock_guard lock(state->mutex);

            if (stop_requested_.load()) {
                state->connection = nullptr;
                state->complete = true;
            } else {
                raw_context = context.release();
                status = api_->ConnectionStart(connection,
                                               configuration_,
                                               QUIC_ADDRESS_FAMILY_UNSPEC,
                                               options_.relay_host.c_str(),
                                               options_.port);

                if (QUIC_FAILED(status)) {
                    state->connection = nullptr;
                    state->complete = true;
                }
            }
        }

        if (raw_context == nullptr) {
            {std::lock_guard lock(state->mutex);state->lifetime.reset();}
            clear_active(state);
            return false;
        }

        if (QUIC_FAILED(status)) {
            {std::lock_guard lock(state->mutex);state->lifetime.reset();}
            delete raw_context;
            clear_active(state);
            record_error("ConnectionStart failed: " + status_text(status));
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "ConnectionStart failed: " + status_text(status));
            return false;
        }

        log_noexcept(logger_,
                     core::LogLevel::info,
                     "connecting to QUIC relay " + options_.relay_host + ":" +
                         std::to_string(options_.port));
        return true;
    }

    bool run_tcp_attempt() {
        const auto state = std::make_shared<AttemptState>();
        bool tcp_failed = false;
        std::atomic_bool cancel_probe = false;
        std::atomic_bool probe_running = false;
        std::atomic_bool udp_available = false;
        std::thread probe_worker;
        try {
            auto tcp = TlsChannel::connect(options_.relay_host, options_.port,
                                           options_.handshake_timeout, stop_requested_, options_.server_public_key_pin);
            if (stop_requested_.load()) {
                return false;
            }
            auto context = std::make_unique<StreamContext>(
                this, nullptr, state, *identity_, *auth_token_,
                auth::ServerHandshake::Clock::now() + options_.authentication_timeout);
            {
                std::lock_guard lock(state->mutex);
                state->tcp = tcp;
            }
            {
                std::lock_guard lock(active_mutex_);
                active_attempt_ = state;
            }
            connected_.store(true);
            if (!tcp->enqueue(context->handshake.begin(1))) {
                throw std::runtime_error("TLS TCP authentication hello queue overflow");
            }
            log_noexcept(logger_, core::LogLevel::info,
                         "connected to TLS TCP relay " + options_.relay_host + ":" +
                             std::to_string(options_.port));
            auto next_probe = std::chrono::steady_clock::now() +
                              options_.tcp_probe_interval;
            tcp->run(
                [this, &context](const protocol::Frame& frame) {
                    if (context->handshake.authenticated()) {
                        handle_control_frame(context.get(), frame);
                    } else {
                        handle_auth_frame(nullptr, context.get(), frame);
                    }
                },
                [this, &context, &cancel_probe, &probe_running, &udp_available,
                 &probe_worker, &next_probe] {
                    if (!options_.force_tls && context->handshake.authenticated() &&
                        !udp_available.load() &&
                        std::chrono::steady_clock::now() >= next_probe &&
                        !probe_running.load()) {
                        if (probe_worker.joinable()) {
                            probe_worker.join();
                        }
                        probe_running.store(true);
                        probe_worker = std::thread([this, &cancel_probe,
                                                    &probe_running, &udp_available] {
                            udp_available.store(probe_quic_connectivity(cancel_probe));
                            probe_running.store(false);
                        });
                        next_probe = std::chrono::steady_clock::now() +
                                     options_.tcp_probe_interval;
                    }
                    return !stop_requested_.load() &&
                           !trust_rejected_.load() &&
                           !udp_available.load() &&
                           (context->handshake.authenticated() ||
                            auth::ServerHandshake::Clock::now() < context->deadline);
                });
            if(!stop_requested_.load() && !context->handshake.authenticated() && std::chrono::steady_clock::now()>=context->deadline)throw std::runtime_error("Server authentication timed out");
        } catch (const std::exception& error) {
            tcp_failed = true;
            if(dynamic_cast<const CertificateVerificationError*>(&error))trust_rejected_.store(true);
            record_error("TLS TCP fallback failed: " + std::string(error.what()));
            log_noexcept(logger_, core::LogLevel::warning,
                         "TLS TCP fallback failed: " + std::string(error.what()));
        }
        if (!tcp_failed && !stop_requested_.load() && !udp_available.load() && !trust_rejected_.load()) {
            record_error("TLS TCP fallback disconnected");
        }
        cancel_probe.store(true);
        if (probe_worker.joinable()) {
            probe_worker.join();
        }
        {
            std::lock_guard lock(state->mutex);
            state->authenticated = false;
            if (state->tcp) {
                state->tcp->stop();
                state->tcp.reset();
            }
            fail_pending(*state, "TLS TCP fallback disconnected");
        }
        connected_.store(false);
        authenticated_.store(false);
        clear_session();
        clear_peer_states();
        clear_active(state);
        if (state->ever_authenticated) {
            reconnect_.reset();
        }
        udp_recovered_=udp_available.load();
        return state->ever_authenticated;
    }

    struct ProbeState {
        explicit ProbeState(Impl* owner_value) : owner(owner_value) {}
        Impl* owner;
        std::mutex mutex;
        std::condition_variable wake;
        bool connected = false;
        bool complete = false;
        bool certificate_verified = false;
    };

    bool reject_server_certificate() noexcept {
        trust_rejected_.store(true);
        try{record_error("Server certificate, hostname or public key verification failed; connection blocked");}catch(...){}
        return false;
    }
    static bool certificate_failure(QUIC_STATUS status) noexcept {
        return status==QUIC_STATUS_BAD_CERTIFICATE || status==QUIC_STATUS_CERT_EXPIRED ||
            status==QUIC_STATUS_CERT_UNTRUSTED_ROOT || status==QUIC_STATUS_CERT_NO_CERT ||
            status==QUIC_STATUS_REVOKED_CERTIFICATE || status==QUIC_STATUS_EXPIRED_CERTIFICATE;
    }
    bool verify_server_certificate(const QUIC_CONNECTION_EVENT& event) noexcept {
        if(options_.server_public_key_pin.empty())return true;
        const auto& received=event.PEER_CERTIFICATE_RECEIVED;
        bool recoverable=received.DeferredStatus==QUIC_STATUS_SUCCESS || received.DeferredStatus==QUIC_STATUS_CERT_UNTRUSTED_ROOT;
#ifdef _WIN32
        recoverable=recoverable || received.DeferredStatus==static_cast<QUIC_STATUS>(CERT_E_CHAINING);
#else
        // OpenSSL maps several missing-issuer errors to TLS_ERROR. Revalidate
        // the complete portable chain below, accepting only the same pin-trust
        // exceptions as the TLS/TCP verifier.
        recoverable=recoverable || received.DeferredStatus==QUIC_STATUS_TLS_ERROR;
#endif
        const auto* certificate=static_cast<const QUIC_BUFFER*>(received.Certificate);
        const auto* chain=static_cast<const QUIC_BUFFER*>(received.Chain);
        if(!recoverable || !certificate || !certificate->Buffer || !certificate->Length ||
            (chain && chain->Length && !chain->Buffer))return reject_server_certificate();
        const auto leaf=std::span<const std::byte>(reinterpret_cast<const std::byte*>(certificate->Buffer),certificate->Length);
        const auto chain_bytes=chain?std::span<const std::byte>(reinterpret_cast<const std::byte*>(chain->Buffer),chain->Length):std::span<const std::byte>{};
        if(!detail::verify_pinned_der(leaf,chain_bytes,options_.relay_host,options_.server_public_key_pin))return reject_server_certificate();
        return true;
    }

    static QUIC_STATUS QUIC_API probe_callback(HQUIC connection, void* user,
                                                QUIC_CONNECTION_EVENT* event) {
        auto* state = static_cast<ProbeState*>(user);
        if(event->Type==QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED) {
            if(!state->owner->verify_server_certificate(*event))return QUIC_STATUS_BAD_CERTIFICATE;
            std::lock_guard lock(state->mutex);state->certificate_verified=true;
        }
        if (event->Type == QUIC_CONNECTION_EVENT_CONNECTED) {
            {
                std::lock_guard lock(state->mutex);
                state->connected = state->owner->options_.server_public_key_pin.empty() || state->certificate_verified;
                if(!state->connected)state->owner->reject_server_certificate();
            }
            state->owner->api_->ConnectionShutdown(
                connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, application_shutdown_code);
        } else if(event->Type==QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT && certificate_failure(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status)) {
            state->owner->reject_server_certificate();
        } else if (event->Type == QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE) {
            state->owner->api_->ConnectionClose(connection);
            {
                std::lock_guard lock(state->mutex);
                state->complete = true;
            }
            state->wake.notify_all();
        }
        return QUIC_STATUS_SUCCESS;
    }

    bool probe_quic_connectivity(const std::atomic_bool& cancelled) noexcept {
        ProbeState state(this);
        HQUIC connection = nullptr;
        if (QUIC_FAILED(api_->ConnectionOpen(
                registration_, probe_callback, &state, &connection))) {
            return false;
        }
        const auto status = api_->ConnectionStart(
            connection, configuration_, QUIC_ADDRESS_FAMILY_UNSPEC,
            options_.relay_host.c_str(), options_.port);
        if (QUIC_FAILED(status)) {
            api_->ConnectionClose(connection);
            return false;
        }
        const auto deadline = std::chrono::steady_clock::now() + options_.handshake_timeout;
        std::unique_lock lock(state.mutex);
        while (!state.complete && !cancelled.load() && !stop_requested_.load() &&
               std::chrono::steady_clock::now() < deadline) {
            state.wake.wait_for(lock, std::chrono::milliseconds{50});
        }
        const auto connected = state.connected && !cancelled.load() &&
                               !stop_requested_.load();
        if (!state.complete) {
            lock.unlock();
            api_->ConnectionShutdown(
                connection, QUIC_CONNECTION_SHUTDOWN_FLAG_NONE, application_shutdown_code);
            lock.lock();
            state.wake.wait(lock, [&] { return state.complete; });
        }
        return connected;
    }

    void clear_active(const std::shared_ptr<AttemptState>& state) noexcept {
        std::lock_guard lock(active_mutex_);
        const auto active = active_attempt_.lock();

        if (active && active.get() == state.get()) {
            active_attempt_.reset();
        }
    }

    void finish_run() noexcept {
        connected_.store(false);
        authenticated_.store(false);
        clear_session();
        clear_peer_states();
        running_.store(false);
        run_complete_.notify_all();
    }

    void set_session(const auth::SessionId& session_id) noexcept {
        std::lock_guard lock(session_mutex_);
        session_id_ = session_id;
    }

    void clear_session() noexcept {
        std::lock_guard lock(session_mutex_);
        clear_session_id(session_id_);
    }

    static QUIC_STATUS QUIC_API connection_callback(HQUIC connection,
                                                     void* context,
                                                     QUIC_CONNECTION_EVENT* event) {
        try {
            auto* connection_context = static_cast<ConnectionContext*>(context);
            return connection_context->owner->on_connection_event(
                connection, connection_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    static QUIC_STATUS QUIC_API stream_callback(HQUIC stream,
                                                 void* context,
                                                 QUIC_STREAM_EVENT* event) {
        try {
            auto* stream_context = static_cast<StreamContext*>(context);
            return stream_context->owner->on_stream_event(stream, stream_context, event);
        } catch (...) {
            return QUIC_STATUS_INTERNAL_ERROR;
        }
    }

    QUIC_STATUS on_connection_event(HQUIC connection,
                                    ConnectionContext* context,
                                    QUIC_CONNECTION_EVENT* event) {
        switch (event->Type) {
            case QUIC_CONNECTION_EVENT_PEER_CERTIFICATE_RECEIVED:
                if(!verify_server_certificate(*event))return QUIC_STATUS_BAD_CERTIFICATE;
                {std::lock_guard lock(context->state->mutex);context->state->certificate_verified=true;}
                break;
            case QUIC_CONNECTION_EVENT_CONNECTED:
                {
                    std::lock_guard lock(context->state->mutex);
                    if(!options_.server_public_key_pin.empty() && !context->state->certificate_verified) {
                        reject_server_certificate();
                        api_->ConnectionShutdown(connection,QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,application_shutdown_code);
                        break;
                    }
                    context->state->quic_connected = true;
                }
                connected_.store(true);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                log_noexcept(logger_, core::LogLevel::info, "connected to QUIC relay");
                open_control_stream(connection, context->state);
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_TRANSPORT:
                if(certificate_failure(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status))reject_server_certificate();
                if(!trust_rejected_.load())record_error("relay transport shutdown: " +
                             status_text(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status));
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->authenticated = false;
                    context->state->control_stream = nullptr;
                    fail_pending(*context->state, "relay transport disconnected");
                }
                log_noexcept(logger_,
                             core::LogLevel::warning,
                             "relay transport shutdown: " +
                                 status_text(event->SHUTDOWN_INITIATED_BY_TRANSPORT.Status));
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_INITIATED_BY_PEER:
                if(!trust_rejected_.load())record_error("relay closed the connection");
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->authenticated = false;
                    context->state->control_stream = nullptr;
                    fail_pending(*context->state, "relay closed the connection");
                }
                log_noexcept(logger_, core::LogLevel::warning, "relay closed the connection");
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_STATE_CHANGED:
                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->max_datagram_send_length =
                        event->DATAGRAM_STATE_CHANGED.SendEnabled
                            ? event->DATAGRAM_STATE_CHANGED.MaxSendLength : 0;
                }
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_RECEIVED:
                {
                    std::lock_guard lock(context->state->mutex);
                    if (!context->state->authenticated || stop_requested_.load()) {
                        break;
                    }
                }
                try {
                    const auto* buffer = event->DATAGRAM_RECEIVED.Buffer;
                    handle_forwarded_packet(std::span<const std::byte>(
                        reinterpret_cast<const std::byte*>(buffer->Buffer),
                        buffer->Length));
                    received_datagrams_.fetch_add(1);
                } catch (const std::exception&) {
                    log_noexcept(logger_, core::LogLevel::warning,
                                 "invalid forwarded datagram discarded");
                }
                break;
            case QUIC_CONNECTION_EVENT_DATAGRAM_SEND_STATE_CHANGED:
                complete_datagram_send(event);
                break;
            case QUIC_CONNECTION_EVENT_SHUTDOWN_COMPLETE: {
                connected_.store(false);
                authenticated_.store(false);
                clear_session();
                clear_peer_states();

                std::shared_ptr<OwnedConnection> retired;
                {
                    std::lock_guard lock(context->state->mutex);
                    retired=std::move(context->state->lifetime);
                    clear_session_id(context->state->session_id);
                    context->state->connection = nullptr;
                    context->state->control_stream = nullptr;
                    context->state->authenticated = false;
                    context->state->max_datagram_send_length = 0;
                    fail_pending(*context->state, "relay connection ended");
                }

                retired.reset();

                {
                    std::lock_guard lock(context->state->mutex);
                    context->state->complete = true;
                }

                clear_active(context->state);
                context->state->complete_wake.notify_all();
                delete context;
                break;
            }
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    void open_control_stream(const HQUIC connection,
                             const std::shared_ptr<AttemptState>& state) {
        auto context = std::unique_ptr<StreamContext>(
            new (std::nothrow) StreamContext(this,
                                             connection,
                                             state,
                                             *identity_,
                                             *auth_token_,
                                             auth::ServerHandshake::Clock::now() +
                                                 options_.authentication_timeout));

        if (!context) {
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        HQUIC stream = nullptr;
        auto status = api_->StreamOpen(connection,
                                       QUIC_STREAM_OPEN_FLAG_NONE,
                                       stream_callback,
                                       context.get(),
                                       &stream);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication StreamOpen failed: " + status_text(status));
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        auto* const raw_context = context.release();
        status = api_->StreamStart(stream, QUIC_STREAM_START_FLAG_NONE);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication StreamStart failed: " + status_text(status));
            api_->StreamClose(stream);
            delete raw_context;
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
            return;
        }

        const auto hello = raw_context->handshake.begin(1);
        status = send_frame(api_, stream, hello, raw_context->state->sends);

        if (QUIC_FAILED(status)) {
            log_noexcept(logger_,
                         core::LogLevel::warning,
                         "authentication hello send failed: " + status_text(status));
            api_->StreamShutdown(stream,
                                 QUIC_STREAM_SHUTDOWN_FLAG_ABORT,
                                 authentication_shutdown_code);
            api_->ConnectionShutdown(connection,
                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                     authentication_shutdown_code);
        }
    }

    QUIC_STATUS on_stream_event(HQUIC stream,
                                StreamContext* context,
                                QUIC_STREAM_EVENT* event) {
        switch (event->Type) {
            case QUIC_STREAM_EVENT_START_COMPLETE:
                if (QUIC_FAILED(event->START_COMPLETE.Status)) {
                    api_->ConnectionShutdown(context->connection,
                                             QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                             authentication_shutdown_code);
                }
                break;
            case QUIC_STREAM_EVENT_RECEIVE:
                for (std::uint32_t index = 0; index < event->RECEIVE.BufferCount; ++index) {
                    const auto& input = event->RECEIVE.Buffers[index];

                    try {
                        if (!context->handshake.authenticated() &&
                            auth::ServerHandshake::Clock::now() >= context->deadline) {
                            log_noexcept(logger_,
                                         core::LogLevel::warning,
                                         "relay authentication deadline expired");
                            api_->ConnectionShutdown(context->connection,
                                                     QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                     authentication_shutdown_code);
                            return QUIC_STATUS_SUCCESS;
                        }

                        const auto frames = context->decoder.push(std::span<const std::byte>(
                            reinterpret_cast<const std::byte*>(input.Buffer), input.Length));

                        for (const auto& frame : frames) {
                            if (context->handshake.authenticated()) {
                                handle_control_frame(context, frame);
                            } else {
                                handle_auth_frame(stream, context, frame);
                            }
                        }
                    } catch (const std::exception& error) {
                        log_noexcept(logger_,
                                     core::LogLevel::warning,
                                     "invalid relay authentication response: " +
                                         std::string(error.what()));
                        api_->ConnectionShutdown(context->connection,
                                                 QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                                 authentication_shutdown_code);
                        return QUIC_STATUS_SUCCESS;
                    }
                }
                break;
            case QUIC_STREAM_EVENT_SEND_COMPLETE:
                complete_send(event);
                break;
            case QUIC_STREAM_EVENT_PEER_SEND_ABORTED:
            case QUIC_STREAM_EVENT_PEER_RECEIVE_ABORTED:
            case QUIC_STREAM_EVENT_PEER_SEND_SHUTDOWN:
                api_->ConnectionShutdown(context->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
                break;
            case QUIC_STREAM_EVENT_SHUTDOWN_COMPLETE:
                {
                    std::lock_guard lock(context->state->mutex);
                    if (context->state->control_stream == stream) {
                        context->state->control_stream = nullptr;
                        context->state->authenticated = false;
                        authenticated_.store(false);
                        clear_peer_states();
                        fail_pending(*context->state, "relay control stream ended");
                    }
                }
                if (!event->SHUTDOWN_COMPLETE.AppCloseInProgress) {
                    api_->StreamClose(stream);
                }
                delete context;
                break;
            default:
                break;
        }

        return QUIC_STATUS_SUCCESS;
    }

    void handle_auth_frame(const HQUIC stream,
                           StreamContext* context,
                           const protocol::Frame& frame) {
        if (frame.type == protocol::MessageType::server_hello) {
            const auto response = context->handshake.handle_challenge(frame);
            if (!(context->state->tcp
                    ? context->state->tcp->enqueue(response)
                    : QUIC_SUCCEEDED(send_frame(api_, stream, response, context->state->sends)))) {
                throw std::runtime_error("authentication proof send failed");
            }

            return;
        }

        if (frame.type != protocol::MessageType::auth_result) {
            throw std::runtime_error("unexpected relay authentication frame");
        }

        if (!context->handshake.handle_result(frame)) {
            record_error("relay authentication rejected");
            log_noexcept(logger_, core::LogLevel::warning, "relay authentication rejected");
            if (context->state->tcp) {
                context->state->tcp->stop();
            } else {
                api_->ConnectionShutdown(context->connection,
                                         QUIC_CONNECTION_SHUTDOWN_FLAG_NONE,
                                         authentication_shutdown_code);
            }
            return;
        }

        const auto session_id = context->handshake.session_id();

        if (!session_id) {
            throw std::runtime_error("relay accepted authentication without a session id");
        }

        if (context->connection != nullptr) {
            const auto settings_status = enable_authenticated_connection(
                api_, context->connection, options_.idle_timeout,
                options_.keep_alive_interval_ms);
            if (QUIC_FAILED(settings_status)) {
                throw std::runtime_error("authenticated connection settings failed: " +
                                         status_text(settings_status));
            }
        }

        set_session(*session_id);

        const auto signed_key = context->handshake.signed_device_key();
        if (!signed_key) {
            throw std::runtime_error("authenticated client has no signed packet key");
        }
        {
            std::lock_guard lock(peer_state_mutex_);
            own_signed_key_ = *signed_key;
        }

        {
            std::lock_guard lock(context->state->mutex);
            context->state->ever_authenticated = true;
            context->state->session_id = *session_id;
            if (!stop_requested_.load() &&
                (context->state->connection != nullptr || context->state->tcp)) {
                context->state->control_stream = stream;
                context->state->authenticated = true;
                authenticated_.store(true);
            }
        }

        if (options_.enable_capability_negotiation &&
            !send_client_frame(context->state, {protocol::MessageType::network_list_request,
                protocol::capability_request_id, protocol::encode_capability_offer({})})) {
            throw std::runtime_error("capability negotiation could not be sent");
        }

        log_noexcept(logger_,
                     core::LogLevel::info,
                     "relay authentication completed for device " +
                         identity_->device_id_hex());
    }

    void handle_forwarded_packet(const std::span<const std::byte> payload) {
        auto delivery = protocol::decode_forwarded_network_packet(payload);
        {
            std::lock_guard lock(peer_state_mutex_);
            const auto found = peer_states_.find(delivery.packet.network_id);
            if (found == peer_states_.end() || !policy_current_locked(found->second) ||
                found->second.key_epoch != delivery.packet.key_epoch ||
                (found->second.own_address != delivery.packet.destination_ipv4 &&
                 !protocol::is_ipv4_fanout_destination(
                     delivery.packet.destination_ipv4,
                     found->second.subnet_address,
                     found->second.prefix_length)) ||
                std::none_of(found->second.peers.begin(), found->second.peers.end(),
                    [&](const auto& peer) {
                        return peer.device_id == delivery.sender_device_id &&
                               peer.signed_key.has_value();
                    })) {
                data_dropped_.fetch_add(1);
                return;
            }
        }
        {
            std::lock_guard lock(event_queue_mutex_);
            auto ticket = event_budget_.reserve(
                sizeof(protocol::ForwardedNetworkPacket) + delivery.packet.ciphertext.size(), false);
            if (!ticket) {
                data_dropped_.fetch_add(1);
                return;
            }
            event_queue_.push_back({std::move(delivery), std::move(*ticket)});
        }
        data_received_.fetch_add(1);
        event_queue_wake_.notify_one();
    }

    void handle_control_frame(StreamContext* context, const protocol::Frame& frame) {
        if (frame.type == protocol::MessageType::peer_candidates_ack) {
            if (!frame.payload.empty()) throw std::runtime_error("invalid candidate acknowledgement");
            return;
        }
        if (frame.type == protocol::MessageType::peer_candidates_forward) {
            auto x=p2p::decode_candidates(frame.payload);
            std::lock_guard lock(peer_state_mutex_);
            const auto n=peer_states_.find(x.network_id);
            if (frame.request_id || !negotiated_capabilities_.supports(protocol::Capability::peer_candidates) ||
                !own_signed_key_ || x.recipient!=identity_->device_id() ||
                x.recipient_session!=own_signed_key_->encryption_public_key || n==peer_states_.end() ||
                x.key_epoch!=n->second.key_epoch) return;
            const auto p=std::find_if(n->second.peers.begin(),n->second.peers.end(),[&](const auto& peer){return peer.device_id==x.sender;});
            if (p==n->second.peers.end() || !p->signed_key || p->signed_key->encryption_public_key!=x.sender_session) return;
            if (candidate_inbox_.size()<64) candidate_inbox_.push_back(std::move(x));
            return;
        }
        if (frame.request_id == protocol::capability_request_id) {
            protocol::NegotiatedCapabilities selected;
            if (frame.type == protocol::MessageType::network_list_result) {
                selected = protocol::decode_capability_selection(frame.payload);
                if (selected.wire_version != protocol::protocol_version ||
                    (selected.features & ~protocol::supported_capabilities) != 0)
                    throw std::runtime_error("relay selected unsupported capabilities");
            } else if (frame.type != protocol::MessageType::error &&
                       frame.type != protocol::MessageType::network_operation_result) {
                throw std::runtime_error("unexpected capability negotiation response");
            }
            std::lock_guard lock(peer_state_mutex_);
            negotiated_capabilities_ = selected;
            capabilities_received_=true;capability_wake_.notify_all();
            return;
        }

        if (frame.type == protocol::MessageType::network_packet_forward) {
            if (frame.request_id != 0) {
                throw std::runtime_error("forwarded packet has a request id");
            }
            handle_forwarded_packet(frame.payload);
            return;
        }
        if (frame.type == protocol::MessageType::network_peer_state_update ||
            frame.type == protocol::MessageType::network_peer_state_revoked) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network peer update has a request id");
            }
            if (frame.type == protocol::MessageType::network_peer_state_update) {
                apply_peer_state(context->state, context->handshake.encryption_key(),
                                 protocol::decode_network_peer_state(frame.payload));
            } else {
                apply_peer_revocation(
                    protocol::decode_network_peer_revocation(frame.payload));
            }
            return;
        }
        if (frame.type == protocol::MessageType::network_key_envelope) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network key envelope has a request id");
            }
            apply_network_key_envelope(
                context->handshake.encryption_key(),
                protocol::decode_network_key_envelope(frame.payload));
            return;
        }
        if (frame.request_id == 0 &&
            frame.type == protocol::MessageType::network_operation_result) {
            const auto result = protocol::decode_network_operation_result(frame.payload);
            if (result.operation != protocol::NetworkOperation::key_publish) {
                throw std::runtime_error("unexpected unrequested network result");
            }
            if (result.code != protocol::NetworkResultCode::success) {
                log_noexcept(logger_, core::LogLevel::warning,
                    "network key publication rejected: " +
                    std::string(protocol::network_result_code_name(result.code)));
            }
            return;
        }
        if (frame.type == protocol::MessageType::error && frame.request_id == 0) {
            if (!frame.payload.empty()) {
                throw std::runtime_error("invalid network key publication error");
            }
            log_noexcept(logger_, core::LogLevel::warning,
                         "network key publication rejected by relay");
            return;
        }
        if (frame.type == protocol::MessageType::network_event) {
            if (frame.request_id != 0) {
                throw std::runtime_error("network event has a request id");
            }
            const auto event = protocol::decode_network_event(frame.payload);
            log_noexcept(logger_, core::LogLevel::info,
                         "network event received: " +
                             std::string(protocol::network_event_kind_name(event.kind)));

            {
                std::lock_guard lock(event_queue_mutex_);
                auto ticket = event_budget_.reserve(sizeof(protocol::NetworkEvent), true);
                if (!ticket && !event_queue_.empty()) {
                    event_queue_.pop_front();
                    ticket = event_budget_.reserve(sizeof(protocol::NetworkEvent), true);
                    log_noexcept(logger_, core::LogLevel::warning,
                                 "network event handler queue overflow");
                }
                if (!ticket) {
                    throw std::runtime_error("network event handler queue is full");
                }
                event_queue_.push_back({event, std::move(*ticket)});
            }
            event_queue_wake_.notify_one();
            return;
        }

        if (frame.request_id == 0) {
            throw std::runtime_error("control response has a zero request id");
        }

        std::lock_guard lock(context->state->mutex);
        const auto found = context->state->pending.find(frame.request_id);
        if (found == context->state->pending.end()) {
            log_noexcept(logger_, core::LogLevel::warning,
                         "late or unknown network control response ignored");
            return;
        }

        const auto expected = found->second->operation;
        if (found->second->request_type == protocol::MessageType::network_management_request && frame.type == protocol::MessageType::network_management_result) {
            static_cast<void>(protocol::decode_management_result(frame.payload));
        } else if (found->second->request_type == protocol::MessageType::user_access_request &&
            frame.type == protocol::MessageType::user_access_result) {
            static_cast<void>(protocol::decode_access_result(frame.payload));
        } else if (frame.type == protocol::MessageType::network_operation_result &&
                   found->second->request_type != protocol::MessageType::user_access_request && found->second->request_type != protocol::MessageType::network_management_request) {
            const auto result = protocol::decode_network_operation_result(frame.payload);
            if (result.operation != expected) {
                throw std::runtime_error("network control response operation mismatch");
            }
            if (found->second->network_id &&
                result.network_id != *found->second->network_id) {
                throw std::runtime_error("network control response network mismatch");
            }
        } else if (frame.type == protocol::MessageType::network_list_result &&
                   expected == protocol::NetworkOperation::list) {
            static_cast<void>(protocol::decode_network_list_result(frame.payload));
        } else if (frame.type == protocol::MessageType::network_peer_state_result &&
                   expected == protocol::NetworkOperation::peer_state) {
            const auto state = protocol::decode_network_peer_state(frame.payload);
            verify_peer_keys(state);
            if (!found->second->network_id ||
                state.network_id != *found->second->network_id) {
                throw std::runtime_error("network peer state response network mismatch");
            }
        } else if (frame.type == protocol::MessageType::error) {
            if (!frame.payload.empty()) {
                throw std::runtime_error("network control error has an invalid payload");
            }
            found->second->failure = "relay rejected network control request";
        } else {
            throw std::runtime_error("unexpected relay control response");
        }

        found->second->response = frame;
        found->second->finished = true;
        found->second->wake.notify_all();
        context->state->pending.erase(found);
    }

    std::unique_ptr<RelayPool> pool_;
    mutable std::mutex selection_mutex_;
    auth::RelayEndpoint selected_relay_;
    std::chrono::steady_clock::time_point next_directory_refresh_{};
    bool udp_recovered_=false;
    QuicClientOptions options_;
    core::Logger& logger_;
    ReconnectBackoff reconnect_;
    std::unique_ptr<auth::DeviceIdentity> identity_;
    std::unique_ptr<auth::AuthToken> auth_token_;
    const QUIC_API_TABLE* api_ = nullptr;
    HQUIC registration_ = nullptr;
    HQUIC configuration_ = nullptr;
    std::atomic_bool running_ = false;
    std::atomic_bool connected_ = false;
    std::atomic_bool authenticated_ = false;
    std::atomic_bool stop_requested_ = false;
    std::atomic<std::uint64_t> received_datagrams_ = 0;
    std::atomic<std::uint32_t> reconnect_count_ = 0;
    mutable std::mutex diagnostics_mutex_;
    std::string last_error_;
    core::ErrorCode last_error_code_ = core::ErrorCode::none;
    std::atomic<std::uint64_t> data_sent_ = 0, data_received_ = 0, data_dropped_ = 0;
    mutable std::mutex session_mutex_;
    std::optional<auth::SessionId> session_id_;
    mutable std::mutex active_mutex_;
    std::weak_ptr<AttemptState> active_attempt_;
    protocol::NegotiatedCapabilities negotiated_capabilities_;
    bool capabilities_received_=false;
    std::condition_variable capability_wake_;
    std::vector<p2p::CandidateExchange> candidate_inbox_;
    std::atomic<std::uint32_t> next_request_id_ = 2;
    std::mutex event_handler_mutex_;
    mutable std::mutex peer_state_mutex_;
    std::optional<auth::SignedDeviceKey> own_signed_key_;
    std::map<protocol::NetworkId, protocol::NetworkPeerState> peer_states_;
    std::map<protocol::NetworkId,std::chrono::steady_clock::time_point> policy_leases_;
    [[nodiscard]] bool policy_current_locked(const protocol::NetworkPeerState& state) const {
        if(!state.policy)return true;
        const auto lease=policy_leases_.find(state.network_id);
        return lease!=policy_leases_.end() && std::chrono::steady_clock::now()-lease->second<std::chrono::seconds(6);
    }
    void renew_policy_leases(std::stop_token stop) noexcept {
        std::size_t cursor=0;
        while(!stop.stop_requested()) {
            try {
                std::vector<protocol::NetworkId> networks;
                if(options_.enable_policy_refresh && authenticated_.load() && !stop_requested_.load()) {
                    std::lock_guard lock(peer_state_mutex_);
                    for(const auto& [id,state]:peer_states_)if(state.policy)networks.push_back(id);
                }
                if(!networks.empty()) {
                    const auto id=networks[cursor++%networks.size()];bool due=true;
                    {std::lock_guard lock(peer_state_mutex_);const auto last=policy_leases_.find(id);due=last==policy_leases_.end() || std::chrono::steady_clock::now()-last->second>=std::chrono::seconds(2);}
                    if(due)static_cast<void>(fetch_peer_state(id,std::chrono::milliseconds(500)));
                }
            }catch(...){} // Failure leaves the lease to expire; data never falls back around it.
            for(unsigned i=0;i<3 && !stop.stop_requested();++i)std::this_thread::sleep_for(std::chrono::milliseconds(40));
        }
    }
    std::jthread policy_worker_;
    std::map<protocol::NetworkId, NetworkKeySnapshot> network_keys_;
    std::map<protocol::NetworkId, std::uint64_t> peer_revisions_;
    std::function<void(const protocol::NetworkEvent&)> event_handler_;
    std::function<void(const protocol::ForwardedNetworkPacket&)> encrypted_packet_handler_;
    std::mutex event_queue_mutex_;
    std::condition_variable event_queue_wake_;
    struct QueuedEvent {
        std::variant<protocol::NetworkEvent, protocol::ForwardedNetworkPacket> message;
        SendBudget::Ticket ticket;
    };
    SendBudget event_budget_;
    std::deque<QueuedEvent> event_queue_;
    std::thread event_worker_;
    bool event_worker_stopping_ = false;
    std::atomic_bool trust_rejected_=false;
    std::mutex delay_mutex_;
    std::condition_variable delay_wake_;
    std::mutex run_mutex_;
    std::condition_variable run_complete_;
};

QuicRelayServer::QuicRelayServer(QuicServerOptions options,
                                core::Logger& logger,
                                relay::NetworkControlChannel& control_channel)
    : impl_(std::make_unique<Impl>(std::move(options), logger, &control_channel)) {
}

QuicRelayServer::QuicRelayServer(QuicServerOptions options,core::Logger& logger)
    :impl_(std::make_unique<Impl>(std::move(options),logger,nullptr)){}

QuicRelayServer::~QuicRelayServer() = default;

void QuicRelayServer::start() {
    impl_->start();
}

void QuicRelayServer::enable_quic() {
    impl_->enable_quic();
}

void QuicRelayServer::stop() noexcept {
    impl_->stop();
}

bool QuicRelayServer::running() const noexcept {
    return impl_->running();
}

QuicRelayClient::QuicRelayClient(QuicClientOptions options, core::Logger& logger)
    : impl_(std::make_unique<Impl>(std::move(options), logger)) {
}

QuicRelayClient::~QuicRelayClient() = default;

void QuicRelayClient::run(const std::stop_token stop_token) {
    impl_->run(stop_token);
}

void QuicRelayClient::stop() noexcept {
    impl_->stop();
}

bool QuicRelayClient::running() const noexcept {
    return impl_->running();
}

bool QuicRelayClient::connected() const noexcept {
    return impl_->connected();
}

bool QuicRelayClient::authenticated() const noexcept {
    return impl_->authenticated();
}

std::optional<auth::SessionId> QuicRelayClient::session_id() const noexcept {
    return impl_->session_id();
}

std::uint16_t QuicRelayClient::max_datagram_size() const noexcept {
    return impl_->max_datagram_size();
}

std::uint64_t QuicRelayClient::received_datagram_count() const noexcept {
    return impl_->received_datagram_count();
}

bool QuicRelayClient::using_tcp_fallback() const noexcept {
    return impl_->using_tcp_fallback();
}

protocol::NegotiatedCapabilities QuicRelayClient::capabilities() const {
    return impl_->capabilities();
}

auth::RelayEndpoint QuicRelayClient::selected_relay() const {return impl_->selected_relay();}

ClientDiagnostics QuicRelayClient::diagnostics() const {
    return impl_->diagnostics();
}

protocol::ManagementResult QuicRelayClient::manage_network(const protocol::ManagementRequest& request,const std::chrono::milliseconds timeout) { return impl_->manage_network(request,timeout); }

protocol::AccessResult QuicRelayClient::access_request(const protocol::AccessRequest& request,
    const std::chrono::milliseconds timeout) { return impl_->access_request(request,timeout); }

protocol::NetworkOperationResult QuicRelayClient::create_network(
    std::string name, const std::chrono::milliseconds timeout) {
    return impl_->create_network(std::move(name), timeout);
}

NetworkListReply QuicRelayClient::list_networks(const std::chrono::milliseconds timeout) {
    return impl_->list_networks(timeout);
}

protocol::NetworkOperationResult QuicRelayClient::join_network(
    const protocol::NetworkId& network_id, const std::chrono::milliseconds timeout) {
    return impl_->join_network(network_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::leave_network(
    const protocol::NetworkId& network_id, const std::chrono::milliseconds timeout) {
    return impl_->leave_network(network_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::invite_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->invite_member(network_id, device_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::approve_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->approve_member(network_id, device_id, timeout);
}

protocol::NetworkOperationResult QuicRelayClient::kick_member(
    const protocol::NetworkId& network_id,
    const protocol::NetworkDeviceId& device_id,
    const std::chrono::milliseconds timeout) {
    return impl_->kick_member(network_id, device_id, timeout);
}

NetworkPeerStateReply QuicRelayClient::fetch_peer_state(
    const protocol::NetworkId& network_id,
    const std::chrono::milliseconds timeout) {
    return impl_->fetch_peer_state(network_id, timeout);
}

std::optional<protocol::NetworkPeerState> QuicRelayClient::cached_peer_state(
    const protocol::NetworkId& network_id) const {
    return impl_->cached_peer_state(network_id);
}

std::vector<protocol::NetworkPeerState> QuicRelayClient::cached_peer_states() const {
    return impl_->cached_peer_states();
}

std::optional<NetworkKeySnapshot> QuicRelayClient::cached_network_key(
    const protocol::NetworkId& network_id) const {
    return impl_->cached_network_key(network_id);
}

std::optional<PacketIdentitySnapshot> QuicRelayClient::cached_packet_identity() const {
    return impl_->cached_packet_identity();
}

void QuicRelayClient::set_network_event_handler(
    std::function<void(const protocol::NetworkEvent&)> handler) {
    impl_->set_network_event_handler(std::move(handler));
}

void QuicRelayClient::send_encrypted_packet(
    const protocol::EncryptedNetworkPacket& packet) {
    impl_->send_encrypted_packet(packet);
}

void QuicRelayClient::set_encrypted_packet_handler(
    std::function<void(const protocol::ForwardedNetworkPacket&)> handler) {
    impl_->set_encrypted_packet_handler(std::move(handler));
}

}

namespace lanlink::transport {
bool QuicRelayClient::publish_peer_candidates(const p2p::CandidateExchange& x) {return impl_->publish_peer_candidates(x);}
std::vector<p2p::CandidateExchange> QuicRelayClient::take_peer_candidates() {return impl_->take_peer_candidates();}
}
