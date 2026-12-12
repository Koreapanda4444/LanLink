#include "lanlink/transport/quic.hpp"
#include "lanlink/transport/quic_version.hpp"
#include "lanlink/auth/handshake.hpp"
#include "lanlink/auth/identity.hpp"
#include "lanlink/core/logger.hpp"
#include "lanlink/protocol/codec.hpp"
#include "lanlink/protocol/network_messages.hpp"
#include "lanlink/protocol/packet_messages.hpp"
#include "lanlink/protocol/stream_decoder.hpp"
#include "lanlink/transport/tls.hpp"
#include "quic_common.hpp"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstddef>
#include <cstdint>
#include <functional>
#include <memory>
#include <mutex>
#include <new>
#include <optional>
#include <span>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>
#include <thread>
#include "lanlink/auth/relay_health.hpp"
#include "lanlink/protocol/ipv4_fanout.hpp"
#include "lanlink/relay/network_control_channel.hpp"
#include "lanlink/transport/relay_bridge.hpp"
#include "lanlink/transport/relay_probe.hpp"
#ifdef _WIN32
#include "windows_certificate.hpp"
#endif

namespace lanlink::transport {
using namespace quic_detail;
namespace {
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

}
