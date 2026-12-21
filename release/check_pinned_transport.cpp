// Private loopback fixture; never installed or packaged with the product.
#include "check_network_activation.hpp"
#include "lanlink/core/logger.hpp"
#include "lanlink/relay/network_control_channel.hpp"
#include "lanlink/transport/quic.hpp"
#include "lanlink/transport/tls.hpp"
#include <atomic>
#include <chrono>
#include <exception>
#include <iostream>
#include <thread>
#ifndef _WIN32
#include <csignal>
#endif

int main(int argc,char** argv) {
    using namespace lanlink;
    using namespace std::chrono_literals;
#ifndef _WIN32
    std::signal(SIGPIPE,SIG_IGN);
#endif
    try {
        if(argc!=5)throw std::invalid_argument("fixture directory, port, mode and host required");
        const std::filesystem::path root=argv[1];const std::string mode=argv[3];
        core::Logger logger(root/"check.log","transport-check",core::LogLevel::trace,1024*1024,1);
        storage::RelayStore database(root/"relay.db");relay::NetworkService networks(database);
        relay::NetworkControlChannel control(networks);
        transport::QuicServerOptions server_options;
        server_options.listen_host=std::string_view(argv[4])=="localhost"?"::1":"127.0.0.1";
        server_options.port=static_cast<std::uint16_t>(std::stoul(argv[2]));
        server_options.certificate_file=root/"cert.pem";server_options.private_key_file=root/"key.pem";
        server_options.auth_token_file=root/"master.token";server_options.enable_quic=mode!="recover";
        transport::QuicRelayServer server(server_options,logger,control);server.start();
        transport::QuicClientOptions options;options.relay_host=argv[4];options.port=server_options.port;
        options.identity_file=root/"client.identity";options.auth_token_file=server_options.auth_token_file;
        options.server_public_key_pin=transport::server_public_key_fingerprint(server_options.certificate_file);
        if(mode=="wrong-pin")options.server_public_key_pin[0]=options.server_public_key_pin[0]=='0'?'1':'0';
        options.force_tls = mode == "activation-tcp";
        options.handshake_timeout=1500ms;options.authentication_timeout=2s;
        options.tcp_probe_interval=300ms;options.reconnect_initial_delay=100ms;
        transport::QuicRelayClient client(options,logger);
        std::atomic_bool certificate_rejected=false;std::exception_ptr worker_error;
        std::jthread worker([&](std::stop_token stop){
            try{client.run(stop);}
            catch(const transport::CertificateVerificationError&){certificate_rejected=true;}
            catch(...){worker_error=std::current_exception();}
        });
        bool saw_tcp=false,passed=false;const bool blocked=mode.starts_with("wrong-") || mode=="expired";
        const auto deadline=std::chrono::steady_clock::now()+15s;
        while(std::chrono::steady_clock::now()<deadline) {
            const auto state=client.diagnostics();
            if(blocked) {
                if(state.authenticated)throw std::runtime_error("Untrusted server authenticated");
                if(!client.running() && state.last_error.find("certificate")!=std::string::npos && state.reconnects==0 && !state.tcp_fallback){passed=true;break;}
            }else if(state.authenticated) {
                if(mode=="recover" && state.tcp_fallback && !saw_tcp){saw_tcp=true;server.enable_quic();}
                if ((!state.tcp_fallback || mode == "activation-tcp") && (mode != "recover" || saw_tcp)) {
                    passed = true;
                    break;
                }
            }
            std::this_thread::sleep_for(20ms);
        }
        if (passed && mode.starts_with("activation"))
            check_network_activation(root, options, client, logger, mode == "activation-legacy");
        client.stop();worker.request_stop();worker.join();server.stop();
        if(worker_error)std::rethrow_exception(worker_error);
        if(blocked && !certificate_rejected.load())throw std::runtime_error("Certificate rejection was not propagated to the service caller");
        if(!passed)throw std::runtime_error("Pinned transport expectation failed: "+client.diagnostics().last_error);
        std::cout << mode << ": verified "
                  << (blocked ? "blocked before fallback"
                      : mode.starts_with("activation")
                          ? "two-network encrypted IPv4, activation isolation and compatibility"
                      : saw_tcp ? "TLS fallback then QUIC recovery"
                                : "QUIC authentication")
                  << '\n';
        return 0;
    }catch(const std::exception& error){std::cerr<<error.what()<<'\n';return 1;}
}
