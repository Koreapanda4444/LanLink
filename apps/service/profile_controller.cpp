#include "profile_controller.hpp"
#include "lanlink/protocol/binary.hpp"
#include "lanlink/protocol/network_usage.hpp"
#include "lanlink/transport/device_registration.hpp"
#include "lanlink/transport/tls.hpp"
#include <algorithm>
#include <openssl/crypto.h>
namespace lanlink::service {
namespace {
std::filesystem::path directory(const core::RuntimeConfig& c){return c.device_identity_file.parent_path()/"profiles";}
bool mutates(protocol::LocalCommand c) {
    using C = protocol::LocalCommand;
    return c == C::create || c == C::join || c == C::leave || c == C::invite || c == C::approve ||
           c == C::kick || c == C::network_management || c == C::user_access || c == C::routing_options ||
           c == C::network_use;
}
}
ProfileController::ProfileController(core::RuntimeConfig c,const ServiceHooks& hooks):base_(std::move(c)),hooks_(hooks),profiles_(directory(base_)) {
    std::error_code error;
    managed_=!profiles_.available() || std::filesystem::exists(directory(base_)/"servers.state",error) || static_cast<bool>(error);
    if(profiles_.available() && profiles_.auto_connect())active_id_=profiles_.state().selected_id;
    const auto nonce=auth::random_nonce();std::uint64_t epoch=0;for(unsigned i=0;i<8;++i)epoch=(epoch<<8)|std::to_integer<unsigned>(nonce[i]);epoch_=(epoch & 0x7fffffffffffffffULL)+1;
    pipe_=std::make_unique<transport::LocalPipeServer>([this](const auto& q){return dispatch(q);});
}
ProfileController::~ProfileController(){if(pipe_)pipe_->stop();}
std::optional<core::RuntimeConfig> ProfileController::configuration()const {
    std::lock_guard lock(profiles_mutex_);
    if(!profiles_.available())return std::nullopt;
    if(active_id_.empty()) {if(managed_ || (base_.relay_host.empty() && base_.bootstrap_mode=="manual"))return std::nullopt;return base_;}
    const auto p=profiles_.get(active_id_);auto c=base_;
    c.bootstrap_mode="manual";c.relay_host=p.profile.host;c.relay_port=p.profile.port;c.server_public_key_pin=p.profile.public_key_pin;
    c.device_identity_file=profiles_.identity_path(active_id_);c.auth_token_file=profiles_.credential_path(active_id_);return c;
}
std::string ProfileController::profile_error()const {std::lock_guard lock(profiles_mutex_);return profiles_.available()?std::string{}:profiles_.state().store_error;}
void ProfileController::update_base(core::RuntimeConfig c){std::lock_guard lock(profiles_mutex_);base_=std::move(c);++epoch_;}
void ProfileController::activate(Handler handler,std::uint64_t epoch){std::lock_guard lock(handler_mutex_);handler_=std::move(handler);handler_epoch_=epoch;idle_error_.clear();}
void ProfileController::idle(protocol::ClientConfigurationState state,std::string error){std::lock_guard lock(handler_mutex_);handler_={};handler_epoch_=0;idle_state_=state;idle_error_=std::move(error);}
protocol::ServerState ProfileController::server_request(const protocol::ServerRequest& q) {
    std::lock_guard lock(profiles_mutex_);const auto before=profiles_.state().connection_epoch;const auto was_managed=managed_;
    const bool was_available=profiles_.available();bool recovered=false;
    const auto synchronize_epoch = [&] {
        if(recovered || was_available!=profiles_.available() || before!=profiles_.state().connection_epoch || (was_managed!=managed_ && !base_.relay_host.empty()))++epoch_;
    };
    using A=protocol::ServerAction;
    try {
    switch(q.action) {
    case A::list:break;
    case A::save:result_id_=save_locked(q);managed_=true;break;
    case A::remove:profiles_.erase(q.profile.id);if(active_id_==q.profile.id)active_id_.clear();if(result_id_==q.profile.id)result_id_.clear();if(pending_join_ && pending_join_->profile_id==q.profile.id)pending_join_.reset();managed_=true;notice_.clear();break;
    case A::connect:profiles_.select(q.profile.id);active_id_=q.profile.id;pending_join_.reset();managed_=true;notice_.clear();break;
    case A::disconnect:profiles_.select("");active_id_.clear();pending_join_.reset();managed_=true;notice_.clear();break;
    case A::reload_store:
    case A::restore_store:
    case A::reset_store: {
        if(q.expected_epoch!=epoch_)throw std::runtime_error("Server selection changed. Review recovery again.");
        if(q.action!=A::reload_store && !q.confirm_change)throw std::runtime_error("Confirm profile recovery before changing the profile index");
        if(q.action==A::reload_store)profiles_.reload();
        else if(q.action==A::restore_store)profiles_.restore_backup();
        else profiles_.reset();
        active_id_=profiles_.auto_connect()?profiles_.state().selected_id:std::string{};
        pending_join_.reset();result_id_.clear();managed_=true;recovered=true;
        notice_="Profile index recovered. Original files and device keys were preserved.";
        break;
    }
    case A::set_auto_connect:
        profiles_.set_auto_connect(q.auto_connect);
        notice_=q.auto_connect?"Selected server will connect when the service starts":"Server connection on service startup is disabled";
        break;
    case A::enroll:enroll_locked(q.profile.id,q.registration_code,q.device_label);managed_=true;break;
    case A::accept_invitation: {
        if(q.expected_epoch!=epoch_)throw std::runtime_error("Server selection changed. Review the invitation again.");
        auto invitation=protocol::parse_server_invitation(q.invitation_uri);auto state=profiles_.state();state.selected_id=active_id_;std::string id;
        for(const auto& p:state.profiles)if(p.host==invitation.server.host && p.port==invitation.server.port && p.public_key_pin==invitation.server.public_key_pin){id=p.id;break;}
        if(!state.selected_id.empty() && state.selected_id!=id && !q.approve_server_switch)throw std::runtime_error("Confirm the server switch before connecting");
        if(id.empty() && !invitation.server.public_key_pin.empty() && !q.trust_invitation_pin)throw std::runtime_error("Confirm the server public key fingerprint before connecting");
        pending_join_.reset();
        if(id.empty()){id=profiles_.save(invitation.server);managed_=true;}
        if(!profiles_.get(id).profile.has_credential && !invitation.registration_code.empty())enroll_locked(id,invitation.registration_code,q.device_label.empty()?"Invited device":q.device_label);
        profiles_.select(id);active_id_=id;managed_=true;result_id_=id;
        pending_join_.reset();
        if(std::any_of(invitation.network_id.begin(),invitation.network_id.end(),[](auto b){return b!=std::byte{0};}))pending_join_=PendingJoin{id,std::move(invitation)};
        notice_=profiles_.get(id).profile.has_credential?"Connecting to the invited server":"Device registration required";
        break;
    }
    }
    } catch (...) {
        synchronize_epoch();
        throw;
    }
    synchronize_epoch();
    auto s=profiles_.state();s.connection_epoch=epoch_.load();s.selected_id=profiles_.available()?active_id_:std::string{};s.result_profile_id=result_id_;s.notice=notice_;return s;
}
void ProfileController::enroll_locked(std::string_view id,std::string_view code,std::string_view label) {
    const auto p=profiles_.get(id);transport::QuicClientOptions options;options.relay_host=p.profile.host;options.port=p.profile.port;options.server_public_key_pin=p.profile.public_key_pin;options.handshake_timeout=std::chrono::seconds(3);options.authentication_timeout=std::chrono::seconds(3);
    const auto identity=auth::DeviceIdentity::load_or_create(profiles_.identity_path(id));std::atomic_bool stopping=false;
    auto secret=transport::register_device(options,identity,code,label,stopping);
    try {profiles_.save_device_credential(id,secret);}catch(...){OPENSSL_cleanse(secret.data(),secret.size());throw;}
    OPENSSL_cleanse(secret.data(),secret.size());notice_="Device registered";
}
std::string ProfileController::save_locked(const protocol::ServerRequest& q) {
    protocol::validate_server_profile(q.profile);
    bool retain=false,changed=false;
    if(!q.profile.id.empty()) {
        const auto old=profiles_.get(q.profile.id).profile;
        changed=old.host!=q.profile.host || old.port!=q.profile.port || old.public_key_pin!=q.profile.public_key_pin;
        if(changed) {
            if(q.expected_epoch!=epoch_ || !q.confirm_change)throw std::runtime_error("Review and confirm how this server change affects device registration before saving");
            if(q.change==protocol::ServerChange::verified_move) {
                if(old.public_key_pin!=q.profile.public_key_pin)throw std::runtime_error("A public key change needs a separate trust update or a new server registration");
                std::atomic_bool stopping=false;
                auto expected=old.public_key_pin;
                if(expected.empty()) {
                    auto current=transport::TlsChannel::connect(old.host,old.port,std::chrono::seconds(3),stopping);
                    expected=current->verified_public_key_pin();current->stop();
                }
                auto candidate=transport::TlsChannel::connect(q.profile.host,q.profile.port,std::chrono::seconds(3),stopping,old.public_key_pin);
                const auto actual=candidate->verified_public_key_pin();candidate->stop();
                if(actual!=expected)throw std::runtime_error("The new address does not present the same server public key. No saved identity or credential was changed.");
                retain=true;
            } else if(q.change==protocol::ServerChange::trust_rotation) {
                if(q.profile.public_key_pin.empty() || old.public_key_pin==q.profile.public_key_pin)
                    throw std::runtime_error("Enter and independently verify the same server's new public key before updating trust");
                std::atomic_bool stopping=false;
                auto candidate=transport::TlsChannel::connect(q.profile.host,q.profile.port,std::chrono::seconds(3),stopping,q.profile.public_key_pin);
                candidate->stop();retain=true;
            }
        }
    }
    const auto id=profiles_.save(q.profile,q.credential,retain);
    if(changed)pending_join_.reset();
    notice_=!changed?std::string{}:retain?"Server identity verified. Device registration was preserved.":
        "A new local device identity will be used. Register it with the new server. Existing server memberships and ownership were not deleted.";
    return id;
}
void ProfileController::join_pending(transport::QuicRelayClient& client) {
    if(!client.authenticated())return;
    std::lock_guard lock(profiles_mutex_);
    if(!pending_join_)return;
    const auto selected=active_id_;
    if(selected!=pending_join_->profile_id){pending_join_.reset();return;}
    const auto p=profiles_.get(selected).profile;const auto& target=pending_join_->invitation.server;
    if(p.host!=target.host || p.port!=target.port || p.public_key_pin!=target.public_key_pin){pending_join_.reset();return;}
    if(std::chrono::steady_clock::now()<pending_join_->retry_at)return;
    try {
        const auto& invitation=pending_join_->invitation;
        // A successful one-use redemption can lose its reply during a disconnect.
        // Reconcile membership before retrying so the code is not redeemed twice.
        if(pending_join_->attempts) {
            const auto joined=client.list_networks();
            if(joined.code!=protocol::NetworkResultCode::success)throw std::runtime_error("Cannot confirm invited network membership");
            if(std::any_of(joined.result.networks.begin(),joined.result.networks.end(),[&](const auto& n){return n.network_id==invitation.network_id;})) {
                notice_="Joined invited network";pending_join_.reset();return;
            }
        }
        protocol::NetworkResultCode code;
        if(invitation.network_invitation.empty())code=client.join_network(invitation.network_id).code;
        else {protocol::AccessRequest request;request.action=protocol::AccessAction::invite_redeem;request.network_id=invitation.network_id;request.secret=invitation.network_invitation;code=client.access_request(request).code;}
        notice_=code==protocol::NetworkResultCode::success?"Joined invited network":code==protocol::NetworkResultCode::pending_approval?"Waiting for network owner approval":"Network invitation rejected or expired";
        pending_join_.reset();
    }catch(const std::exception&) {
        if(++pending_join_->attempts>=3){notice_="Network join interrupted. Review the invitation to try again.";pending_join_.reset();}
        else {notice_="Network join interrupted. Retrying after reconnect.";pending_join_->retry_at=std::chrono::steady_clock::now()+std::chrono::seconds(pending_join_->attempts);}
    }
}
protocol::LocalMessage ProfileController::dispatch(const protocol::LocalMessage& input) {
    namespace p=protocol;
    if(input.command==p::LocalCommand::server_profiles)return {input.command,true,false,p::encode_server_state(server_request(p::decode_server_request(input.payload)))};
    if(input.command==p::LocalCommand::stop) {if(!input.payload.empty())throw std::invalid_argument("stop does not accept a payload");hooks_.request_stop();return {input.command,true,false,{}};}
    p::LocalMessage q=input;bool scoped=false;std::uint64_t expected_epoch=0;
    if(input.command==p::LocalCommand::scoped_request) {
        p::BinaryReader r(input.payload);const auto expected=r.get<std::uint64_t>();expected_epoch=expected;const auto size=r.get<std::uint32_t>();q=p::decode_local_message(r.bytes(size));r.finish();
        if(q.response || q.error || q.command==p::LocalCommand::scoped_request || q.command==p::LocalCommand::server_profiles || q.command==p::LocalCommand::stop)throw std::invalid_argument("Invalid scoped service request");
        if(expected!=epoch_)throw std::runtime_error("Server selection changed. Refresh before retrying.");
        scoped=true;
    }
    bool managed;{std::lock_guard lock(profiles_mutex_);managed=managed_;}
    if(managed && mutates(q.command) && !scoped)throw std::runtime_error("Server-scoped authorization is required");
    std::lock_guard lock(handler_mutex_);
    if(scoped && expected_epoch!=epoch_)throw std::runtime_error("Server selection changed. Refresh before retrying.");
    if(handler_ && handler_epoch_==epoch_) {
        auto response=handler_(q);if(scoped){response.command=input.command;response.payload=p::encode_local_message({q.command,true,response.error,std::move(response.payload)});}return response;
    }
    std::vector<std::byte> payload;
    switch(q.command) {
    case p::LocalCommand::status:if(!q.payload.empty())throw std::invalid_argument("status does not accept a payload");payload.resize(8);payload[3]=static_cast<std::byte>(idle_state_);break;
    case p::LocalCommand::diagnostics:{if(!q.payload.empty())throw std::invalid_argument("diagnostics does not accept a payload");p::LocalDiagnostics d;d.configuration=idle_state_;d.last_error=idle_error_;payload=p::encode_local_diagnostics(d);break;}
    case p::LocalCommand::list:static_cast<void>(p::decode_network_list_request(q.payload));payload=p::encode_network_list_result({});break;
    case p::LocalCommand::network_use: {
        const auto request = p::decode_network_use_request(q.payload);
        if (request.action != p::NetworkUseAction::list)
            throw std::runtime_error("Connect to a server first");
        payload = p::encode_network_use_snapshot({});
        break;
    }
    case p::LocalCommand::activity:if(!q.payload.empty())throw std::invalid_argument("activity does not accept a payload");payload=p::encode_local_activity({});break;
    case p::LocalCommand::path_diagnostics:if(!q.payload.empty())throw std::invalid_argument("path diagnostics does not accept a payload");payload=p::encode_path_diagnostics({});break;
    case p::LocalCommand::game_diagnostics:if(!q.payload.empty())throw std::invalid_argument("game diagnostics does not accept a payload");payload=p::encode_game_diagnostics({});break;
    default:throw std::runtime_error(idle_error_.empty()?"Connect to a server first":idle_error_);
    }
    if(scoped)payload=p::encode_local_message({q.command,true,false,std::move(payload)});
    return {input.command,true,false,std::move(payload)};
}
}
