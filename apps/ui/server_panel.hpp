#pragma once
#include "network_model.hpp"
#include "device_display.hpp"
#include "design.hpp"
#include "lanlink/protocol/join_target.hpp"
#include "lanlink/protocol/network_workflow.hpp"
#include "lanlink/core/component.hpp"
#include <imgui.h>
#include <array>
#include <algorithm>
#include <cstdio>
namespace lanlink::ui {
class ServerPanel {
public:
    ServerPanel(){copy(label_,computer_name());}
    void invitation(std::string uri) {
        legacy_=!std::string_view(uri).starts_with("lanlink://connect/");
        protocol::ServerInvitation parsed;
        if(legacy_){const auto join=protocol::parse_join_target(uri);parsed.network_id=join.network_id;parsed.network_invitation=join.invitation;parsed.server.name="Network invitation on current server";}
        else parsed=protocol::parse_server_invitation(uri);
        invitation_=std::move(uri);target_=parsed;review_=true;trust_=false;switch_=false;error_.clear();
    }
    void open_manager() { manager_=true; }
    void open_recovery() { recovery_=true; recovery_confirm_=false; }
    void add_server() {
        await_saved_=false;
        copy(label_,computer_name());editing_.clear();name_.fill(0);host_.fill(0);pin_.fill(0);credential_.fill(0);code_.fill(0);
        port_=4433;edit_=true;trust_=false;remove_=false;registration_tab_=false;change_kind_=1;confirm_change_=false;error_.clear();
    }
    void edit_server(const protocol::ServerProfile& p) {
        await_saved_=false;
        editing_=p.id;copy(name_,p.name);copy(host_,p.host);copy(pin_,p.public_key_pin);port_=p.port;
        credential_.fill(0);code_.fill(0);trust_=true;remove_=false;change_kind_=1;confirm_change_=false;error_.clear();edit_=true;registration_tab_=false;
    }
    void paste_invitation() { paste_=true; }
    void draw(NetworkModel& model,const NetworkSnapshot& state,core::UiLanguage language) {
        const auto t=[&](const char* en,const char* ko){return language==core::UiLanguage::korean?ko:en;};
        const auto send=[&](protocol::ServerRequest r){if(state.servers && !r.expected_epoch)r.expected_epoch=state.servers->connection_epoch;model.submit(protocol::LocalCommand::server_profiles,protocol::encode_server_request(r));};
        const auto safely=[&](auto fn){try{fn();error_.clear();}catch(const std::exception& e){error_=e.what();}};
        const auto manager_title=std::string(t("Servers","서버"))+"###server-manager";
        const auto settings_title=std::string(t("Server settings","서버 설정"))+"###server-settings";
        const auto invitation_title=std::string(t("Invitation","초대"))+"###server-invitation";
        const bool unavailable=state.servers && !state.servers->store_error.empty();
        if(unavailable && last_store_error_!=state.servers->store_error){last_store_error_=state.servers->store_error;open_recovery();}
        if(!unavailable)last_store_error_.clear();
        const auto recovery_title=std::string(t("Profile recovery","프로필 복구"))+"###profile-recovery";
        if(recovery_){ImGui::OpenPopup(recovery_title.c_str());recovery_=false;}
        design::prepare_popup();
        bool recovery_visible=true;
        if(ImGui::BeginPopupModal(recovery_title.c_str(),&recovery_visible,ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
            ImGui::TextWrapped("%s",t("The local service remains available. Profile recovery is separate from program Repair.","서비스의 로컬 제어는 계속 사용할 수 있습니다. 프로필 복구는 프로그램 파일 복구와 별개입니다."));
            if(unavailable)ImGui::TextWrapped("%s",state.servers->store_error.c_str());
            ImGui::TextWrapped("%s",t("Recovery preserves the original index as servers.state.saved-* and keeps device keys and credentials. Reset replaces only the saved server list, selection and startup-connection option. It does not delete networks or ownership on a server.","복구 시 원본 인덱스는 servers.state.saved-*로 보관하고 기기 키와 인증 파일은 유지합니다. 초기화는 저장된 서버 목록·선택 상태·시작 시 연결 옵션만 바꾸며, 서버의 네트워크나 소유권은 삭제하지 않습니다."));
            ImGui::BeginDisabled(state.busy || !state.servers);
            if(ImGui::Button(t("Reload profiles","다시 읽기")))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::reload_store;send(r);});
            ImGui::TextWrapped("%s",t("Restoring applies the backup's saved server selection and startup-connection setting. Confirm the recovered connection choice before continuing.","백업 복원은 저장된 서버 선택과 시작 시 연결 설정도 적용합니다. 복원되는 연결 선택을 확인한 뒤 진행하세요."));
            ImGui::Checkbox(t("I confirm applying the saved profile index and connection choice","저장된 프로필 목록과 연결 선택 적용을 확인했습니다"),&recovery_confirm_);
            ImGui::BeginDisabled(!recovery_confirm_ || !state.servers || (unavailable && !state.servers->can_restore_backup));
            if(ImGui::Button(t("Restore last good backup","마지막 정상 백업 복원")))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::restore_store;r.confirm_change=true;send(r);recovery_confirm_=false;});
            ImGui::EndDisabled();
            ImGui::BeginDisabled(!recovery_confirm_);
            if(ImGui::Button(t("Reset profile list","프로필 목록 초기화")))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::reset_store;r.confirm_change=true;send(r);recovery_confirm_=false;});
            ImGui::EndDisabled();ImGui::EndDisabled();
            if(!state.server_error.empty())ImGui::TextWrapped("%s",state.server_error.c_str());
            if(!error_.empty())ImGui::TextWrapped("%s",error_.c_str());
            if(ImGui::Button(t("Close","닫기")))ImGui::CloseCurrentPopup();
            ImGui::EndPopup();
        }
        if(state.servers) {
            const auto& s=*state.servers;
            if(await_saved_ && state.server_operation_generation>saved_generation_) {
                await_saved_=false;
                const auto found=std::find_if(s.profiles.begin(),s.profiles.end(),[&](const auto& p){return state.server_action==protocol::ServerAction::save && p.id==state.server_result_id;});
                if(found!=s.profiles.end()){editing_=found->id;registration_tab_=true;}
            }
            if(!editing_.empty() && std::none_of(s.profiles.begin(),s.profiles.end(),[&](const auto& p){return p.id==editing_;}))editing_.clear();
        }
        if(manager_){ImGui::OpenPopup(manager_title.c_str());manager_=false;}
        design::prepare_popup(520);
        bool manager_visible=true;
        if(ImGui::BeginPopupModal(manager_title.c_str(),&manager_visible,ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
            if(ImGui::BeginChild("server-list",design::size(0,180),ImGuiChildFlags_Borders)) {
                if(state.servers)for(const auto& p:state.servers->profiles) {
                    ImGui::PushID(p.id.c_str());
                    if(ImGui::Selectable(p.name.c_str(),editing_==p.id)) {
                        editing_=p.id;copy(name_,p.name);copy(host_,p.host);copy(pin_,p.public_key_pin);port_=p.port;
                        credential_.fill(0);code_.fill(0);trust_=true;remove_=false;change_kind_=1;confirm_change_=false;error_.clear();
                    }
                    ImGui::TextDisabled("%s",p.has_credential?t("Registered","등록됨"):t("Registration needed","기기 등록 필요"));
                    if(ImGui::IsItemHovered())ImGui::SetTooltip("%s:%u",p.host.c_str(),p.port);
                    ImGui::PopID();
                }
                if(!state.servers || state.servers->profiles.empty())ImGui::TextDisabled("%s",t("No saved servers","저장된 서버 없음"));
            }
            ImGui::EndChild();
            if(unavailable && ImGui::Button(t("Profile recovery","프로필 복구"))){open_recovery();ImGui::CloseCurrentPopup();}
            ImGui::BeginDisabled(unavailable);
            if(ImGui::Button(t("Add server","서버 추가"))){add_server();ImGui::CloseCurrentPopup();}
            ImGui::SameLine();ImGui::BeginDisabled(editing_.empty());
            if(ImGui::Button(t("Edit / register","수정 · 기기 등록"))){edit_=true;ImGui::CloseCurrentPopup();}
            ImGui::EndDisabled();
            bool registered=false;if(state.servers)for(const auto& p:state.servers->profiles)if(p.id==editing_)registered=p.has_credential;
            ImGui::SameLine();ImGui::BeginDisabled(state.busy || !registered);
            if(ImGui::Button(t("Connect","연결")))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::connect;r.profile.id=editing_;send(r);ImGui::CloseCurrentPopup();});
            ImGui::EndDisabled();
            if(ImGui::Button(t("Use invitation","초대 사용"))){paste_=true;ImGui::CloseCurrentPopup();}
            ImGui::EndDisabled();
            ImGui::SameLine();if(ImGui::Button(t("Close","닫기")))ImGui::CloseCurrentPopup();
            if(!state.server_error.empty())ImGui::TextWrapped("%s",core::localized_text(language,state.server_error).data());
            if(!error_.empty())ImGui::TextWrapped("%s",error_.c_str());
            ImGui::EndPopup();
        }
        const auto paste_title=std::string(t("Use invitation","초대 사용"))+"###paste-invitation";
        if(paste_){ImGui::OpenPopup(paste_title.c_str());paste_=false;}
        design::prepare_popup(500);
        bool paste_visible=true;
        if(ImGui::BeginPopupModal(paste_title.c_str(),&paste_visible,ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
            ImGui::TextUnformatted(t("Invitation link or code","초대 링크 또는 코드"));
            ImGui::SetNextItemWidth(-1);ImGui::InputText("##serverinvite",uri_.data(),uri_.size());
            ImGui::BeginDisabled(!uri_[0]);
            if(ImGui::Button(t("Review invitation","초대 확인")))safely([&]{invitation(uri_.data());ImGui::CloseCurrentPopup();});
            ImGui::EndDisabled();ImGui::SameLine();
            if(ImGui::Button(t("Cancel","취소")))ImGui::CloseCurrentPopup();
            if(!error_.empty())ImGui::TextWrapped("%s",error_.c_str());
            ImGui::EndPopup();
        }
        if(edit_){ImGui::OpenPopup(settings_title.c_str());edit_=false;}
        design::prepare_popup(520);
        bool settings_visible=true;
        if(ImGui::BeginPopupModal(settings_title.c_str(),&settings_visible,ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
            bool saved=false,registered=false;
            const protocol::ServerProfile* original=nullptr;
            if(state.servers)for(const auto& p:state.servers->profiles)if(p.id==editing_) {
                original=&p;
                saved=credential_[0]==0 && p.name==name_.data() && p.host==host_.data() && p.port==port_ && p.public_key_pin==pin_.data();
                registered=p.has_credential;
            }
            if(ImGui::BeginTabBar("server-settings-tabs")) {
                if(ImGui::BeginTabItem(t("Server","서버"))) {
                    ImGui::TextUnformatted(t("Server name","서버 이름"));
                    ImGui::SetNextItemWidth(-1);ImGui::InputText("##name",name_.data(),name_.size());
                    if(ImGui::BeginTable("server-address",2,ImGuiTableFlags_SizingStretchProp)) {
                        ImGui::TableSetupColumn("host",ImGuiTableColumnFlags_WidthStretch);ImGui::TableSetupColumn("port",ImGuiTableColumnFlags_WidthFixed,90);
                        ImGui::TableNextRow();ImGui::TableNextColumn();
                        ImGui::TextUnformatted(t("Host / IP","호스트 / IP"));ImGui::SetNextItemWidth(-1);
                        if(ImGui::InputText("##host",host_.data(),host_.size()))confirm_change_=false;
                        ImGui::TableNextColumn();ImGui::TextUnformatted(t("Port","포트"));ImGui::SetNextItemWidth(-1);
                        if(ImGui::InputInt("##port",&port_,0,0))confirm_change_=false;ImGui::EndTable();
                    }
                    ImGui::TextUnformatted(t("Certificate fingerprint (optional)","인증서 지문 (선택)"));
                    ImGui::SetNextItemWidth(-1);
                    if(ImGui::InputText("##pin",pin_.data(),pin_.size())){trust_=original && original->public_key_pin==pin_.data();confirm_change_=false;change_kind_=pin_[0]?2:0;}
                    ImGui::TextWrapped("%s",t("A certificate renewed with the same public key needs no profile change. Verify a new key independently with the operator.","같은 공개키로 인증서만 갱신했다면 프로필 변경이 필요하지 않습니다. 새 공개키는 운영자에게 별도로 확인하세요."));
                    if(pin_[0])ImGui::Checkbox(t("I verified this server fingerprint","서버 공개키 지문을 확인했습니다"),&trust_);
                    const bool key_changed=original && original->public_key_pin!=pin_.data();
                    const bool endpoint_changed=original && (original->host!=host_.data() || original->port!=port_ || key_changed);
                    if(endpoint_changed) {
                        ImGui::SeparatorText(t("Server change","서버 변경 방식"));
                        ImGui::BeginDisabled(key_changed);
                        if(ImGui::RadioButton(t("Verify the same server and keep registration","동일 서버 확인 후 기기 등록 유지"),change_kind_==1)){change_kind_=1;confirm_change_=false;}
                        ImGui::EndDisabled();
                        ImGui::BeginDisabled(!key_changed || !pin_[0]);
                        if(ImGui::RadioButton(t("Update the same server's trusted public key","동일 서버의 신뢰 공개키 갱신"),change_kind_==2)){change_kind_=2;confirm_change_=false;}
                        ImGui::EndDisabled();
                        if(ImGui::RadioButton(t("Replace with another server and register anew","다른 서버로 교체하고 새 기기로 등록"),change_kind_==0)){change_kind_=0;confirm_change_=false;}
                        ImGui::TextWrapped("%s",change_kind_==0?t("A new local identity is required. Existing memberships and ownership remain on the old server.","새 기기로 등록해야 합니다. 기존 서버의 네트워크 가입 상태와 소유권은 그대로 남습니다."):
                            t("The new endpoint must pass certificate, host and public-key checks before saved device files are reused.","새 주소의 인증서·호스트·공개키 검증을 통과해야 기존 기기 파일을 유지합니다."));
                        ImGui::Checkbox(change_kind_==2?t("The operator confirmed this is the same server's new key","같은 서버의 새 공개키임을 운영자에게 확인했습니다"):
                            change_kind_==0?t("I understand that registration is required","재등록이 필요함을 확인했습니다"):t("Verify the new address before preserving registration","새 주소 검증 후 등록 정보를 유지합니다"),&confirm_change_);
                    }
                    if(ImGui::CollapsingHeader(t("Existing individual credential (optional)","기존 개별 인증 정보 (선택)"))) {
                        ImGui::SetNextItemWidth(-1);ImGui::InputText("##individualcredential",credential_.data(),credential_.size(),ImGuiInputTextFlags_Password);
                        ImGui::TextWrapped("%s",t("Leave blank to keep a saved credential. Never enter the operator's master token.","비워 두면 저장된 인증 정보가 유지됩니다. 운영자의 관리용 토큰을 입력하지 마세요."));
                    }
                    ImGui::BeginDisabled(state.busy || unavailable || !name_[0] || !host_[0] || port_<1 || port_>65535 || (pin_[0] && !trust_) ||
                        (endpoint_changed && (!confirm_change_ || (change_kind_==1 && key_changed) || (change_kind_==2 && (!key_changed || !pin_[0])))));
                    if(design::button(t("Save server","서버 저장"),ImVec2(0,34),true))safely([&]{
                        protocol::ServerRequest r;r.action=protocol::ServerAction::save;
                        r.profile={editing_,name_.data(),host_.data(),static_cast<std::uint16_t>(port_),pin_.data()};r.credential=credential_.data();
                        if(endpoint_changed){r.change=static_cast<protocol::ServerChange>(change_kind_);r.confirm_change=confirm_change_;}
                        protocol::validate_server_profile(r.profile);saved_generation_=state.server_operation_generation;await_saved_=true;
                        send(r);credential_.fill(0);
                    });
                    ImGui::EndDisabled();
                    if(!editing_.empty() && ImGui::CollapsingHeader(t("Remove server","서버 삭제"))) {
                        ImGui::BeginDisabled(state.busy);
                        ImGui::Checkbox(t("Confirm deletion of selected profile","선택한 서버 프로필 삭제 확인"),&remove_);
                        if(remove_ && ImGui::Button(t("Delete server","서버 삭제")))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::remove;r.profile.id=editing_;send(r);editing_.clear();remove_=false;ImGui::CloseCurrentPopup();});
                        ImGui::EndDisabled();
                    }
                    ImGui::EndTabItem();
                }
                if(ImGui::BeginTabItem(t("Device","기기"),nullptr,registration_tab_?ImGuiTabItemFlags_SetSelected:0)) {
                    registration_tab_=false;
                    if(!saved)ImGui::TextWrapped("%s",t("Save changes before registering or connecting.","기기를 등록하거나 연결하기 전에 변경 내용을 저장하세요."));
                    if(registered) {
                        design::status(t("Registered","등록됨"),true);ImGui::Spacing();
                        if(state.servers && state.servers->selected_id==editing_ && !state.device_name.empty())ImGui::TextWrapped("%s",state.device_name.c_str());
                        ImGui::TextWrapped("%s",t("Connect this server to view or change its device name in Tools > Settings.","이 서버에 연결한 뒤 도구 > 설정에서 기기 이름을 확인하거나 변경하세요."));
                    } else {
                        ImGui::TextWrapped("%s",t("Enter a one-use code from the server operator.","서버 운영자가 발급한 일회용 코드를 입력하세요."));
                        ImGui::TextUnformatted(t("Registration code","등록 코드"));ImGui::SetNextItemWidth(-1);
                        ImGui::InputText("##registration-code",code_.data(),code_.size(),ImGuiInputTextFlags_Password);
                        ImGui::TextUnformatted(t("Device label","기기 이름"));ImGui::SetNextItemWidth(-1);
                        ImGui::InputText("##device-label",label_.data(),label_.size());
                        ImGui::BeginDisabled(state.busy || !saved || editing_.empty() || !code_[0] || !label_[0]);
                        if(design::button(t("Register device","기기 등록"),ImVec2(0,34),true))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::enroll;r.profile.id=editing_;r.registration_code=code_.data();r.device_label=label_.data();send(r);code_.fill(0);});
                        ImGui::EndDisabled();
                    }
                    ImGui::BeginDisabled(state.busy || !saved || !registered);
                    if(design::button(t("Connect","연결"),ImVec2(0,34),true))safely([&]{protocol::ServerRequest r;r.action=protocol::ServerAction::connect;r.profile.id=editing_;send(r);ImGui::CloseCurrentPopup();});
                    ImGui::EndDisabled();ImGui::EndTabItem();
                }
                ImGui::EndTabBar();
            }
            ImGui::Separator();
            if(ImGui::Button(t("Close","닫기"))){credential_.fill(0);code_.fill(0);remove_=false;await_saved_=false;ImGui::CloseCurrentPopup();}
            if(!state.server_error.empty())ImGui::TextWrapped("%s",core::localized_text(language,state.server_error).data());
            if(!error_.empty())ImGui::TextWrapped("%s",error_.c_str());
            ImGui::EndPopup();
        }
        if(!settings_visible){credential_.fill(0);code_.fill(0);remove_=false;await_saved_=false;}
        if(review_){ImGui::OpenPopup(invitation_title.c_str());review_=false;}
        design::prepare_popup(520);
        bool review_visible=true;
        if(ImGui::BeginPopupModal(invitation_title.c_str(),&review_visible,ImGuiWindowFlags_AlwaysAutoResize | ImGuiWindowFlags_NoMove)) {
            if(legacy_) {
                ImGui::TextUnformatted(t("Review network invitation","네트워크 초대 확인"));
                ImGui::TextUnformatted(t("Join using the currently connected server.","현재 연결된 서버에서 네트워크에 가입합니다."));
                if(state.servers)for(const auto& p:state.servers->profiles)if(p.id==state.servers->selected_id)
                    ImGui::TextWrapped("%s / %s:%u",p.name.c_str(),p.host.c_str(),p.port);
            } else {
                ImGui::TextUnformatted(t("Review server and network invitation","서버 및 네트워크 초대 확인"));
                ImGui::TextWrapped("%s\n%s:%u",target_.server.name.c_str(),target_.server.host.c_str(),target_.server.port);
                ImGui::TextWrapped("%s: %s",t("Server public key","서버 공개키"),target_.server.public_key_pin.empty()?t("Normal certificate validation","일반 인증서 검증"):target_.server.public_key_pin.c_str());
                if(!target_.server.public_key_pin.empty())ImGui::Checkbox(t("I verified this server fingerprint","서버 공개키 지문을 확인했습니다"),&trust_);
                ImGui::Checkbox(t("Approve switching to this server","이 서버로 연결 전환 승인"),&switch_);
            }
            std::string network;for(auto b:target_.network_id){const auto n=std::to_integer<unsigned>(b);network+="0123456789abcdef"[n>>4];network+="0123456789abcdef"[n&15];}
            ImGui::TextWrapped("%s: %s",t("Target network","대상 네트워크"),network==std::string(32,'0')?t("None","없음"):network.c_str());
            ImGui::TextWrapped("%s",t("Network access still requires the network owner's permission.","네트워크 가입에는 해당 네트워크의 권한이 필요합니다."));
            ImGui::BeginDisabled(state.busy || (legacy_ ? (!state.service_online || !state.diagnostics || !state.diagnostics->authenticated) : (!state.servers || (!target_.server.public_key_pin.empty() && !trust_) || !switch_)));
            if(!legacy_){ImGui::TextUnformatted(t("Device label","기기 이름"));ImGui::SetNextItemWidth(-1);ImGui::InputText("##invitation-device-name",label_.data(),label_.size());}
            if(design::button(t("Accept invitation","초대 수락"),ImVec2(0,34),true))safely([&]{if(legacy_){const auto q=protocol::join_network_command(invitation_,"");model.submit(q.command,q.payload);invitation_.clear();ImGui::CloseCurrentPopup();return;}protocol::ServerRequest r;r.action=protocol::ServerAction::accept_invitation;r.expected_epoch=state.servers->connection_epoch;r.invitation_uri=invitation_;r.approve_server_switch=switch_;r.trust_invitation_pin=trust_;r.device_label=label_[0]?label_.data():"LanLink device";send(r);invitation_.clear();uri_.fill(0);ImGui::CloseCurrentPopup();});
            ImGui::EndDisabled();ImGui::SameLine();if(ImGui::Button(t("Cancel","취소"))){invitation_.clear();uri_.fill(0);ImGui::CloseCurrentPopup();}
            ImGui::EndPopup();
        }
        if(!review_visible){invitation_.clear();uri_.fill(0);}
        if(!paste_visible)uri_.fill(0);
    }
private:
    template<std::size_t N>static void copy(std::array<char,N>& b,const std::string& s){b.fill(0);std::copy_n(s.data(),std::min(s.size(),N-1),b.data());}
    std::string editing_,invitation_,error_;
    std::string last_store_error_;
    bool recovery_=false,recovery_confirm_=false;
    protocol::ServerInvitation target_;
    std::array<char,129> name_{},label_{};
    std::array<char,254> host_{};
    std::array<char,65> pin_{};
    std::array<char,4097> credential_{};
    std::array<char,41> code_{};
    std::array<char,2049> uri_{};
    std::uint64_t saved_generation_=0;
    bool await_saved_=false,registration_tab_=false;
    int port_=4433;
    int change_kind_=1;
    bool confirm_change_=false;
    bool legacy_=false,edit_=false,review_=false,trust_=false,switch_=false,remove_=false,manager_=false,paste_=false;
};
}
