#include "server_certificate.hpp"
#include <openssl/crypto.h>
#include <openssl/pkcs7.h>
#include <openssl/x509v3.h>
#include <array>
#include <memory>
#include <stdexcept>
#include <vector>

namespace lanlink::transport::detail {
std::string public_key_fingerprint(X509* certificate) {
    if(!certificate)throw std::runtime_error("Missing server certificate");
    auto* key=X509_get_X509_PUBKEY(certificate);const int count=i2d_X509_PUBKEY(key,nullptr);
    if(count<=0)throw std::runtime_error("Invalid server public key");
    std::vector<unsigned char> der(static_cast<std::size_t>(count));auto* cursor=der.data();
    if(i2d_X509_PUBKEY(key,&cursor)!=count)throw std::runtime_error("Invalid server public key encoding");
    std::array<unsigned char,32> digest{};unsigned size=0;
    if(EVP_Digest(der.data(),der.size(),digest.data(),&size,EVP_sha256(),nullptr)!=1 || size!=32)throw std::runtime_error("Server fingerprint failed");
    std::string out;for(auto n:digest){out+="0123456789abcdef"[n>>4];out+="0123456789abcdef"[n&15];}return out;
}
bool pinned_leaf_valid(X509* certificate,std::string_view host,std::string_view pin) noexcept {
    try {
        if(!certificate || host.empty() || host.find('\0')!=host.npos || pin.size()!=64 || pin.find_first_not_of("0123456789abcdef")!=pin.npos)return false;
        const auto actual=public_key_fingerprint(certificate);
        if(CRYPTO_memcmp(actual.data(),pin.data(),actual.size())!=0)return false;
        if(X509_cmp_current_time(X509_get0_notBefore(certificate))>=0 || X509_cmp_current_time(X509_get0_notAfter(certificate))<=0)return false;
        const std::string name(host);const int ip=X509_check_ip_asc(certificate,name.c_str(),0);
        if(ip>=0 ? ip!=1 : X509_check_host(certificate,host.data(),host.size(),X509_CHECK_FLAG_NO_PARTIAL_WILDCARDS,nullptr)!=1)return false;
        return X509_check_purpose(certificate,X509_PURPOSE_SSL_SERVER,0)==1;
    }catch(...){return false;}
}
bool pinned_chain_error_allowed(int error) noexcept {
    return error==X509_V_ERR_DEPTH_ZERO_SELF_SIGNED_CERT || error==X509_V_ERR_SELF_SIGNED_CERT_IN_CHAIN ||
           error==X509_V_ERR_UNABLE_TO_GET_ISSUER_CERT_LOCALLY || error==X509_V_ERR_UNABLE_TO_VERIFY_LEAF_SIGNATURE;
}
namespace {
int pin_context_index() {static const int index=X509_STORE_CTX_get_ex_new_index(0,nullptr,nullptr,nullptr,nullptr);return index;}
int verify_chain(int verified,X509_STORE_CTX* context) {
    const auto* pinned=static_cast<const bool*>(X509_STORE_CTX_get_ex_data(context,pin_context_index()));
    return pinned && *pinned && (verified || pinned_chain_error_allowed(X509_STORE_CTX_get_error(context)));
}
}
bool verify_pinned_der(std::span<const std::byte> der,std::span<const std::byte> chain_der,std::string_view host,std::string_view pin) noexcept {
    try {
        if(der.empty() || der.size()>65536 || chain_der.size()>1024*1024)return false;
        const auto* bytes=reinterpret_cast<const unsigned char*>(der.data());auto* cursor=bytes;
        std::unique_ptr<X509,decltype(&X509_free)> leaf(d2i_X509(nullptr,&cursor,static_cast<long>(der.size())),X509_free);
        if(cursor!=bytes+der.size())return false;
        const bool pinned=pinned_leaf_valid(leaf.get(),host,pin);if(!pinned)return false;
        std::unique_ptr<PKCS7,decltype(&PKCS7_free)> chain(nullptr,PKCS7_free);
        STACK_OF(X509)* certificates=nullptr;
        if(!chain_der.empty()) {
            const auto* start=reinterpret_cast<const unsigned char*>(chain_der.data());auto* at=start;
            chain.reset(d2i_PKCS7(nullptr,&at,static_cast<long>(chain_der.size())));
            if(!chain || at!=start+chain_der.size() || !PKCS7_type_is_signed(chain.get()) || !chain->d.sign)return false;
            certificates=chain->d.sign->cert;
        }
        std::unique_ptr<X509_STORE,decltype(&X509_STORE_free)> store(X509_STORE_new(),X509_STORE_free);
        std::unique_ptr<X509_STORE_CTX,decltype(&X509_STORE_CTX_free)> context(X509_STORE_CTX_new(),X509_STORE_CTX_free);
        if(!store || !context || X509_STORE_set_default_paths(store.get())!=1 || pin_context_index()<0 ||
           X509_STORE_CTX_init(context.get(),store.get(),leaf.get(),certificates)!=1)return false;
        if(X509_STORE_CTX_set_ex_data(context.get(),pin_context_index(),const_cast<bool*>(&pinned))!=1 ||
           X509_STORE_CTX_set_purpose(context.get(),X509_PURPOSE_SSL_SERVER)!=1)return false;
        X509_VERIFY_PARAM_set_depth(X509_STORE_CTX_get0_param(context.get()),8);
        X509_STORE_CTX_set_verify_cb(context.get(),verify_chain);
        return X509_verify_cert(context.get())==1;
    }catch(...){return false;}
}
}
