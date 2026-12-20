/*
    Socle - Socket Library Ecosystem
    Copyright (c) 2014, Ales Stibal <astib@mag0.net>, All rights reserved.

    This library  is free  software;  you can redistribute  it and/or
    modify  it  under   the  terms of the  GNU Lesser  General Public
    License  as published by  the   Free Software Foundation;  either
    version 3.0 of the License, or (at your option) any later version.
    This library is  distributed  in the hope that  it will be useful,
    but WITHOUT ANY WARRANTY;  without  even  the implied warranty of
    MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. 
    
    See the GNU Lesser General Public License for more details.
    
    You  should have received a copy of the GNU Lesser General Public
    License along with this library.
*/

#ifndef __SSLCERTSTORE_HPP__
#define __SSLCERTSTORE_HPP__

#include <map>
#include <set>

#include <openssl/rsa.h>
#include <openssl/crypto.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>
#include <openssl/pem.h>
#include <openssl/ssl.h>
#include <openssl/err.h>

#include <log/logger.hpp>
#include <ptr_cache.hpp>
#include <mpstd.hpp>
#include <sslcertval.hpp>
#include <socle_size.hpp>
#include <ossl_util.hpp>
#include <dupe.hpp>

#include <regex>
#include <thread>
#include <string>
#include <optional>

struct session_holder;

struct crl_holder {
    X509_CRL* ptr = nullptr;

    crl_holder(crl_holder const&) = delete;
    crl_holder& operator=(crl_holder const&) = delete;

    explicit crl_holder(X509_CRL* c): ptr(c) {};
    virtual ~crl_holder() { if(ptr) X509_CRL_free(ptr); }
};

struct session_holder {
    SSL_SESSION* ptr = nullptr;

    session_holder(session_holder const&) = delete;
    session_holder& operator=(session_holder const&) = delete;

    explicit session_holder(SSL_SESSION* p): ptr(p) {};
    virtual ~session_holder() { if(ptr) SSL_SESSION_free(ptr); }
    
    std::atomic_uint32_t cnt_loaded {0};

    // Local offer identity changes on SSL_CTX replacement, even if the
    // replacement has the same algorithms. Never move a session between them.
    std::shared_ptr<const socle::dupe::Profile> local_offer;
    std::string peer_signature;
};

struct SpoofOptions;

using namespace inet::cert;

struct CertificateChain {

    CertificateChain() = default;
    explicit CertificateChain(EVP_PKEY* k, X509* c, X509* i = nullptr, X509* i2 = nullptr) : key(k), cert(c) {
        issuers[0] = i;
        issuers[1] = i2;
    }
    CertificateChain(CertificateChain const& other) { *this = other; }
    CertificateChain& operator=(CertificateChain const& other) {
        if (this == &other) return *this;
        release();
        key = other.key;
        cert = other.cert;
        issuers = other.issuers;
        if (key) EVP_PKEY_up_ref(key);
        if (cert) X509_up_ref(cert);
        for (auto* issuer : issuers) if (issuer) X509_up_ref(issuer);
        return *this;
    }
    CertificateChain(CertificateChain&& other) noexcept
        : key(other.key), cert(other.cert), issuers(other.issuers) {
        other.nullify();
    }
    CertificateChain& operator=(CertificateChain&& other) noexcept {
        if (this != &other) {
            release();
            key = other.key;
            cert = other.cert;
            issuers = other.issuers;
            other.nullify();
        }
        return *this;
    }

    EVP_PKEY* key = nullptr;
    X509* cert    = nullptr;

    static constexpr inline std::size_t ISSUERS_SZ = 5;
    using array_issuers = std::array<X509*, ISSUERS_SZ>;
    array_issuers issuers {};

    void nullify() noexcept {
        key = nullptr;
        cert    = nullptr;
        std::for_each(issuers.begin(), issuers.end(), [](auto &e) { e = nullptr; });
    }
    void release() noexcept {
        EVP_PKEY_free(key);
        X509_free(cert);
        std::for_each(issuers.begin(), issuers.end(), [](auto const& e) { X509_free(e); });

        nullify();
    }
};

struct CertificateChainCtx {

    CertificateChainCtx() {}
    explicit CertificateChainCtx(EVP_PKEY* k, X509* c, X509* i = nullptr, X509* i2 = nullptr, SSL_CTX* cx = nullptr) : chain(k, c, i, i2), ctx(cx) {}
    explicit CertificateChainCtx(CertificateChain const& ch, SSL_CTX* cx = nullptr) : chain(ch), ctx(cx) {}
    CertificateChainCtx(CertificateChainCtx const& other) : chain(other.chain), ctx(other.ctx) {
        if (ctx) SSL_CTX_up_ref(ctx);
    }
    CertificateChainCtx& operator=(CertificateChainCtx const& other) {
        if (this != &other) {
            release();
            chain = other.chain;
            ctx = other.ctx;
            if (ctx) SSL_CTX_up_ref(ctx);
        }
        return *this;
    }
    CertificateChainCtx(CertificateChainCtx&& other) noexcept
        : chain(std::move(other.chain)), ctx(other.ctx) {
        other.ctx = nullptr;
    }
    CertificateChainCtx& operator=(CertificateChainCtx&& other) noexcept {
        if (this != &other) {
            release();
            chain = std::move(other.chain);
            ctx = other.ctx;
            other.ctx = nullptr;
        }
        return *this;
    }

    CertificateChain chain {};
    SSL_CTX* ctx = nullptr;

    void nullify() noexcept {
        chain.nullify();
        ctx = nullptr;
    }
    void release() noexcept {
        chain.release();
        SSL_CTX_free(ctx);
        ctx = nullptr;
    }

};

class CertCacheEntry {
public:
    explicit CertCacheEntry(CertificateChainCtx v) : entry_(std::move(v)) { };
    CertCacheEntry(CertCacheEntry const& v) = delete;
    CertCacheEntry& operator=(CertCacheEntry const& v) = delete;

    CertCacheEntry(CertCacheEntry && v) noexcept { assign(std::move(v)); }
    CertCacheEntry& operator=(CertCacheEntry && v) noexcept { assign(std::move(v)); return *this; };

    void assign(CertCacheEntry&& v) noexcept {
        reset();

        entry_ = std::move(v.entry_);
        v.entry_.nullify();
    }

    CertificateChainCtx release() noexcept {
        auto ret = std::move(entry_);
        entry_.nullify();
        return ret;
    }

    inline void reset() noexcept {
        entry_.release();
    }

    ~CertCacheEntry() {
        reset();
    };

    [[nodiscard]] EVP_PKEY const* key() const { return entry().chain.key; }
    [[nodiscard]] X509 const* cert() const { return entry().chain.cert; }

    [[nodiscard]] CertificateChain::array_issuers const& issuers() const { return entry().chain.issuers; }
    [[nodiscard]] CertificateChain::array_issuers& issuers() { return entry().chain.issuers; }

    [[nodiscard]] SSL_CTX const* ctx() const { return entry().ctx; }

    CertificateChainCtx& entry() { return entry_; }
    CertificateChainCtx const& entry() const { return entry_; }

private:
    CertificateChainCtx entry_;
};

struct SSLFactorySizing {
#ifdef BUILD_RELEASE
    constexpr static size_t cert_multi = 5;
    constexpr static size_t verify_multi = 3;
    constexpr static size_t session_multi = 2;
    constexpr static size_t crl_multi = 1;
#else
    constexpr static size_t cert_multi = 1;
    constexpr static size_t verify_multi = 1;
    constexpr static size_t session_multi = 1;
    constexpr static size_t crl_multi = 1;
#endif
};

class SSLFactory : public SSLFactorySizing {

public:
    // Select a locally managed leaf key. This does not select the issuing CA.
    enum class ServerKey { standard, ec256, ec384 };

    struct config_t {
        constexpr static const char* CL_CERTF = "cl-cert.pem";
        constexpr static const char* CL_KEYF = "cl-key.pem";
        constexpr static const char* SR_CERTF = "srv-cert.pem";
        constexpr static const char* SR_KEYF = "srv-key.pem";
        constexpr static const char* SR_CERTF_EC256 = "srv-cert-ec256.pem";
        constexpr static const char* SR_KEYF_EC256 = "srv-key-ec256.pem";
        constexpr static const char* SR_CERTF_EC384 = "srv-cert-ec384.pem";
        constexpr static const char* SR_KEYF_EC384 = "srv-key-ec384.pem";

        constexpr static const char* PO_CERTF = "portal-cert.pem";
        constexpr static const char* PO_KEYF = "portal-key.pem";

        constexpr static const char* CA_CERTF = "ca-cert.pem";
        constexpr static const char* CA_KEYF =  "ca-key.pem";

        constexpr static const char* SNI_DIR =  "server/sni/";
        constexpr static const char* IP_DIR =  "server/ip/";
        constexpr static const char* CC_SNI_DIR =  "client/sni/";
        constexpr static const char* CC_IP_DIR =  "client/ip/";

        std::string def_ca_cert_str;
        std::string def_ca_key_str;
        std::string def_sr_cert_str;
        std::string def_sr_key_str;
        std::string def_cl_cert_str;
        std::string def_cl_key_str;
        std::string def_po_cert_str;
        std::string def_po_key_str;

        // Native configuration resources are kept separate from the parsed
        // PEM strings above. An engaged optional is authoritative even when
        // empty, allowing malformed CfgTar content to fail without file fallback.
        std::optional<std::string> native_ca_cert;
        std::optional<std::string> native_ca_key;
        std::optional<std::string> native_sr_cert;
        std::optional<std::string> native_sr_key;
        std::optional<std::string> native_sr_cert_ec256;
        std::optional<std::string> native_sr_key_ec256;
        std::optional<std::string> native_sr_cert_ec384;
        std::optional<std::string> native_sr_key_ec384;
        std::optional<std::string> native_cl_cert;
        std::optional<std::string> native_cl_key;
        std::optional<std::string> native_po_cert;
        std::optional<std::string> native_po_key;


        constexpr static size_t SSLCERTSTORE_BUFSIZE = 512;

        constexpr static size_t CERTSTORE_CACHE_SIZE = socle::size::base_table * cert_multi;
        constexpr static size_t VERIFY_CACHE_SIZE = socle::size::base_table * verify_multi;
        constexpr static size_t SESSION_CACHE_SIZE = socle::size::base_table * session_multi;
        constexpr static size_t CRL_CACHE_SIZE = socle::size::base_table * crl_multi;
    };
    SSLFactory::config_t config;

    struct stats_t  {
        bool ca_verify_use_file = false;
        bool ca_store_use_file = false;
    };
    SSLFactory::stats_t stats;

    using X509_CACHE = ptr_cache<std::string, CertCacheEntry>;

    using expiring_verify_result = expiring<VerifyStatus>;
    using expiring_crl = expiring_ptr<crl_holder>;


    static expiring_verify_result* make_exp_ocsp_status(int result, int ttl)
            { return new expiring_verify_result(VerifyStatus(result, ttl, VerifyStatus::status_origin::OCSP), ttl); };
    static expiring_verify_result* make_exp_crl_status(int result, int ttl)
            { return new expiring_verify_result(VerifyStatus(result, ttl, VerifyStatus::status_origin::CRL), ttl); };


    static expiring_crl* make_expiring_crl(X509_CRL* crl) {
        const unsigned int ttl = SSLFactory::options::crl_status_ttl > 0
            ? static_cast<unsigned int>(SSLFactory::options::crl_status_ttl)
            : 86400U;
        auto* entry = new SSLFactory::expiring_crl(new crl_holder(crl), ttl);

        // A cached CRL must become refreshable no later than its own
        // nextUpdate. Verification rejects a stale CRL, but retaining it
        // until a longer configured cache TTL would suppress redownload and
        // turn every subsequent check into UNKNOWN for that entire gap.
        const ASN1_TIME* next_update = crl ? X509_CRL_get0_nextUpdate(crl) : nullptr;
        int days = 0;
        int seconds = 0;
        if(next_update && ASN1_TIME_diff(
                &days, &seconds, nullptr, next_update) == 1) {
            const long long remaining =
                static_cast<long long>(days) * 24 * 60 * 60 + seconds;
            if(remaining <= 0) {
                entry->set_expiry(::time(nullptr));
            }
            else if(static_cast<unsigned long long>(remaining) < ttl) {
                entry->set_expiry(
                    ::time(nullptr) + static_cast<time_t>(remaining));
            }
        }
        return entry;
    }

    // default path for CA trust-store. It's marked as CL, since CL side will use it (sx -> real server)
    std::string ca_path_;
    std::string& ca_path() { return ca_path_; };
    std::string ca_file_;
    std::string& ca_file() { return ca_file_; };

    // path for smithproxy own PKI authority and certificates
    // Optional, read-only server identity fallback (ip/ and sni/). Never a CA source.
    std::string custom_cert_fallback_dir_;
    std::string& custom_cert_fallback_dir() { return custom_cert_fallback_dir_; }
    std::set<std::string> custom_primary_identities_;

    std::string certs_path_ = "./certs/";
    std::string& certs_path() {  return certs_path_; };

    std::string certs_password_ = "";
    std::string& certs_password() { return certs_password_; };

    std::string ctlog_ = "ct_log_list.cnf";
    void configure_ctlog_file(std::string path);
    std::string ctlogfile_snapshot() const;

    bool is_ct_available() const { return is_ct_available_.load(); };

private:
    void is_ct_available(bool n) { is_ct_available_.store(n); };
    std::atomic_bool is_ct_available_ = false;
    
    std::atomic_long serial {0xCABA1AL};
    
    X509*     ca_cert = nullptr; // ca certificate
    EVP_PKEY* ca_key = nullptr;  // ca key to self-sign 
    
    X509*     def_sr_cert = nullptr; // default server certificate
    EVP_PKEY* def_sr_key = nullptr;  // default server key
    socle::ossl::pkey_ptr def_sr_key_ec256{nullptr, EVP_PKEY_free};
    socle::ossl::pkey_ptr def_sr_key_ec384{nullptr, EVP_PKEY_free};

    socle::ossl::pkey_ptr load_ec_key(
            const std::optional<std::string>& native_cert, const std::optional<std::string>& native_key,
            const char* cert_name, const char* key_name, int curve);
    EVP_PKEY* server_key(ServerKey key) const;

    SSL_CTX*  def_sr_ctx = nullptr;  // default server ctx
    SSL_CTX*  def_dtls_sr_ctx = nullptr;  // default server ctx for DTLS
    
    X509*     def_cl_cert = nullptr;  // default client certificate
    EVP_PKEY* def_cl_key = nullptr;   // default client key
    std::shared_ptr<const socle::dupe::Profile> default_offer_;
    SSL_CTX*  def_cl_ctx = nullptr;   // default client ctx
    SSL_CTX*  def_dtls_cl_ctx = nullptr;   // default client ctx for DTLS

    // SSL options are internally uint64_t
    static inline uint64_t def_cl_options = SSL_OP_NO_SSLv3+SSL_OP_NO_SSLv2;
    static inline uint64_t def_sr_options = SSL_OP_NO_SSLv3+SSL_OP_NO_SSLv2;

    bool load_ca_cert();
    bool load_def_cl_cert();
    bool load_def_sr_cert();

    // portal certs are not used in their X509 form
    bool load_def_po_cert();
    bool load_certs_from(const char* sub_dir, const char* cache_key_prefix,
                         const std::string& fallback_root = {});
    bool update_ssl_ctx_fullchain(CertificateChainCtx& chain, std::string_view key, std::string_view fullchain);
    bool update_ssl_ctx_chainfiles(CertificateChainCtx& chain, std::string_view issuer1, std::string_view issuer2, std::string_view issuer3);

    std::regex re_hostname = std::regex("^[a-zA-Z0-9-]+\\.");

    X509_CACHE cert_mitm_cache_ = X509_CACHE("pki.cert.mitm", config_t::CERTSTORE_CACHE_SIZE, true);
    X509_CACHE cert_custom_cache_ = X509_CACHE("pki.cert.custom", config_t::CERTSTORE_CACHE_SIZE, false);

    using verify_cache_t = ptr_cache<std::string,expiring_verify_result>;
    using crl_cache_t = ptr_cache<std::string,SSLFactory::expiring_crl>;
    using session_cache_t = ptr_cache<std::string,session_holder>;

    verify_cache_t verify_cache_ = verify_cache_t("pki.verify", config_t::VERIFY_CACHE_SIZE, true);
    crl_cache_t crl_cache_ = crl_cache_t(
        "crl_cache", config_t::CRL_CACHE_SIZE, true, expiring_crl::is_expired);
    session_cache_t session_cache_ = session_cache_t("ssl_session_cache", config_t::SESSION_CACHE_SIZE,true, ptr_cache<std::string,session_holder>::mode_t::LRU);

    X509_STORE* trust_store_ = nullptr;
    bool trust_store_loaded_ = false;

    mutable std::recursive_mutex mutex_cache_write_;
    static constexpr std::size_t MITM_KEY_LOCK_SHARDS = 64;
    mutable std::array<std::mutex, MITM_KEY_LOCK_SHARDS> mitm_key_locks_;
    static constexpr std::size_t CRL_KEY_LOCK_SHARDS = 64;
    mutable std::array<std::mutex, CRL_KEY_LOCK_SHARDS> crl_key_locks_;

    SSLFactory() = default;

public:
    // avoid having copies of SSLFactory
    SSLFactory(SSLFactory const&) = delete;
    void operator=(SSLFactory const&) = delete;
    static SSLFactory& factory() {
        static SSLFactory f;
        return f;
    }

    // creates static instance and calls load() and creates default values
    SSLFactory& init();

    SSL_CTX* client_ctx_setup(const char* ciphers = nullptr);
    SSL* new_default_tls_client();
    std::shared_ptr<const socle::dupe::Profile> client_offer(SSL_CTX* context);
    socle::ossl::ssl_ctx_ptr make_client_ctx(std::string const& ctlog_file);
    bool replace_def_tls_client_ctx(socle::ossl::ssl_ctx_ptr replacement);
    SSL_CTX* server_ctx_setup(EVP_PKEY* priv = nullptr, X509* cert = nullptr, const char* ciphers = nullptr);

    SSL_CTX* client_dtls_ctx_setup(const char* ciphers = nullptr);
    SSL_CTX* server_dtls_ctx_setup(EVP_PKEY* priv = nullptr, X509* cert = nullptr, const char* ciphers = nullptr);

    // load file paths and certificates
    bool load_from_files();
    bool load_custom_certificates();

    // initialize trusted store for ie. OCSP checking
    bool load_trust_store();

    // set context verify location
    bool set_verify_locations(SSL_CTX *ctx);
    bool reset_caches();

    //always use locking when using this class!
    std::recursive_mutex& lock() const { return mutex_cache_write_; };
    std::mutex& mitm_key_lock(std::string const& key) const {
        return mitm_key_locks_[std::hash<std::string>{}(key) % MITM_KEY_LOCK_SHARDS];
    }
    std::mutex& crl_key_lock(std::string const& key) const {
        return crl_key_locks_[std::hash<std::string>{}(key) % CRL_KEY_LOCK_SHARDS];
    }
    std::atomic_bool is_initialized = false;


    // get spoofed certificate cache, based on cert's subject
    X509_CACHE& cache_mitm() { return cert_mitm_cache_; };
    X509_CACHE const& cache_mitm() const { return cert_mitm_cache_; };

    // custom certificate cache - note: it won't auto-delete!
    X509_CACHE& cache_custom() { return cert_custom_cache_; };
    X509_CACHE const& cache_custom() const { return cert_custom_cache_; };

    // trusted CA store
    X509_STORE* trust_store() { return trust_store_; };
    X509_STORE const* trust_store() const { return trust_store_; };

    verify_cache_t& verify_cache() { return verify_cache_; }
    verify_cache_t const& verify_cache() const { return verify_cache_; }

    crl_cache_t& crl_cache() { return crl_cache_; }
    crl_cache_t const& crl_cache() const { return crl_cache_; }

    session_cache_t& session_cache() { return session_cache_; }
    session_cache_t const& session_cache() const { return session_cache_; }


    [[nodiscard]] inline SSL_CTX* default_tls_server_cx() const  { return def_sr_ctx; }
    [[nodiscard]] inline SSL_CTX* default_tls_client_cx() const  { return def_cl_ctx; }
    [[nodiscard]] inline SSL_CTX* default_dtls_server_cx() const  { return def_dtls_sr_ctx; }
    [[nodiscard]] inline SSL_CTX* default_dtls_client_cx() const  { return def_dtls_cl_ctx; }


    // create CSR from original certificate
    std::optional<X509_REQ*> create_csr_from(X509* cert_orig, bool self_sign=false, std::vector<std::string>* additional_sans=nullptr);

    bool has_server_key(ServerKey key) const { return server_key(key) != nullptr; }
    ServerKey select_server_key(X509* peer_cert) const;

    [[nodiscard]] // discarding result will leak memory
    std::optional<CertificateChainCtx> spoof(
        X509* cert_orig, bool self_sign = false, std::vector<std::string>* additional_sans = nullptr,
        ServerKey key = ServerKey::standard);
    bool validate_spoof_requirements(X509 const* cert, X509_NAME const* cert_name, X509_NAME const* issuer_name, EVP_PKEY const* pkey) const;
     
    static int convert_ASN1TIME(const ASN1_TIME*, char*, size_t);
    static std::string print_cert(X509* cert, int indent=4, bool add_cr=false);

    [[maybe_unused]] static std::string print_cn(X509*);
    [[maybe_unused]] static std::string print_issuer(X509* x);
    [[maybe_unused]] static std::string print_not_after(X509* x);
    [[maybe_unused]] static std::string print_not_before(X509* x);
    [[maybe_unused]] static std::vector<std::string> get_sans(X509* x);
    [[maybe_unused]] static std::string get_sans_csv(X509* x);
    [[maybe_unused]] static std::string fingerprint(X509 *cert);
    [[maybe_unused]] static std::string print_ASN1_OCTET_STRING(ASN1_OCTET_STRING*);
    [[maybe_unused]] static std::string print_error();


    static std::string make_store_key(X509* cert_orig, const SpoofOptions& spo);

    bool add_to_cache(X509_CACHE& cache, std::string const& store_key, CertificateChainCtx const& parek);
    bool add_mitm(std::string const& store_key, CertificateChainCtx const& parek);
    bool add_custom(std::string const& store_key, CertificateChainCtx const& parek);

    std::optional<const CertificateChainCtx> find(X509_CACHE& cache, std::string const& subject);
    std::optional<const CertificateChainCtx> find_mitm(std::string const& subject);
    std::optional<const CertificateChainCtx> find_custom(std::string const& subject);
    std::optional<const CertificateChainCtx> find_custom_fallback(
        const std::string& sni, const std::string& ip);

    bool erase(X509_CACHE& cache, const std::string &subject);
    bool erase_mitm(const std::string &subject);
     

    struct options {
        static inline int ocsp_status_ttl = 1800;
        static inline int crl_status_ttl = 86400;
        // Smithproxy cannot use SSL_sendfile(): inspected payloads already
        // pass through userspace. Software KTLS therefore adds overhead on
        // ordinary NICs; keep it as an explicit opt-in for HW-offload hosts.
        static inline bool ktls = false;
    };
    static inline SSLFactory::options options_;

    void destroy();
    virtual ~SSLFactory();

    static logan_lite& get_log() {
        static auto l = logan_lite("pki.store");
        return l;
    }
    using extensions_t = std::vector<std::pair<std::string,std::string>>;
    extensions_t const& extensions() const { return extensions_; }

private:
    extensions_t extensions_ {
            std::make_pair("basicConstraints", "CA:FALSE"),
            std::make_pair("nsComment", "\"Mitm generated certificate\""),
            std::make_pair("subjectKeyIdentifier", "hash"),
            std::make_pair("authorityKeyIdentifier", "keyid,issuer:always")
    };
};

#endif //__SSLCERTSTORE_HPP__
