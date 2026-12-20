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

#include <cstdio>
#include <cstring>
#include <ctime>
#include <arpa/inet.h>
#include <regex>
#include <array>
#include <filesystem>

#include <display.hpp>
#include <sslcertstore.hpp>
#include "ossl_util.hpp"
#include <sslmitmcom.hpp>

#include <openssl/ssl.h>
#include <openssl/ct.h>

std::string FILE_to_string(FILE* file) {
    std::stringstream ss;
    if(file) {
        int c = EOF;
        do {
            c = fgetc(file);
            if(feof(file)) break;

            ss << (unsigned char) c;
        } while(true);

        rewind(file);
    }

    return ss.str();
}

namespace {

// Open one PEM source without weakening native precedence. Once CfgTar
// supplied an entry, even an empty one is parsed from memory and cannot fall
// through to a stale file with the same role.
FILE* open_pem(const std::optional<std::string>& native, const std::string& path) {
    if (native) {
        return ::fmemopen(const_cast<char*>(native->data()), native->size(), "r");
    }
    return ::fopen(path.c_str(), "re");
}

} // namespace

bool SSLFactory::load_custom_certificates() {
    auto guard = std::scoped_lock(lock());
    auto const& log = get_log();

    // Rebuild both sources together: removed files and disabled fallback must
    // not leave stale identities behind after an explicit reload.
    cache_custom().clear();
    custom_primary_identities_.clear();

    // A cached outbound session may embody a client-authentication decision
    // made with the previous cc-sni/cc-ip identity.  Resumption does not
    // necessarily issue CertificateRequest again, so no session established
    // under the old custom-certificate generation may survive a reload.
    session_cache().clear();

    const bool sni_loaded = load_certs_from(config_t::SNI_DIR, "sni:");
    if (!sni_loaded) {
        _dia("some SNI certificates not loaded");
    }
    const bool ip_loaded = load_certs_from(config_t::IP_DIR, "ip:");
    if (!ip_loaded) {
        _dia("some IP certificates not loaded");
    }

    if (not load_certs_from(config_t::CC_SNI_DIR, "cc-sni:")) {
        _dia("some SNI client certificates not loaded");
    }
    if (not load_certs_from(config_t::CC_IP_DIR, "cc-ip:")) {
        _dia("some IP client certificates not loaded");
    }

    // Only server custom identities may come from the external directory.
    // Separate cache keys preserve primary SNI/IP precedence as a group.
    if (sni_loaded && ip_loaded && !custom_cert_fallback_dir().empty()) {
        load_certs_from("sni/", "fallback:sni:", custom_cert_fallback_dir());
        load_certs_from("ip/", "fallback:ip:", custom_cert_fallback_dir());
    }


    return true;
}

bool SSLFactory::load_from_files() {

    auto lc_ = std::scoped_lock(lock());

    auto const& log = get_log();

    bool ret = true;
    
    OpenSSL_add_all_algorithms();
    
    serial.fetch_add(time(nullptr), std::memory_order_relaxed);

    if (not (load_ca_cert() and load_def_cl_cert() and load_def_sr_cert())) {
        _err("SSLFactory::load: key/certs: ca(%x/%x) def_cl(%x/%x) def_sr(%x/%x)", ca_key,ca_cert,
             def_cl_key,def_cl_cert,  def_sr_key,def_sr_cert);
        
        destroy();
        return false;
    }

    // A replacement may change the leaf key without changing its curve.
    cert_mitm_cache_.clear();
    def_sr_key_ec256 = load_ec_key(
        config.native_sr_cert_ec256, config.native_sr_key_ec256,
        config_t::SR_CERTF_EC256, config_t::SR_KEYF_EC256, NID_X9_62_prime256v1);
    def_sr_key_ec384 = load_ec_key(
        config.native_sr_cert_ec384, config.native_sr_key_ec384,
        config_t::SR_CERTF_EC384, config_t::SR_KEYF_EC384, NID_secp384r1);

    if(not load_def_po_cert()) {
        _war("SSLFactory::load: error loading portal certificate keypair");
    }

    load_custom_certificates();

    return ret;
}


bool fullchain_file_exists(std::string_view fnm_fullchain) {
    auto fp_fullchain = raw::file(fopen(fnm_fullchain.data(), "re"));
    return (fp_fullchain.value != nullptr);
}



std::optional<CertificateChainCtx> load_cert_pair(std::string_view fnm_key, std::string_view fnm_cert, const char* password = nullptr) {


    auto fp_crt = raw::file(fopen(fnm_cert.data(), "re"));
    if (! fp_crt.value) {
        return std::nullopt;
    }

    auto fp_key = raw::file(fopen(fnm_key.data(), "re"));
    if (!fp_key.value) {
        return std::nullopt;
    }

    auto ossl_cert = PEM_read_X509(fp_crt.value, nullptr, nullptr, nullptr);
    auto ossl_key = PEM_read_PrivateKey(fp_key.value, nullptr, nullptr, (void *) password);

    return CertificateChainCtx(ossl_key, ossl_cert) ;
}

bool SSLFactory::update_ssl_ctx_fullchain(CertificateChainCtx& chain, std::string_view key, std::string_view fullchain) {
    auto const& log = get_log();

    auto ret = SSL_CTX_use_certificate_chain_file(chain.ctx, fullchain.data());

    if(! ret) {
        auto serr = print_error();

        log.event(ERR, "custom certificate loading error (fullchain): %s: %s", fullchain.data(), serr.c_str());
        _err("custom certificate loading error (fullchain): %s: %s", fullchain.data(), serr.c_str());

        return false;
    }

    bool load_status = false;
    std::string error_msg;

    auto fp_key = raw::file(fopen(key.data(), "re"));

    if (fp_key.value) {
        auto ossl_key = PEM_read_PrivateKey(fp_key.value, nullptr, nullptr, nullptr);
        auto key_guard = raw::guard([&ossl_key]{ if (ossl_key) EVP_PKEY_free(ossl_key); });
        if(ossl_key && SSL_CTX_use_PrivateKey(chain.ctx, ossl_key) == 1) {

            chain.chain.cert = SSL_CTX_get0_certificate(chain.ctx);
            X509_up_ref(chain.chain.cert);

            chain.chain.key = SSL_CTX_get0_privatekey(chain.ctx);
            EVP_PKEY_up_ref(chain.chain.key);

            if(chain.chain.cert and chain.chain.key) {
                load_status = true;
            }
            else {
                error_msg = chain.chain.cert ? "private key not loaded" : "certificate not loaded";
            }
        }
        else {
            error_msg = print_error();
        }
    }
    else {
        error_msg = "unable to read private key file";
    }

    if(not load_status) {

        log.event(ERR, "custom certificate loading error (fullchain): %s: %s", fullchain.data(), error_msg.c_str());
        _err("custom certificate loading error (fullchain): %s: %s", fullchain.data(), error_msg.c_str());

        return false;
    }

    return true;
}

bool SSLFactory::update_ssl_ctx_chainfiles(CertificateChainCtx& chain, std::string_view issuer1, std::string_view issuer2, std::string_view issuer3) {
    auto const& log = get_log();

    int build_chain = 0;

    auto fp_files = std::array<raw::file_var,3> { raw::file(fopen(issuer3.data(), "re")),
                                                  raw::file(fopen(issuer2.data(), "re")),
                                                  raw::file(fopen(issuer1.data(), "re")) };

    SSL_CTX_use_certificate(chain.ctx, chain.chain.cert);
    SSL_CTX_use_PrivateKey(chain.ctx, chain.chain.key);


    std::size_t ix = 0;
    for (auto const &fp: fp_files) {
        if(fp.value) {
            chain.chain.issuers[ix] = PEM_read_X509(fp.value, nullptr, nullptr, nullptr);
            if(chain.chain.issuers[ix]) ++build_chain;

            if(chain.ctx) {
                int ret = SSL_CTX_add1_chain_cert(chain.ctx, chain.chain.issuers[ix]);
                if(ret != 1) {
                    _err("issuer[%d] not added to the chain", ix);
                }
            }
        }
        ++ix;
    }

    if(build_chain > 0) {
        int ret = SSL_CTX_build_cert_chain(chain.ctx, SSL_BUILD_CHAIN_FLAG_CHECK | SSL_BUILD_CHAIN_FLAG_NO_ROOT);
        if(ret < 1) {
            auto error = socle::ossl::take_error_text(127);
            _err("chain not built: %s", error.c_str());
        }
    }

    return build_chain > 0;
}

bool SSLFactory::load_certs_from(const char* sub_dir, const char* cache_key_prefix,
                                 const std::string& fallback_root) {
    auto const& log = get_log();
    const bool fallback = !fallback_root.empty();
    const auto sub_path = (std::filesystem::path(
        fallback ? fallback_root : certs_path()) / sub_dir).string();

    try {

        auto d = std::filesystem::directory_entry(sub_path);
        if(not d.exists()) {
            // An optional external source is read-only, including missing paths.
            if (fallback) return true;
            log.event(INF, "certificates directory created: %s", d.path().string().c_str());
            std::filesystem::create_directories(d);
        }

        for (const auto &entry: std::filesystem::directory_iterator(sub_path)) {
            // Record primary names before parsing. Broken primary identities
            // must not silently expose a different external identity.
            if (!fallback) {
                custom_primary_identities_.insert(
                    std::string(cache_key_prefix) + entry.path().filename().string());
            }

            auto path = entry.path().string();
            auto full_fnm = path + "/fullchain.pem";
            auto key_fnm = path + "/key.pem";
            bool  full_loaded = false;

            if(fullchain_file_exists(full_fnm)) {

                CertificateChainCtx ce_cx;
                auto ce_guard = raw::guard([&ce_cx]{ ce_cx.release(); });
                ce_cx.ctx = server_ctx_setup(nullptr, nullptr);
                full_loaded = update_ssl_ctx_fullchain(ce_cx, key_fnm, full_fnm);

                if(full_loaded) {
                    std::string key = cache_key_prefix;
                    key += entry.path().filename();
                    if(add_custom(key, ce_cx)) {
                        log.event(INF, "custom certificate loaded (fullchain): %s", full_fnm.c_str());
                    }
                    else {
                        // indicate full_chain failed to try other options
                        full_loaded = false;
                    }
                }
                else {
                    log.event(ERR, "custom certificate (fullchain): %s failed", full_fnm.c_str());
                }
            }

            // check for issuer files
            if(not full_loaded) {
                auto cert_pair = load_cert_pair(path + "/key.pem", path + "/cert.pem", nullptr);
                if (cert_pair) {
                    auto pair_guard = raw::guard([&cert_pair]{
                        if (cert_pair) cert_pair.value().release();
                    });
                    cert_pair.value().ctx = server_ctx_setup(nullptr, nullptr);

                    update_ssl_ctx_chainfiles(cert_pair.value(), path + "/issuer.pem", path + "/issuer2.pem",
                                              path + "/issuer3.pem");

                    std::string key = cache_key_prefix;
                    key += entry.path().filename();
                    add_custom(key, cert_pair.value());

                    log.event(INF, "custom certificate loaded (files): %s", path.c_str());
                }
            }
        }
    }
    catch (std::filesystem::filesystem_error const& e) {
        log.event(ERR, R"(load_certs_from("%s", "%s"): error %s)", sub_dir, cache_key_prefix, e.what());
        _dia(R"(load_certs_from("%s", "%s"): error %s)", sub_dir, cache_key_prefix, e.what());
        return false;
    }

    return true;
}

bool SSLFactory::load_ca_cert() {

    auto const& log = get_log();
    std::string cer = certs_path() + config_t::CA_CERTF;

    FILE *fp_crt = open_pem(config.native_ca_cert, cer);
    FILE *fp_key = nullptr;
    
    if (!fp_crt) {
        _fat("SSLFactory::load_ca_cert: unable to open: %s",cer.c_str());
        return false;
    }
    
    std::string key = certs_path() + config_t::CA_KEYF;
    fp_key = open_pem(config.native_ca_key, key);
    
    if (!fp_key) {
        _fat("SSLFactory::load_ca_cert: unable to open: %s",key.c_str());

        fclose(fp_crt);
        return false;
    }


    [&]{
        auto lc_ = std::scoped_lock(lock());

        if (ca_cert) {
            X509_free(ca_cert);
        }
        if (ca_key) {
            EVP_PKEY_free(ca_key);
        }

        config.def_ca_cert_str = FILE_to_string(fp_crt);
        config.def_ca_key_str = FILE_to_string(fp_key);

        ca_cert = PEM_read_X509(fp_crt, nullptr, nullptr, nullptr);
        ca_key = PEM_read_PrivateKey(fp_key, nullptr, nullptr, (void *) certs_password().c_str());
    }();

    fclose(fp_crt);
    fclose(fp_key);
    
    return ( ca_cert and ca_key );
}

bool SSLFactory::load_def_cl_cert() {

    auto const& log = get_log();
    std::string cer = certs_path() + config_t::CL_CERTF;

    FILE *fp_crt = open_pem(config.native_cl_cert, cer);
    FILE *fp_key = nullptr;
    
    if (!fp_crt) {
        _fat("SSLFactory::load_def_cl_cert: unable to open: %s",cer.c_str());
        return false;
    }
    
    std::string key = certs_path() + config_t::CL_KEYF;
    fp_key = open_pem(config.native_cl_key, key);
    
    if (!fp_key) {
        _fat("SSLFactory::load_def_cl_cert: unable to open: %s",key.c_str());
        fclose(fp_crt);
        return false;
    }

    [&]{
        auto lc_ = std::scoped_lock(lock());

        if (def_cl_cert) {
            X509_free(def_cl_cert);
        }
        if (def_cl_key) {
            EVP_PKEY_free(def_cl_key);
        }

        config.def_cl_cert_str = FILE_to_string(fp_crt);
        config.def_cl_key_str = FILE_to_string(fp_key);
        def_cl_cert = PEM_read_X509(fp_crt, nullptr, nullptr, nullptr);
        def_cl_key = PEM_read_PrivateKey(fp_key, nullptr, nullptr, (void *) certs_password().c_str());
    }();
    
    fclose(fp_crt);
    fclose(fp_key);
    
    return ( def_cl_cert and def_cl_key );
}

bool SSLFactory::load_def_po_cert() {
    auto const& log = get_log();
    std::string cer = certs_path() + config_t::PO_CERTF;

    FILE *fp_crt = open_pem(config.native_po_cert, cer);
    FILE *fp_key = nullptr;

    if (!fp_crt) {
        _fat("SSLFactory::load_def_po_cert: unable to open: %s",cer.c_str());
        return false;
    }

    std::string key = certs_path() + config_t::PO_KEYF;
    fp_key = open_pem(config.native_po_key, key);

    if (!fp_key) {
        _fat("SSLFactory::load_def_po_cert: unable to open: %s",key.c_str());
        fclose(fp_crt);
        return false;
    }
    [&]{
        auto lc_ = std::scoped_lock(lock());

        config.def_po_cert_str = FILE_to_string(fp_crt);
        config.def_po_key_str = FILE_to_string(fp_key);

    }();

    fclose(fp_crt);
    fclose(fp_key);

    return true;
}

EVP_PKEY* SSLFactory::server_key(ServerKey key) const {
    switch(key) {
        case ServerKey::standard: return def_sr_key;
        case ServerKey::ec256:    return def_sr_key_ec256.get();
        case ServerKey::ec384:    return def_sr_key_ec384.get();
    }

    return nullptr;
}

SSLFactory::ServerKey SSLFactory::select_server_key(X509* peer_cert) const {
    // Match the leaf public key. Its curve is independent of both the CA
    // signature and the ephemeral group negotiated by the TLS handshake.
    auto* peer_key = peer_cert ? X509_get0_pubkey(peer_cert) : nullptr;

    if(!peer_key || EVP_PKEY_base_id(peer_key) != EVP_PKEY_EC) return ServerKey::standard;

    for(auto candidate : {ServerKey::ec256, ServerKey::ec384}) {
        auto* local = server_key(candidate);

        if(!local) continue;

#ifdef USE_OPENSSL300
        const int match = EVP_PKEY_parameters_eq(peer_key, local);
#else
        const int match = EVP_PKEY_cmp_parameters(peer_key, local);
#endif

        if(match == 1) return candidate;
    }

    return ServerKey::standard;
}

socle::ossl::pkey_ptr SSLFactory::load_ec_key(
        const std::optional<std::string>& native_cert, const std::optional<std::string>& native_key,
        const char* cert_name, const char* key_name, int curve) {
    auto const& log = get_log();
    socle::ossl::pkey_ptr key(nullptr, EVP_PKEY_free);
    const auto cert_path = certs_path() + cert_name;
    const auto key_path = certs_path() + key_name;

    // Optional pairs must come from a single source. Never combine an
    // archive entry with an old file left over from a directory install.
    const bool native = config.native_sr_key || native_cert || native_key;

    if(native && !native_cert && !native_key) return key;

    if(native && (!native_cert || !native_key)) {
        log.event(WAR, "SSLFactory: incomplete archive pair for %s", cert_name);
        return key;
    }

    auto cert_file = raw::file(open_pem(native_cert, cert_path));
    const bool cert_missing = !cert_file.value && errno == ENOENT;
    auto key_file = raw::file(open_pem(native_key, key_path));
    const bool key_missing = !key_file.value && errno == ENOENT;

    if(cert_missing && key_missing) return key;

    if(!cert_file.value || !key_file.value) {
        log.event(WAR, "SSLFactory: incomplete or unreadable pair for %s", cert_name);
        return key;
    }

    // Only the key is needed after validating the provisioned certificate.
    socle::ossl::x509_ptr cert(PEM_read_X509(cert_file.value, nullptr, nullptr, nullptr), X509_free);
    key.reset(PEM_read_PrivateKey(key_file.value, nullptr, nullptr, (void*)certs_password().c_str()));
    const bool ec = key && EVP_PKEY_base_id(key.get()) == EVP_PKEY_EC;

#ifdef USE_OPENSSL300
    char group[80]{};
    const bool named = ec && EVP_PKEY_get_group_name(key.get(), group, sizeof(group), nullptr) == 1;
    const bool expected = named && OBJ_txt2nid(group) == curve;
#else
    const auto* group = ec ? EC_KEY_get0_group(EVP_PKEY_get0_EC_KEY(key.get())) : nullptr;
    const bool expected = group && EC_GROUP_get_curve_name(group) == curve;
#endif

    if(!expected || !cert || X509_check_private_key(cert.get(), key.get()) != 1) {
        log.event(WAR, "SSLFactory: ignoring invalid or mismatched pair for %s", cert_name);
        ERR_clear_error();
        key.reset();
    }

    return key;
}

bool SSLFactory::load_def_sr_cert() {

    auto const& log = get_log();
    std::string cer = certs_path() + config_t::SR_CERTF;
    
    FILE *fp_crt = open_pem(config.native_sr_cert, cer);
    FILE *fp_key = nullptr;
    
    if (!fp_crt) {
        _fat("SSLFactory::load_def_sr_cert: unable to open: %s",cer.c_str());
        return false;
    }
    
    std::string key = certs_path() + config_t::SR_KEYF;
    fp_key = open_pem(config.native_sr_key, key);
    
    if (!fp_key) {
        _fat("SSLFactory::load_def_sr_cert: unable to open: %s",key.c_str());
        fclose(fp_crt);
        return false;
    }

    [&]{
        auto lc_ = std::scoped_lock(lock());

        if (def_sr_cert) {
            X509_free(def_sr_cert);
        }
        if (def_sr_key) {
            EVP_PKEY_free(def_sr_key);
        }
        config.def_sr_cert_str = FILE_to_string(fp_crt);
        config.def_sr_key_str = FILE_to_string(fp_key);

        def_sr_cert = PEM_read_X509(fp_crt, nullptr, nullptr, nullptr);
        def_sr_key = PEM_read_PrivateKey(fp_key, nullptr, nullptr, (void *) certs_password().c_str());
    }();

    fclose(fp_crt);
    fclose(fp_key);
    
    return ( def_sr_cert and def_sr_key );
}


SSL_CTX* SSLFactory::client_ctx_setup(const char* ciphers) {

    auto const& log = get_log();
    const SSL_METHOD *method = SSLv23_client_method();

    SSL_CTX* ctx = SSL_CTX_new (method);

    if (!ctx) {
        _err("SSLCom::client_ctx_setup: Error creating SSL context!");
        exit(2);
    }
    if (not set_verify_locations(ctx)) {
        _err("SSLFactory::client_ctx_setup: cannot load CA locations!");
        exit(3);
    }

    auto const cipher_filter = ciphers ? ciphers : SSLCom::ci_default_filter;
    if (SSL_CTX_set_cipher_list(ctx, cipher_filter) != 1) {
        _err("SSLFactory::client_ctx_setup: invalid cipher filter '%s'", cipher_filter);
        SSL_CTX_free(ctx);
        return nullptr;
    }

    auto ctx_options = def_cl_options;
#ifdef USE_OPENSSL300
    if (options::ktls) {
        _dia("SSLFactory::client_ctx_setup: KTLS on");
        ctx_options |= SSL_OP_ENABLE_KTLS;
    }
    else {
        _dia("SSLFactory::client_ctx_setup: KTLS off");
    }
#endif

    SSL_CTX_set_options(ctx, ctx_options); //used to be also SSL_OP_NO_TICKET+

    // Keep tickets in our external cache, including post-handshake TLS 1.3
    // tickets. The client flag enables the new-session callback.
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);

    SSL_CTX_sess_set_new_cb(ctx, SSLCom::new_session_callback);
    SSL_CTX_set_client_cert_cb(ctx, SSLCom::ssl_client_cert_callback);
    SSL_CTX_set_tlsext_status_cb(ctx, SSLCom::status_resp_callback);
    SSL_CTX_set_tlsext_status_arg(ctx, nullptr);

    #ifdef USE_OPENSSL111
    SSL_CTX_set_keylog_callback(ctx, SSLCom::ssl_keylog_callback);
    #endif

    const auto ctlog_path = ctlogfile_snapshot();
    struct stat s{};
    if (!ctlog_path.empty() && stat(ctlog_path.c_str(), &s) == 0) {
        if (SSL_CTX_set_ctlog_list_file(ctx, ctlog_path.c_str()) == 1) {
            is_ct_available(true);
        }
    } else if(!ctlog_path.empty()) {
        _war("certificate transparency log not found: %s", ctlog_path.c_str());
    }

    return ctx;
}

std::string SSLFactory::ctlogfile_snapshot() const {
    auto lock_ = std::scoped_lock(lock());
    return ctlog_;
}

void SSLFactory::configure_ctlog_file(std::string path) {
    auto lock_ = std::scoped_lock(lock());
    ctlog_ = std::move(path);
    is_ct_available(false);
}

SSL* SSLFactory::new_default_tls_client() {
    auto lock_ = std::scoped_lock(lock());
    return def_cl_ctx ? SSL_new(def_cl_ctx) : nullptr;
}

std::shared_ptr<const socle::dupe::Profile> SSLFactory::client_offer(SSL_CTX* context) {
    // The calling SSL retains its context even across a concurrent CT reload.
    // Avoid holding the factory lock while OpenSSL generates the first flight.
    {
        auto guard = std::scoped_lock(lock());

        if(context == def_cl_ctx && default_offer_) return default_offer_;
    }

    auto profile = std::make_shared<const socle::dupe::Profile>(socle::dupe::local_offer(context));
    auto guard = std::scoped_lock(lock());

    // Another connection may have published the offer while we were unlocked.
    if(context == def_cl_ctx) {
        if(default_offer_) return default_offer_;

        default_offer_ = profile;
    }

    return profile;
}

socle::ossl::ssl_ctx_ptr SSLFactory::make_client_ctx(std::string const& ctlog_file) {
    auto* candidate_store = CTLOG_STORE_new();
    if(!candidate_store) return {nullptr, SSL_CTX_free};
    const bool valid_file =
        CTLOG_STORE_load_file(candidate_store, ctlog_file.c_str()) == 1;
    CTLOG_STORE_free(candidate_store);
    if(!valid_file) return {nullptr, SSL_CTX_free};

    socle::ossl::ssl_ctx_ptr candidate(
        SSL_CTX_new(SSLv23_client_method()), SSL_CTX_free);
    if(!candidate || !set_verify_locations(candidate.get()))
        return {nullptr, SSL_CTX_free};
    if(SSL_CTX_set_cipher_list(candidate.get(), SSLCom::ci_default_filter) != 1)
        return {nullptr, SSL_CTX_free};

    auto context_options = def_cl_options;
#ifdef USE_OPENSSL300
    if(options::ktls) context_options |= SSL_OP_ENABLE_KTLS;
#endif
    SSL_CTX_set_options(candidate.get(), context_options);
    SSL_CTX_set_session_cache_mode(
        candidate.get(), SSL_SESS_CACHE_CLIENT | SSL_SESS_CACHE_NO_INTERNAL);
    SSL_CTX_sess_set_new_cb(candidate.get(), SSLCom::new_session_callback);
    SSL_CTX_set_client_cert_cb(candidate.get(), SSLCom::ssl_client_cert_callback);
    SSL_CTX_set_tlsext_status_cb(candidate.get(), SSLCom::status_resp_callback);
    SSL_CTX_set_tlsext_status_arg(candidate.get(), nullptr);
#ifdef USE_OPENSSL111
    SSL_CTX_set_keylog_callback(candidate.get(), SSLCom::ssl_keylog_callback);
#endif
    if(SSL_CTX_set_ctlog_list_file(candidate.get(), ctlog_file.c_str()) != 1)
        return {nullptr, SSL_CTX_free};
    return candidate;
}

bool SSLFactory::replace_def_tls_client_ctx(socle::ossl::ssl_ctx_ptr replacement) {
    if(!replacement) return false;

    socle::ossl::ssl_ctx_ptr previous(nullptr, SSL_CTX_free);
    {
        auto lock_ = std::scoped_lock(lock());
        previous.reset(std::exchange(def_cl_ctx, replacement.release()));
        default_offer_.reset();
        is_ct_available(true);
    }
    return true;
}

SSL_CTX* SSLFactory::client_dtls_ctx_setup(const char* ciphers) {
    auto const& log = get_log();
#ifdef USE_OPENSSL11
    const SSL_METHOD *method = DTLS_client_method();
#else
    const SSL_METHOD *method = DTLSv1_client_method();
#endif

    SSL_CTX* ctx = SSL_CTX_new (method);

    if (!ctx) {
        _err("SSLCom::client_ctx_setup: Error creating SSL context!");
        exit(2);
    }
    if (not set_verify_locations(ctx)) {
        _err("SSLFactory::init: cannot load CA locations!");
        exit(3);
    }

    auto const cipher_filter = ciphers ? ciphers : SSLCom::ci_default_filter;
    if (SSL_CTX_set_cipher_list(ctx, cipher_filter) != 1) {
        _err("SSLFactory::client_dtls_ctx_setup: invalid cipher filter '%s'", cipher_filter);
        SSL_CTX_free(ctx);
        return nullptr;
    }

    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_NO_INTERNAL);

    #ifdef USE_OPENSSL111
    SSL_CTX_set_keylog_callback(ctx, SSLCom::ssl_keylog_callback);
    #endif
    return ctx;
}

SSL_CTX* SSLFactory::server_ctx_setup(EVP_PKEY* priv, X509* cert, const char* ciphers) {

    auto const& log = get_log();
    const SSL_METHOD *method = SSLv23_server_method();
    SSL_CTX* ctx = SSL_CTX_new (method);

    if (!ctx) {
        _err("SSLCom::server_ctx_setup: Error creating SSL context!");
        exit(2);
    }
    if (not set_verify_locations(ctx)) {
        _err("SSLFactory::server_ctx_setup: cannot attach central trust store!");
        exit(3);
    }

    auto const cipher_filter = ciphers ? ciphers : SSLCom::ci_default_filter;
    if (SSL_CTX_set_cipher_list(ctx, cipher_filter) != 1) {
        _err("SSLFactory::server_ctx_setup: invalid cipher filter '%s'", cipher_filter);
        SSL_CTX_free(ctx);
        return nullptr;
    }

    auto ctx_options = def_sr_options;
#ifdef USE_OPENSSL300
    if (options::ktls) {
        _dia("SSLFactory::server_ctx_setup: KTLS on");
        ctx_options |= SSL_OP_ENABLE_KTLS;
    }
    else {
        _dia("SSLFactory::server_ctx_setup: KTLS off");
    }
#endif

    SSL_CTX_set_options(ctx, ctx_options); //used to be also SSL_OP_NO_TICKET+
    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_NO_INTERNAL);

    SSL_CTX_sess_set_new_cb(ctx, SSLCom::new_session_callback);
    // set server callback on internal cache miss
    SSL_CTX_sess_set_get_cb(ctx, SSLCom::server_get_session_callback);
    SSL_CTX_set_alpn_select_cb(ctx, SSLCom::ssl_alpn_select_callback, nullptr);

    _deb("SSLCom::server_ctx_setup: loading default key/cert");
    priv == nullptr ? SSL_CTX_use_PrivateKey(ctx, def_sr_key) : SSL_CTX_use_PrivateKey(ctx,priv);
    cert == nullptr ? SSL_CTX_use_certificate(ctx, def_sr_cert) : SSL_CTX_use_certificate(ctx,cert);


    if (!SSL_CTX_check_private_key(ctx)) {
        _err("SSLCom::server_ctx_setup: private key does not match the certificate public key\n");
        exit(5);
    }
    #ifdef USE_OPENSSL111
    SSL_CTX_set_keylog_callback(ctx, SSLCom::ssl_keylog_callback);
    #endif

    return ctx;
}


SSL_CTX* SSLFactory::server_dtls_ctx_setup(EVP_PKEY* priv, X509* cert, const char* ciphers) {

    auto const& log = get_log();
    // DTLS method
#ifdef USE_OPENSSL11
    const SSL_METHOD *method = DTLS_server_method();
#else
    const SSL_METHOD *method = DTLSv1_server_method();
#endif
    SSL_CTX* ctx = SSL_CTX_new (method);

    if (!ctx) {
        _err("SSLCom::server_dtls_ctx_setup: Error creating SSL context!");
        exit(2);
    }
    if (not set_verify_locations(ctx)) {
        _err("SSLFactory::server_dtls_ctx_setup: cannot attach central trust store!");
        exit(3);
    }

    auto const cipher_filter = ciphers ? ciphers : SSLCom::ci_default_filter;
    if (SSL_CTX_set_cipher_list(ctx, cipher_filter) != 1) {
        _err("SSLFactory::server_dtls_ctx_setup: invalid cipher filter '%s'", cipher_filter);
        SSL_CTX_free(ctx);
        return nullptr;
    }

    SSL_CTX_set_session_cache_mode(ctx, SSL_SESS_CACHE_NO_INTERNAL);

    _deb("SSLCom::server_dtls_ctx_setup: loading default key/cert");
    priv == nullptr ? SSL_CTX_use_PrivateKey(ctx, def_sr_key) : SSL_CTX_use_PrivateKey(ctx,priv);
    cert == nullptr ? SSL_CTX_use_certificate(ctx, def_sr_cert) : SSL_CTX_use_certificate(ctx,cert);


    if (!SSL_CTX_check_private_key(ctx)) {
        _err("SSLCom::server_dtls_ctx_setup: private key does not match the certificate public key\n");
        exit(5);
    }

    #ifdef USE_OPENSSL111
    SSL_CTX_set_keylog_callback(ctx, SSLCom::ssl_keylog_callback);
    #endif

    return ctx;
}


bool SSLFactory::load_trust_store() {
    auto const& log = SSLFactory::get_log();

    auto lc_ = std::scoped_lock(lock());

    // A store already attached to SSL_CTX objects must keep its identity.
    // Repeated callers share the successfully initialized central instance.
    if(trust_store_ && trust_store_loaded_)
        return true;

    // initialize trust store
    if(trust_store_) {
        X509_STORE_free(trust_store_);
    }
    trust_store_ = X509_STORE_new();
    trust_store_loaded_ = false;
    stats.ca_store_use_file = false;
    stats.ca_verify_use_file = false;
    if(!trust_store_) {
        _err("SSLFactory::load_trust_store: cannot allocate central trust store");
        return false;
    }

    bool bundle_loaded = false;
    bool ca_path_loaded = false;

    if (not ca_file().empty()) {
        const int r = X509_STORE_load_locations(trust_store_, ca_file().c_str(), nullptr);
        _deb("SSLFactory::load_trust_store: loading certificate bundle file: %s", r > 0 ? "ok" : "failed");

        if(r <= 0) {
            _err("SSLFactory::load_trust_store: failed to load certificate bundle file: %d", r);
        }
        else {
            stats.ca_store_use_file = true;
            stats.ca_verify_use_file = true;
            bundle_loaded = true;
        }
    }

    if(not bundle_loaded and not ca_path().empty()) {
        const int r = X509_STORE_load_locations(trust_store_, nullptr, ca_path().c_str());
        _deb("SSLFactory::load_trust_store: loading default certificate store from directory: %s", r > 0 ? "ok" : "failed");

        if(r <= 0) {
            _err("SSLFactory::load_trust_store: failed to load verify location: %d", r);
        }
        else {
            ca_path_loaded = true;
        }
    }
    else {
        _war("SSLFactory::load_trust_store: loading default certification store: path not set!");
    }

    trust_store_loaded_ = (ca_path_loaded or bundle_loaded);
    return trust_store_loaded_;

}
bool SSLFactory::set_verify_locations(SSL_CTX *ctx) {

    auto const& log = SSLFactory::get_log();
    if(!ctx) {
        _err("SSLFactory::set_verify_locations: missing SSL context");
        return false;
    }

    auto lc_ = std::scoped_lock(lock());
    if(!trust_store_loaded_ && !load_trust_store())
        return false;

    // set1 increments the store reference count. The factory and every TLS,
    // DTLS or QUIC context therefore observe one identical trust database and
    // may be destroyed independently without ownership ambiguity.
#ifdef USE_OPENSSL11
    SSL_CTX_set1_cert_store(ctx, trust_store_);
#else
    // OpenSSL 1.0 has no set1 helper; take the context-owned reference
    // explicitly before transferring it with set_cert_store().
    CRYPTO_add(&trust_store_->references, 1, CRYPTO_LOCK_X509_STORE);
    SSL_CTX_set_cert_store(ctx, trust_store_);
#endif
    const bool attached = SSL_CTX_get_cert_store(ctx) == trust_store_;
    if(!attached)
        _err("SSLFactory::set_verify_locations: cannot attach central trust store");
    return attached;
}

bool SSLFactory::reset_caches() {
    verify_cache().clear();
    verify_cache().expiration_check(expiring_verify_result::is_expired);
    crl_cache().clear();
    session_cache().clear();

    return true;
}

SSLFactory& SSLFactory::init () {
    auto const& log = get_log();

    _dia("SSLFactory::init: loading central certification store: start");

    SSLFactory& fac = SSLFactory::factory();

    auto lc_ = std::scoped_lock(fac.lock());

    // don't run again if done
    if(fac.is_initialized) return fac;
    auto make_initized = raw::guard([&fac](){ fac.is_initialized = true; });


    bool ret_files = fac.load_from_files();
    if(! ret_files) {
        _fat("SSLFactory::init: failure loading certificates, bailing out.");
        exit(3);
    }
    bool ret_store = fac.load_trust_store();
    if(! ret_store) {
        _fat("SSLFactory::init: failure loading trust store, bailing out.");
        exit(3);
    }

    fac.default_offer_.reset();
    fac.def_cl_ctx = fac.client_ctx_setup();
    fac.def_dtls_cl_ctx = fac.client_dtls_ctx_setup();

    _dia("SSLFactory::init: default ssl client context: ok");

    fac.def_sr_ctx = fac.server_ctx_setup();
    fac.def_dtls_sr_ctx = fac.server_dtls_ctx_setup();

    _dia("SSLFactory::init: default ssl server context: ok");

    reset_caches();

    return fac;
}


void SSLFactory::destroy() {

    auto lc_ = std::scoped_lock(lock());
    auto const& log = get_log();

    // A new trust store must never inherit authentication decisions or TLS
    // sessions established under the previous trust generation.
    reset_caches();

    if(ca_cert) {
        _deb("SSLFactory::destroy: ca_cert");

        X509_free(ca_cert);
        ca_cert = nullptr;
    }
    if(ca_key) {
        _deb("SSLFactory::destroy: ca_key");

        EVP_PKEY_free(ca_key);
        ca_key = nullptr;
    }
    
    if(def_cl_cert) {
        _deb("SSLFactory::destroy: def_cl_cert");

        X509_free(def_cl_cert);
        def_cl_cert = nullptr;
    }

    if(def_cl_key) {
        _deb("SSLFactory::destroy: def_cl_key");

        EVP_PKEY_free(def_cl_key);
        def_cl_key = nullptr;
    }
    
    if(def_sr_cert) {
        _deb("SSLFactory::destroy: def_sr_cert");

        X509_free(def_sr_cert);
        def_sr_cert = nullptr;
    }
    def_sr_key_ec256.reset();
    def_sr_key_ec384.reset();

    if(def_sr_key) {
        _deb("SSLFactory::destroy: def_sr_key");

        EVP_PKEY_free(def_sr_key);
        def_sr_key = nullptr;
    }

    _deb("SSLFactory::destroy: cert_cache");
    cert_mitm_cache_.clear();
    cert_custom_cache_.clear();
    auto free_ctx = [](SSL_CTX*& ctx) {
        if (ctx) {
            SSL_CTX_free(ctx);
            ctx = nullptr;
        }
    };
    default_offer_.reset();
    free_ctx(def_cl_ctx);
    free_ctx(def_dtls_cl_ctx);
    free_ctx(def_sr_ctx);
    free_ctx(def_dtls_sr_ctx);


    if(trust_store_) {
        _deb("SSLFactory::destroy: trust_store");

        X509_STORE_free(trust_store_);
        trust_store_ = nullptr;
    }
    trust_store_loaded_ = false;
    is_initialized = false;

    _deb("SSLFactory::destroy: finished");
}

bool SSLFactory::add_mitm(std::string const& store_key, CertificateChainCtx const& parek) {
    return add_to_cache(cert_mitm_cache_, store_key, parek);
}

bool SSLFactory::add_custom(std::string const& store_key, CertificateChainCtx const& parek) {
    return add_to_cache(cert_custom_cache_, store_key, parek);
}

bool SSLFactory::add_to_cache(SSLFactory::X509_CACHE &cache, std::string const& store_key, CertificateChainCtx const& parek)  {

    auto const& log = get_log();
    bool op_status = true;

    if (parek.chain.key == nullptr || parek.chain.cert == nullptr) {
        _dia("SSLFactory::add_to_cache<%s>[%X]: one of about to be stored components is nullptr", cache.info.c_str() ,serial.load());

        return false;
    }

    try {
        auto lc_  = std::scoped_lock(lock());

        // free underlying keypair
        auto it = cache.get(store_key);
        if(it) {
            _err("SSLFactory::add_to_cache<%s>: keypair associated with store_key '%s' already exists (keeping it there)",
                    cache.info.c_str(), store_key.c_str());

            _deb("SSLFactory::add_to_cache<%s>:         existing pointers:  keyptr=0x%x certptr=0x%x ctxptr=0x%x",
                 cache.info.c_str(), it->entry().chain.key, it->entry().chain.cert, it->entry().ctx);
            _deb("SSLFactory::add_to_cache<%s>:         offending pointers: keyptr=0x%x certptr=0x%x ctxptr=0x%x",
                 cache.info.c_str(), parek.chain.key, parek.chain.cert, parek.ctx);

            op_status = false;
        } else {

            cache.set(store_key, std::make_shared<CertCacheEntry>(parek));
            _dia("SSLFactory::add_to_cache<%s>: new cert '%s' successfully added to cache", cache.info.c_str(), store_key.c_str());
        }
    }
    catch (std::exception const& e) {
        op_status = false;
        _dia("SSLFactory::add_to_cache<%s> - exception caught: %s", cache.info.c_str(), e.what());
    }

    if(not op_status) {
        _err("Error to add mitm certificate '%s' into memory '%s' cache!", store_key.c_str(), cache.info.c_str());
        return false;
    }
    
    return true;
}


#ifndef  USE_OPENSSL11

std::string SSLFactory::make_store_key(X509* cert_orig, const SpoofOptions& spo) {

    // name_oneline reserves one byte; preserve the original OpenSSL limit of 512.
    auto subject = socle::ossl::name_oneline(X509_get_subject_name(cert_orig), 513);
    std::vector<std::string> const cert_sans = SSLFactory::get_sans(cert_orig);

    const std::string cert_fingerprint = fingerprint(cert_orig);
    std::size_t key_size = subject.size() + 6 + cert_fingerprint.size()
                           + (spo.self_signed ? 12 : 0);
    for(auto const& san: cert_sans) key_size += 5 + san.size();
    for(auto const& san: spo.sans) key_size += 5 + san.size();

    std::string store_key;
    store_key.reserve(key_size);
    store_key.append(subject);
    store_key.append("+cert:").append(cert_fingerprint);

    // Keep the historical key unchanged for the default identity.
    if(spo.server_key == ServerKey::ec256) store_key.append("+key:ec256");

    if(spo.server_key == ServerKey::ec384) store_key.append("+key:ec384");

    if(spo.self_signed) {
        store_key.append("+self_signed");
    }

    for(auto const& s1: cert_sans) {
        store_key.append("+san:").append(s1);
    }

    if( ! spo.sans.empty() ) {
        for(auto const& san: spo.sans) {
            store_key.append("+san:").append(san);
        }
    }

    return store_key;

}

#else

std::string SSLFactory::make_store_key(X509* cert_orig, const SpoofOptions& spo) {

    const ASN1_BIT_STRING* bs = nullptr;
    const X509_ALGOR* pal = nullptr;

    X509_get0_signature(&bs, &pal, cert_orig);

    //TODO: add signature as part of the key, to cover new orig certificates with also new spoofed ones

    // name_oneline reserves one byte; preserve the original OpenSSL limit of 512.
    auto subject = socle::ossl::name_oneline(X509_get_subject_name(cert_orig), 513);
    std::vector<std::string> const cert_sans = SSLFactory::get_sans(cert_orig);

    const std::string cert_fingerprint = fingerprint(cert_orig);
    std::size_t key_size = 5 + subject.size() + 6 + cert_fingerprint.size()
                           + (spo.self_signed ? 12 : 0);
    for(auto const& san: cert_sans) key_size += 5 + san.size();
    for(auto const& san: spo.sans) key_size += 5 + san.size();

    std::string store_key;
    store_key.reserve(key_size);
    store_key.append("subj:");
    store_key.append(subject);
    store_key.append("+cert:").append(cert_fingerprint);

    // Keep the historical key unchanged for the default identity.
    if(spo.server_key == ServerKey::ec256) store_key.append("+key:ec256");

    if(spo.server_key == ServerKey::ec384) store_key.append("+key:ec384");

    if(spo.self_signed) {
        store_key.append("+self_signed");
    }

    for(auto const& s1: cert_sans) {
        store_key.append("+san:").append(s1);
    }

    if( ! spo.sans.empty() ) {
        for(auto const& san: spo.sans) {
            store_key.append("+san:").append(san);
        }
    }

    return store_key;

}

#endif

std::optional<const CertificateChainCtx> SSLFactory::find(X509_CACHE& cache, std::string const& subject) {

    auto const& log = get_log();

    // ptr_cache protects its own lookup and returns a shared_ptr which keeps
    // the entry alive after the cache lock is released.  Taking the factory-
    // wide write lock here only serialized otherwise independent handshakes.
    auto it = cache.get(subject);
    if (not it) {
        _deb("SSLFactory::find<%s>[%x]: NOT cached '%s'", cache.info.c_str(), this, subject.c_str());
    } else {
        _deb("SSLFactory::find<%s>[%x]: found cached '%s'", cache.info.c_str(), this, subject.c_str());

        return it->entry();  //first is the map key (cert subject in our case)
    }

    return std::nullopt;
}

std::optional<const CertificateChainCtx> SSLFactory::find_mitm(std::string const& subject) {
    return find(cache_mitm(), subject);
}

std::optional<const CertificateChainCtx> SSLFactory::find_custom(std::string const& subject) {
    return find(cache_custom(), subject);
}


std::optional<const CertificateChainCtx> SSLFactory::find_custom_fallback(
        const std::string& sni, const std::string& ip) {
    auto guard = std::scoped_lock(lock());
    if (custom_cert_fallback_dir().empty()) return std::nullopt;

    // Even an invalid primary SNI or IP identity blocks external fallback.
    if ((!sni.empty() && custom_primary_identities_.count("sni:" + sni)) ||
        (!ip.empty() && custom_primary_identities_.count("ip:" + ip))) {
        return std::nullopt;
    }
    if (!sni.empty()) {
        if (auto identity = find_custom("fallback:sni:" + sni)) return identity;
    }
    if (!ip.empty()) return find_custom("fallback:ip:" + ip);
    return std::nullopt;
}

bool SSLFactory::erase_mitm(std::string const& subject) {
    return erase(cache_mitm(), subject);
}
bool SSLFactory::erase(X509_CACHE& cache, std::string const& subject) {

    auto const& log = get_log();

    try {
        _dia("SSLFactory::erase<%s> - %s", cache.info.c_str(), subject.c_str());
        cache.erase(subject);
    }

    catch(std::exception const& e) {

        _dia("SSLFactory::erase<%s> - exception caught: %s", cache.info.c_str(), e.what());
        return false;
    }

    return true;
}

int add_ext(STACK_OF(X509_EXTENSION) *sk, int nid, char *value) {

  X509_EXTENSION *ex;
  ex = X509V3_EXT_conf_nid(nullptr, nullptr, nid, value);

  if (!ex)
      return 0;

  if (!sk || sk_X509_EXTENSION_push(sk, ex) != 1) {
      X509_EXTENSION_free(ex);
      return 0;
  }
  return 1;
}

std::vector<std::string> SSLFactory::get_sans(X509* x) {
    std::vector<std::string> result;
    for(auto const& name : socle::ossl::alternative_names(x).names)
        result.push_back((name.type == socle::ossl::alternative_name_type::dns ? "DNS:" : "IP:") + name.value);
    return result;
}

std::string SSLFactory::get_sans_csv(X509 *x) {

    std::vector<std::string> sans_vec = SSLFactory::get_sans(x);
    return string_csv(sans_vec);
}


std::optional<X509_REQ*> SSLFactory::create_csr_from(X509* cert_orig, bool self_sign, std::vector<std::string>* additional_sans) {

    auto const& log = get_log();


    _deb("SSLFactory::spoof[%X]: about to spoof certificate!", serial.load());

    if(self_sign) {
        _dia("SSLFactory::spoof[%X]: about to spoof certificate (self-signed)!", serial.load());
    }
    if(additional_sans != nullptr && ! additional_sans->empty()) {
        _dia("SSLFactory::spoof[%X]: about to spoof certificate (+sans):", serial.load());
        std::vector<std::string>const & sans = *additional_sans;
        for (auto const& san: sans) {
            _dia("SSLFactory::spoof[%X]:  SAN: %s", serial.load(), san.c_str());
        }
    }

    _deb("SSLFactory::spoof[%X]: generating internal CSR", serial.load());

    auto* copy = X509_REQ_new();
    if( not copy) {
        _err("SSLFactory::spoof[%X]: cannot init request", serial.load());
        return std::nullopt;
    }

    auto g_copy = raw::guard([&copy]{
        if(copy) X509_REQ_free(copy);
    });

    EVP_PKEY* pub_sr_cert = X509_get_pubkey(def_sr_cert);
    if (not pub_sr_cert || X509_REQ_set_pubkey(copy, pub_sr_cert) != 1) {
        if (pub_sr_cert) EVP_PKEY_free(pub_sr_cert);
        _err("SSLFactory::spoof[%X]: cannot set request public key", serial.load());
        return std::nullopt;
    }
    EVP_PKEY_free(pub_sr_cert);

    X509_NAME* n_dup = X509_NAME_dup(X509_get_subject_name(cert_orig));
    auto g_n_dup = raw::guard([&n_dup]{
        if(n_dup) X509_NAME_free(n_dup);
    });

    if (X509_REQ_set_subject_name(copy, n_dup) != 1) {
        _err("SSLFactory::spoof[%X]: error copying subject to request", serial.load());
        return std::nullopt;
    }

    // Copy extensions
#ifdef USE_OPENSSL11
    const STACK_OF(X509_EXTENSION) *exts = X509_get0_extensions(cert_orig);
#else
    STACK_OF(X509_EXTENSION) *exts = cert_orig->cert_info->extensions;
#endif // USE_OPENSSL11

    int num_of_exts;


    // prepare additional SANs
    std::string san_add;
    if(additional_sans != nullptr and not additional_sans->empty()) {
        san_add = string_csv(*additional_sans);
        _dia("SSLFactory::spoof[%X]: additional sans = '%s'", serial.load(), san_add.c_str());
    }

    bool san_added = false;
    if (exts) {
        auto *ext_stack = sk_X509_EXTENSION_new_null();
        auto g_ext_stack = raw::guard([&ext_stack]{ if(ext_stack) sk_X509_EXTENSION_pop_free(ext_stack, X509_EXTENSION_free); });

        num_of_exts = sk_X509_EXTENSION_num(exts);
        if(num_of_exts > 0) {
            for (int i=0; i < num_of_exts; i++) {
                X509_EXTENSION *ex = sk_X509_EXTENSION_value(exts, i);
                if(!ex) {
                    _err("SSLFactory::spoof[%X]: error obtaining certificate extension [%d] value ", serial.load(), i);
                    continue;
                }
                ASN1_OBJECT const* obj = X509_EXTENSION_get_object(ex);
                if(!obj) {
                    _err("SSLFactory::spoof[%X]: unable to extract ASN1 object from extension [%d]", serial.load(), i);
                    continue;
                }

                unsigned nid = OBJ_obj2nid(obj);
                if(nid == NID_subject_alt_name) {
                    _deb("SSLFactory::spoof[%X]: adding subjAltName to extensions", serial.load());

#ifdef USE_OPENSSL11
                    // it'ext_stack easier to get san list with different call, instead of diging it out from here.
                    std::string san = get_sans_csv(cert_orig);
                    _deb("SSLFactory::spoof[%X]: original cert sans to be added: %ext_stack", serial.load(), san.c_str());

#else

                    // get original SAN
                    BIO *ext_bio = BIO_new(BIO_s_mem());
                    if (!X509V3_EXT_print(ext_bio, ex, 0, 0)) {
                        M_ASN1_OCTET_STRING_print(ext_bio, ex->value);
                    }
                    BUF_MEM *bptr;
                    BIO_get_mem_ptr(ext_bio, &bptr);
                    int sc = BIO_set_close(ext_bio, BIO_NOCLOSE);


                    std::string san(bptr->data,bptr->length);

                    BIO_free(ext_bio);
                    BUF_MEM_free(bptr);
#endif

                    // we have SAN now in san string

                    if(! san_add.empty()) {
                        san += "," + san_add;
                    }

                    int a_r = add_ext(ext_stack, NID_subject_alt_name, san.data());
                    _deb("SSLFactory::spoof[%X]: add_ext returned %d", serial.load(), a_r);

                    san_added = true;
                }
            }
        }

        if(not san_added) {

            int a_r = add_ext(ext_stack, NID_subject_alt_name, san_add.data());
            _dum("SSLFactory::spoof[%X]: add_ext returned %d", serial.load(), a_r);

        }

        int r = X509_REQ_add_extensions(copy, ext_stack);
        _dum("SSLFactory::spoof[%X]: X509_REQ_add_extensions returned %d", serial.load(), r);
    }

    _deb("SSLFactory::spoof[%X]: generating CSR finished", serial.load());

    // This request is an internal container for the subject, public key and
    // extensions.  It is never transmitted or verified, so signing it would
    // add a private-key operation to every cold MITM certificate generation.
    auto* result = copy;
    copy = nullptr;
    return result;
}

bool SSLFactory::validate_spoof_requirements(X509 const* cert, X509_NAME const* cert_name, X509_NAME const* issuer_name, EVP_PKEY const* pkey) const {
    auto const& log = get_log();

    // init new certificate
    if (not cert) {
        _err("SSLFactory::spoof[%X]: validate - error creating X509 object", serial.load());
        return false;
    }
    if (not cert_name) {
        _err("SSLFactory::spoof[%X]: validate - subjectName cannot be extracted from CSR", serial.load());
        return false;
    }
    if (not issuer_name) {
        _cri("SSLFactory::spoof[%X]: validate - subjectName cannot be extracted from CA!",  serial.load());
        return false;
    }
    if (not pkey) {
        _err("SSLFactory::spoof[%X]: validate - signing public key is unavailable", serial.load());
        return false;
    }

    return true;
}

std::optional<CertificateChainCtx> SSLFactory::spoof(
        X509* cert_orig, bool self_sign, std::vector<std::string>* additional_sans, ServerKey key) {
    auto* leaf_key = server_key(key);

    auto const& log = get_log();

    const long certificate_serial = serial.fetch_add(1, std::memory_order_relaxed) + 1;
    auto* cert = X509_new();
    auto g_cert = raw::guard([&cert]{
        if(cert) X509_free(cert);
    });
    auto* name = cert_orig ? X509_get_subject_name(cert_orig) : nullptr;
    auto* issuer_name = ca_cert ? X509_get_subject_name(ca_cert) : nullptr;
    if(not validate_spoof_requirements(cert, name, issuer_name, leaf_key)) {
        return std::nullopt;
    }


    // set version number for the certificate (X509v3) and then serial #
    if (X509_set_version (cert, 2L) != 1) {
        _err("SSLFactory::spoof[%lX]: cannot set X509 version!", certificate_serial);
        return std::nullopt;
    }

    ASN1_INTEGER_set(X509_get_serialNumber(cert), certificate_serial);

    if (X509_set_subject_name(cert, name) != 1) {
        _err("SSLFactory::spoof[%X]: error setting subject name of certificate", serial.load());
        return std::nullopt;
    }     

    if (X509_set_issuer_name(cert, issuer_name) != 1) {
        _err("SSLFactory::spoof[%X]: error setting issuer name of certificate", serial.load());
        return std::nullopt;
        
    }
    // set public key in the certificate 
    if ((X509_set_pubkey(cert, leaf_key)) != 1) {
        _err("SSLFactory::spoof[%X]: error setting public key of the certificate", serial.load());
        return std::nullopt;
    }
    
    constexpr long const EXPIRE_START = -60L*60*24;
    constexpr long const DAYS_TILL_EXPIRE = 364L;
    constexpr long const EXPIRE_SECS = 60L* 60*24*DAYS_TILL_EXPIRE;

    // set duration for the certificate
    if (!(X509_gmtime_adj(X509_get_notBefore(cert), EXPIRE_START))) {
        _err("SSLFactory::spoof[%X]: error setting beginning time of the certificate", serial.load());
        return std::nullopt;
    }

    if (!(X509_gmtime_adj(X509_get_notAfter(cert), EXPIRE_SECS))) {
        _err("SSLFactory::spoof[%X]: error setting ending time of the certificate", serial.load());
        return std::nullopt;
    }

    X509V3_CTX ctx;

    // add x509v3 extensions as specified 
    X509V3_set_ctx(&ctx, ca_cert, cert, nullptr, nullptr, 0);
    for (auto const& [ext_name, ext_value]: extensions()) {

        X509_EXTENSION* ext = X509V3_EXT_conf(nullptr, &ctx, ext_name.c_str(), ext_value.c_str());
        auto ga_ = raw::guard([&ext]{ if(ext) X509_EXTENSION_free(ext); });

        if (not ext) {
            _war("SSLFactory::spoof[%X]: error on \"%s = %s\"", serial.load(), ext_name.c_str(), ext_value.c_str());
            _war("SSLFactory::spoof[%X]: error creating X509 extension object", serial.load());
            continue;
        }
        if (not X509_add_ext(cert, ext, -1)) {
            _err("SSLFactory::spoof[%X]: error on \"%s = %s\"", serial.load(), ext_name.c_str(), ext_value.c_str());
            _err("SSLFactory::spoof[%X]: error adding X509 extension into certificate", serial.load());
        }
    }

    std::string sans = get_sans_csv(cert_orig);
    if(additional_sans != nullptr and not additional_sans->empty()) {
        const std::string extra_sans = string_csv(*additional_sans);
        if(not sans.empty()) sans += ',';
        sans += extra_sans;
    }
    if(not sans.empty()) {
        X509_EXTENSION* san_ext = X509V3_EXT_conf_nid(
            nullptr, &ctx, NID_subject_alt_name, sans.data());
        auto g_san_ext = raw::guard([&san_ext]{
            if(san_ext) X509_EXTENSION_free(san_ext);
        });
        if(not san_ext or X509_add_ext(cert, san_ext, -1) != 1) {
            _err("SSLFactory::spoof[%X]: error adding subjectAltName to certificate", serial.load());
            return std::nullopt;
        }
    }

    EVP_PKEY* sign_key = ca_key;
    if(self_sign) {
      X509_set_issuer_name(cert, X509_get_subject_name(cert));
      sign_key = leaf_key;
    }


    const EVP_MD* digest = EVP_sha256();
    if (!(X509_sign(cert, sign_key, digest))) {
        _err("SSLFactory::spoof[%X]: error signing certificate", serial.load());
        return std::nullopt;
    }

    auto result = CertificateChainCtx(leaf_key, cert);
    cert = nullptr;
    return result;
}


int SSLFactory::convert_ASN1TIME(const ASN1_TIME *t, char* buf, size_t len) {
    return socle::ossl::time_text(t, buf, len) ? EXIT_SUCCESS : EXIT_FAILURE;
}


std::string SSLFactory::print_cn(X509* x) {
    return x ? socle::ossl::common_name(X509_get_subject_name(x), config_t::SSLCERTSTORE_BUFSIZE) : std::string{};
}

std::string SSLFactory::print_issuer(X509* x) {
    return x ? socle::ossl::common_name(X509_get_issuer_name(x), config_t::SSLCERTSTORE_BUFSIZE) : std::string{};
}

std::string SSLFactory::print_not_before(X509* x) {
    return x ? socle::ossl::time_text(X509_get0_notBefore(x), config_t::SSLCERTSTORE_BUFSIZE) : std::string{};
}


std::string SSLFactory::print_not_after(X509* x) {
    return x ? socle::ossl::time_text(X509_get0_notAfter(x), config_t::SSLCERTSTORE_BUFSIZE) : std::string{};
}

std::string SSLFactory::print_cert(X509* x, int indent, bool add_cr) {

    if(not x) return {};

    std::stringstream s;
    auto ar = [&s,&add_cr] {
        if(add_cr) s << '\r';
    };

    auto a_tmp = std::array<char,config_t::SSLCERTSTORE_BUFSIZE>();
    auto* tmp = a_tmp.data();

    std::string pref;
    for(int i = 0; i < indent; i++) {
        pref += " ";
    }

    // get info from the peer certificate
    s << pref << "Common Name: ";
    s << print_cn(x);
    ar(); s << "\n ";
    

    s << pref << "Subject: ";
    s << socle::ossl::name_oneline(X509_get_subject_name(x), config_t::SSLCERTSTORE_BUFSIZE);
    ar(); s << "\n ";
    
    X509_NAME const* issuer = X509_get_issuer_name(x);
    if(!issuer) {
        s << pref << "# Issuer: <unable to obtain issuer from certificate> ";
        ar(); s << "\n ";

    } else {
        s << pref << "Issuer: '"
          << socle::ossl::name_oneline(issuer, config_t::SSLCERTSTORE_BUFSIZE) << "'";
        ar(); s << "\n ";
        ar(); s << "\n ";

    }

#ifdef USE_OPENSSL11
    auto sslbuf = socle::ossl::signature_algorithm(x);
#else
    int pkey_nid = OBJ_obj2nid(x->cert_info->key->algor->algorithm);
    const char* sslbuf = OBJ_nid2ln(pkey_nid);
#endif
    s << pref << "Signature type: ";
    s << sslbuf;
    ar(); s << "\n ";

    ASN1_TIME *not_before = X509_get_notBefore(x);
    ASN1_TIME *not_after = X509_get_notAfter(x);            
    
    convert_ASN1TIME(not_before, tmp, config_t::SSLCERTSTORE_BUFSIZE - 1);
    s << pref << "Valid from: " << std::string(tmp);
    ar(); s << "\n ";

    convert_ASN1TIME(not_after, tmp, config_t::SSLCERTSTORE_BUFSIZE - 1);
    s << pref << "Valid to: " << std::string(tmp);
    ar(); s << "\n ";


#ifdef USE_OPENSSL11
    std::string extensions;
    if(!socle::ossl::extensions_text(x, extensions, indent)) {
        s << " ... unable to allocate BIO";
        return s.str();
    }
    s << pref << extensions;

#else
    STACK_OF(X509_EXTENSION) *exts = x->cert_info->extensions;

    int num_of_exts = 0;
    if (exts) {
        num_of_exts = sk_X509_EXTENSION_num(exts);
        s << pref << "Extensions: \n";;

    } else {
        num_of_exts = 0;
        s << pref << " Extensions: <no extenstions in the certificate> \n");
    }

    for (int i=0; i < num_of_exts; i++) {
    
        X509_EXTENSION *ex = sk_X509_EXTENSION_value(exts, i);
        if(!ex) {
            s << pref << string_format("# Extension[%d] unable to extract extension from stack\n ",i);
            continue;
        }

        ASN1_OBJECT const* obj = X509_EXTENSION_get_object(ex);
        if(!obj) {
            s << pref << string_format("# Extension[%d] unable to extract ASN1 object from extension\n ",i);
            continue;
        }
    
        BIO *ext_bio = BIO_new(BIO_s_mem());
        if (!ext_bio) {
            s << pref << string_format("# Extension[%d] unable to allocate memory for extension value BIO\n ",i);
            continue;
        }
        else{
            if (!X509V3_EXT_print(ext_bio, ex, 0, 0)) {
                M_ASN1_OCTET_STRING_print(ext_bio, ex->value);
            }
        
#pragma GCC diagnostic ignored "-Wunused-value"
#pragma GCC diagnostic push

            BUF_MEM *bptr;
            BIO_get_mem_ptr(ext_bio, &bptr);
            int sc = BIO_set_close(ext_bio, BIO_CLOSE);
        
#pragma GCC diagnostic pop
            
            // remove newlines
            int lastchar = bptr->length;
            if (lastchar > 1 && (bptr->data[lastchar-1] == '\n' || bptr->data[lastchar-1] == '\r')) {
                bptr->data[lastchar-1] = (char) 0;
            }
            if (lastchar > 0 && (bptr->data[lastchar] == '\n' || bptr->data[lastchar] == '\r')) {
                bptr->data[lastchar] = (char) 0;
            }
        
            if(lastchar != 0) {
                bptr->data[lastchar] = (char) 0;
            }
        
            unsigned nid = OBJ_obj2nid(obj);    
            if (nid == NID_undef) {
                // no lookup found for the provided OID so nid came back as undefined.
                OBJ_obj2txt(tmp, SSLCERTSTORE_BUFSIZE , (const ASN1_OBJECT *) obj, 1);
                s << pref string_format("Extension[%d]: '%s'\n ", i, tmp);
            } 
            else {
                // the OID translated to a NID which implies that the OID has a known sn/ln
                const char *c_ext_name = OBJ_nid2ln(nid);
                if(!c_ext_name) { 
                    s << pref << string_format("Extension[%d]: <invalid X509v3 extension name>\n ",i);
                }
                else {
                    s << pref << string_format("Extension[%d]: '%s'\n ", i,c_ext_name);
                }
            }
            
            s << pref << string_format("Extension[%d] length = %u\n ", i,bptr->length);
            s << pref << string_format("Extension[%d] value = '%s'\n ", i,bptr->data);
            
            BIO_free(ext_bio);
        }
    }

#endif

    return s.str();
            
}

SSLFactory::~SSLFactory() {
    destroy();
}


std::string SSLFactory::fingerprint(X509* cert) {
    auto result = socle::ossl::fingerprint(cert, EVP_sha1());
    if(cert && result.empty()) {
        auto const& log = SSLFactory::get_log();
        _err("error creating the certificate fingerprint");
    }
    return result;
}


std::string SSLFactory::print_ASN1_OCTET_STRING(ASN1_OCTET_STRING* ostr) {

    // ASN.1 storage is opaque in OpenSSL 4; borrow bytes through its accessors.
    const int length = socle::ossl::asn1_string_length(ostr);
    if(length <= 0) return {};

    auto const* bytes = ASN1_STRING_get0_data(ostr);
    if(!bytes) return {};

    return hex_print(bytes, length);
}

std::string SSLFactory::print_error() {
    return socle::ossl::take_error_text(127);
}
