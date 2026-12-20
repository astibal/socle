#include <dupe.hpp>
#include <buffer.hpp>
#include <ossl_util.hpp>
#include <log/logger.hpp>
#include <arpa/inet.h>
#include <algorithm>
#include <atomic>
#include <bitset>
#include <chrono>
#include <cstdint>
#include <stdexcept>
#include <string_view>
#include <unordered_map>

namespace socle::dupe {
namespace {

void require(bool ok, const char* message) {
    if(!ok) throw std::runtime_error(message);
}

// Each cursor borrows a view of one TLS field. Only the offset advances,
// so reading a nested list leaves the original record intact.
struct ByteCursor {
    buffer bytes;
    unsigned offset = 0;

    std::size_t remaining() const { return bytes.size() - offset; }
    bool empty() const { return remaining() == 0; }

    unsigned advance(unsigned count) {
        require(count <= remaining(), "truncated ClientHello field");
        const auto start = offset;
        offset += count;
        return start;
    }

    unsigned byte() { return bytes.at(advance(1)); }
    unsigned word() { return ntohs(bytes.get_at<std::uint16_t>(advance(2))); }

    ByteCursor take(unsigned count) {
        // view() clips oversized slices and rejects a start at the end.
        // Validate first and allow an empty list even at the field boundary.
        const auto start = advance(count);

        if(count == 0) return {buffer{}};

        return {bytes.view(start, count)};
    }

    ByteCursor short_list() { return take(byte()); }
    ByteCursor list() { return take(word()); }
};

bool contains(const std::vector<unsigned>& ids, unsigned id) {
    return std::find(ids.begin(), ids.end(), id) != ids.end();
}

// Cipher suites, versions, groups and signatures are ordered 16-bit IDs.
// key_share additionally carries public key bytes, which we only skip.
std::vector<unsigned> id_list(ByteCursor entries, bool shares = false) {
    require(shares || !entries.empty(), "empty ClientHello algorithm list");

    std::vector<unsigned> ids;
    std::bitset<65536> seen;

    while(!entries.empty()) {
        const auto id = entries.word();

        if(shares) require(!entries.list().empty(), "empty key share");

        if(!seen.test(id)) ids.push_back(id);
        seen.set(id);
    }

    return ids;
}

std::string group_name(unsigned group) {
    // Wire NamedGroup identifiers, deliberately independent of OpenSSL NIDs.
    switch (group) {
        case 23: return "P-256";
        case 24: return "P-384";
        case 25: return "P-521";
        case 29: return "X25519";
        case 30: return "X448";
        case 31: return "brainpoolP256r1tls13";
        case 32: return "brainpoolP384r1tls13";
        case 33: return "brainpoolP512r1tls13";
        case 256: return "ffdhe2048";
        case 257: return "ffdhe3072";
        case 258: return "ffdhe4096";
        case 259: return "ffdhe6144";
        case 260: return "ffdhe8192";
        case 512: return "MLKEM512";
        case 513: return "MLKEM768";
        case 514: return "MLKEM1024";
        case 4587: return "SecP256r1MLKEM768";
        case 4588: return "X25519MLKEM768";
        case 4589: return "SecP384r1MLKEM1024";
        default: return {};
    }
}

std::string signature_name(unsigned signature) {
    // Map TLS SignatureScheme IDs to the names accepted by OpenSSL.
    switch (signature) {
        case 0x0201: return "rsa_pkcs1_sha1";
        case 0x0202: return "DSA+SHA1";
        case 0x0203: return "ecdsa_sha1";
        case 0x0301: return "RSA+SHA224";
        case 0x0302: return "DSA+SHA224";
        case 0x0303: return "ECDSA+SHA224";
        case 0x0401: return "rsa_pkcs1_sha256";
        case 0x0402: return "DSA+SHA256";
        case 0x0403: return "ecdsa_secp256r1_sha256";
        case 0x0501: return "rsa_pkcs1_sha384";
        case 0x0502: return "DSA+SHA384";
        case 0x0503: return "ecdsa_secp384r1_sha384";
        case 0x0601: return "rsa_pkcs1_sha512";
        case 0x0602: return "DSA+SHA512";
        case 0x0603: return "ecdsa_secp521r1_sha512";
        case 0x0804: return "rsa_pss_rsae_sha256";
        case 0x0805: return "rsa_pss_rsae_sha384";
        case 0x0806: return "rsa_pss_rsae_sha512";
        case 0x0807: return "ed25519";
        case 0x0808: return "ed448";
        case 0x0809: return "rsa_pss_pss_sha256";
        case 0x080a: return "rsa_pss_pss_sha384";
        case 0x080b: return "rsa_pss_pss_sha512";
        case 0x081a: return "ecdsa_brainpoolP256r1tls13_sha256";
        case 0x081b: return "ecdsa_brainpoolP384r1tls13_sha384";
        case 0x081c: return "ecdsa_brainpoolP512r1tls13_sha512";
        case 0x0904: return "mldsa44";
        case 0x0905: return "mldsa65";
        case 0x0906: return "mldsa87";
        default: return {};
    }
}

void append(std::string& list, const std::string& name) {
    if(!list.empty()) list += ':';
    list += name;
}

// Frame each field separately. In particular, ALPN can contain arbitrary bytes.
void append_field(std::string& key, std::string_view value) {
    const auto length = htonl(static_cast<std::uint32_t>(value.size()));
    key.append(reinterpret_cast<const char*>(&length), sizeof(length));
    key.append(value);
}

// Restrict each namespace independently. The final SSL includes the profile
// and any hook edits, so a client cannot re-enable a filtered cipher.
void configure_ciphers(SSL* ssl, const Profile& peer, const Profile& local, std::string& key) {
    std::unordered_map<unsigned, const SSL_CIPHER*> allowed;
    const auto* ciphers = SSL_get_ciphers(ssl);

    for(int i = 0; i < sk_SSL_CIPHER_num(ciphers); ++i) {
        const auto* cipher = sk_SSL_CIPHER_value(ciphers, i);
        allowed.emplace(SSL_CIPHER_get_protocol_id(cipher), cipher);
    }

    std::string legacy;
    std::string modern;

    for(auto id : peer.ciphers) {
        const auto match = allowed.find(id);

        if(match == allowed.end()) continue;

        const auto* cipher = match->second;
        const bool tls13 = std::string_view(SSL_CIPHER_get_version(cipher)) == "TLSv1.3";
        append(tls13 ? modern : legacy, SSL_CIPHER_get_name(cipher));
    }

    // Disable empty families through the version bounds. Leaving one of the
    // OpenSSL lists untouched must not silently offer its default ciphers.
    const auto minimum = SSL_get_min_proto_version(ssl);
    const auto maximum = SSL_get_max_proto_version(ssl);
    const auto options = SSL_get_options(ssl);

    const auto permitted = [&](int version) {
        return minimum <= version && (!maximum || maximum >= version) &&
               contains(peer.versions, version) && contains(local.versions, version);
    };

    const bool use12 = !legacy.empty() && permitted(TLS1_2_VERSION) && !(options & SSL_OP_NO_TLSv1_2);
    const bool use13 = !modern.empty() && permitted(TLS1_3_VERSION) && !(options & SSL_OP_NO_TLSv1_3);
    require(use12 || use13, "no common TLS version and cipher");

    require(SSL_set_min_proto_version(ssl, use12 ? TLS1_2_VERSION : TLS1_3_VERSION) == 1, "TLS minimum");
    require(SSL_set_max_proto_version(ssl, use13 ? TLS1_3_VERSION : TLS1_2_VERSION) == 1, "TLS maximum");

    if(use12) require(SSL_set_cipher_list(ssl, legacy.c_str()) == 1, "legacy cipher list");

    if(use13) require(SSL_set_ciphersuites(ssl, modern.c_str()) == 1, "TLS 1.3 cipher list");

    // Separate fields encode both version bounds and the ordered suite lists.
    append_field(key, use12 ? std::string_view(legacy) : std::string_view{});
    append_field(key, use13 ? std::string_view(modern) : std::string_view{});
}
} // namespace

// Validate the record and handshake lengths before reading the offer.
// The parser expects SOCle to have reassembled any fragmented ClientHello.
Profile parse_client_hello(const buffer& record) {
    require(record.data() && record.size() >= 9, "missing ClientHello");

    ByteCursor framing{record.view()};
    require(framing.byte() == SSL3_RT_HANDSHAKE, "expected TLS handshake");
    framing.advance(2);   // record version

    auto hello = framing.list();
    require(framing.empty() && hello.byte() == SSL3_MT_CLIENT_HELLO, "expected one ClientHello");

    const auto high = hello.byte();
    const auto length = (high << 16) | hello.word();
    require(length == hello.remaining(), "bad ClientHello length");

    Profile profile;
    profile.versions = {hello.word()};
    hello.advance(32);    // random
    hello.short_list();   // legacy session ID
    profile.ciphers = id_list(hello.list());
    hello.short_list();   // compression, already checked by SOCle

    if(hello.empty()) return profile;

    auto extensions = hello.list();
    require(hello.empty(), "trailing ClientHello data");

    while(!extensions.empty()) {
        const auto type = extensions.word();
        auto value = extensions.list();

        switch(type) {
            case TLSEXT_TYPE_supported_versions:
                profile.versions = id_list(value.short_list());
                break;
            case TLSEXT_TYPE_supported_groups:
                profile.groups = id_list(value.list());
                break;
            case TLSEXT_TYPE_signature_algorithms:
                profile.signatures = id_list(value.list());
                break;
            case TLSEXT_TYPE_key_share:
                profile.shares = id_list(value.list(), true);
                break;
            default:
                continue;
        }

        require(value.empty(), "trailing TLS extension data");
    }

    return profile;
}

// OpenSSL does not expose the complete configured client offer through
// getters. Generate it once for the default context, entirely in memory.
Profile local_offer(SSL_CTX* context) {
    ossl::ssl_ptr client(SSL_new(context), SSL_free);
    ossl::bio_ptr input(BIO_new(BIO_s_mem()), BIO_free);
    ossl::bio_ptr output(BIO_new(BIO_s_mem()), BIO_free);
    require(client && input && output, "cannot inspect local TLS policy");

    BIO_set_mem_eof_return(input.get(), -1);
    auto* wire = output.get();
    SSL_set_bio(client.get(), input.release(), output.release());

    ERR_clear_error();
    const int started = SSL_connect(client.get());
    require(started < 0 && SSL_get_error(client.get(), started) == SSL_ERROR_WANT_READ,
            "cannot generate local ClientHello");

    unsigned char* bytes = nullptr;
    const auto size = BIO_get_mem_data(wire, &bytes);
    require(size > 0, "missing local TLS offer");

    // The memory BIO owns the bytes until the client SSL is released.
    const auto length = static_cast<std::size_t>(size);
    const buffer record(bytes, length, length, false);
    return parse_client_hello(record);
}

// Build the upstream offer from the capabilities shared by the client
// and the local TLS stack. Preserve the client's preference order.
std::string apply_profiles(SSL* ssl, const Profile& peer, const Profile& local,
                           std::string_view alpn) {
    require(ssl && SSL_in_before(ssl) && !SSL_is_server(ssl) && !SSL_is_dtls(ssl),
            "expected fresh TLS client");

    std::string key;
    configure_ciphers(ssl, peer, local, key);

    // Reuse only the group IDs. OpenSSL generates fresh key shares.
    std::string groups;
#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    unsigned predicted = 0;
#endif

    for(auto id : peer.groups) {
        auto name = group_name(id);

        if(name.empty() || !contains(local.groups, id)) continue;

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
        if(predicted < 4 && contains(peer.shares, id)) {
            name.insert(0, "*");
            ++predicted;
        }
#endif
        append(groups, name);
    }

    if(!peer.groups.empty()) {
        require(!groups.empty() && SSL_set1_groups_list(ssl, groups.c_str()) == 1,
                "no compatible TLS groups");
    }

    std::string signatures;

    for(auto id : peer.signatures) {
        const auto name = signature_name(id);

        if(!name.empty() && contains(local.signatures, id)) append(signatures, name);
    }

    if(!peer.signatures.empty()) {
        require(!signatures.empty() && SSL_set1_sigalgs_list(ssl, signatures.c_str()) == 1,
                "no compatible TLS signatures");
    }

    // Hash only what survived local policy. Group markers describe requested
    // shares without retaining ephemeral key bytes, randoms or session IDs.
    append_field(key, groups);
    append_field(key, signatures);
    append_field(key, alpn);
    return ossl::sha256(key).value_or("");
}

bool apply_server_groups(SSL* server, SSL* upstream) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    if(!server || !upstream) return false;

    // TLS 1.3 can negotiate a fresh group on resumption. For TLS 1.2
    // OpenSSL reports the original group, scoped to the same offer.
    if(!SSL_is_init_finished(upstream)) return true;

#if OPENSSL_VERSION_NUMBER >= 0x30200000L
    // Provider groups, including hybrid groups, need not have an OpenSSL NID.
    const auto* name = SSL_get0_group_name(upstream);

    return !name || SSL_set1_groups_list(server, name) == 1;
#else
    const int group = SSL_get_negotiated_group(upstream);

    return !group || SSL_set1_groups(server, &group, 1) == 1;
#endif
#else
    // Legacy builds retain their original ECDH setup in init_server().
    return false;
#endif
}

const char* peer_signature(SSL* upstream, const char* cached) {
    if(SSL_session_reused(upstream)) return cached;

#if OPENSSL_VERSION_NUMBER >= 0x30500000L
    const char* scheme = nullptr;

    if(SSL_get0_peer_signature_name(upstream, &scheme)) return scheme;
#endif
    return nullptr;
}

namespace {
// TLS 1.2 binds ECDHE authentication to the suite. Only change that
// component when the selected local leaf has a different signing key.
// TLS 1.3, static RSA and finite-field DH keep the exact original suite.
bool matches_suite(const SSL_CIPHER* offered, const SSL_CIPHER* selected, int key_type) {
    const auto auth = SSL_CIPHER_get_auth_nid(selected);
    const bool need_ec = auth == NID_auth_rsa && key_type == EVP_PKEY_EC;
    const bool rsa_key = key_type == EVP_PKEY_RSA || key_type == EVP_PKEY_RSA_PSS;
    const bool need_rsa = auth == NID_auth_ecdsa && rsa_key;

    if(!need_ec && !need_rsa) {
        return SSL_CIPHER_get_id(offered) == SSL_CIPHER_get_id(selected);
    }

    const auto wanted = need_ec ? NID_auth_ecdsa : NID_auth_rsa;
    const bool ecdhe = SSL_CIPHER_get_kx_nid(selected) == NID_kx_ecdhe &&
                       SSL_CIPHER_get_kx_nid(offered) == NID_kx_ecdhe;

    if(!ecdhe || SSL_CIPHER_get_auth_nid(offered) != wanted) return false;

    const auto bulk = SSL_CIPHER_get_cipher_nid(selected);
    const auto* prf = SSL_CIPHER_get_handshake_digest(selected);
    const auto* alternative = SSL_CIPHER_get_handshake_digest(offered);

    return bulk != NID_undef && bulk == SSL_CIPHER_get_cipher_nid(offered) &&
           SSL_CIPHER_get_digest_nid(selected) == SSL_CIPHER_get_digest_nid(offered) &&
           prf && alternative && EVP_MD_type(prf) == EVP_MD_type(alternative);
}

const char* key_name(EVP_PKEY* key) {
    switch(EVP_PKEY_base_id(key)) {
        case EVP_PKEY_RSA:     return "RSA";
        case EVP_PKEY_RSA_PSS: return "RSA-PSS";
        case EVP_PKEY_EC:      return "ECDSA";
        default:               return "other";
    }
}

// A busy site must not emit a warning on every connection. Keep a fixed
// number of slots per process, with no SNI or certificate material retained.
void report_difference(EVP_PKEY* peer, EVP_PKEY* local, const SSL_CIPHER* origin, const SSL_CIPHER* chosen) {
    using namespace std::chrono;
    static std::atomic<long long> next[3]{};
    const bool ec = EVP_PKEY_base_id(local) == EVP_PKEY_EC;
    const bool same_type = EVP_PKEY_base_id(peer) == EVP_PKEY_base_id(local);
    auto& deadline = next[same_type ? 2 : (ec ? 0 : 1)];
    const auto now = duration_cast<seconds>(steady_clock::now().time_since_epoch()).count();
    auto due = deadline.load(std::memory_order_relaxed);

    if(now < due || !deadline.compare_exchange_strong(due, now + 60, std::memory_order_relaxed)) return;

    if(auto logger = Log::get()) {
        logger->log(log::level::WAR,
                    "[com.tls.dupe] TLS identity differs: upstream %s/%d %s, "
                    "client side configured for %s/%d %s (local signature selection)",
                    key_name(peer), EVP_PKEY_bits(peer), SSL_CIPHER_get_name(origin),
                    key_name(local), EVP_PKEY_bits(local), SSL_CIPHER_get_name(chosen));
    }
}

bool apply_server_signature(SSL* server, SSL* upstream, const SSL_CIPHER* chosen,
                            const char* cached_signature) {
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    auto* peer = SSL_get0_peer_certificate(upstream);
#else
    ossl::x509_ptr retained(SSL_get_peer_certificate(upstream), X509_free);
    auto* peer = retained.get();
#endif
    auto* public_key = peer ? X509_get0_pubkey(peer) : nullptr;
    auto* local = SSL_get_privatekey(server);

    if(!public_key || !local) return true;

    // A custom identity or an RSA-only installation may need a different
    // signature. Let OpenSSL choose one compatible with that identity.
    const auto type = EVP_PKEY_base_id(public_key);
    const bool same_type = EVP_PKEY_base_id(local) == type;
    const bool ec = same_type && type == EVP_PKEY_EC;
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    const bool different_curve = ec && EVP_PKEY_parameters_eq(public_key, local) != 1;
#else
    const bool different_curve = ec && EVP_PKEY_cmp_parameters(public_key, local) != 1;
#endif

    if(!same_type || different_curve) {
        report_difference(public_key, local, SSL_get_current_cipher(upstream), chosen);
        return true;
    }

    // A rejected ticket leads to a full handshake. Its signature wins.
    const auto* scheme = peer_signature(upstream, cached_signature);
    return !scheme || SSL_set1_sigalgs_list(server, scheme) == 1;
}
} // namespace

// The upstream handshake is complete and the local certificate is installed.
// Match the negotiated version, cipher and signature before SSL_accept().
// A different local key type may require a compatible TLS 1.2 suite.
bool apply_upstream_selection(SSL* server, SSL* upstream, const char* cached_signature) {
    if(!server || !upstream || !SSL_in_before(server) || !SSL_is_init_finished(upstream)) {
        return false;
    }

    const int version = SSL_version(upstream);
    const auto* selected = SSL_get_current_cipher(upstream);
    const bool modern = version == TLS1_3_VERSION;

    if(!selected || (!modern && version != TLS1_2_VERSION)) return false;

    // Setting an explicit cipher list can re-enable a disabled suite. Check
    // both the local protocol bounds and the effective server list first.
    const auto minimum = SSL_get_min_proto_version(server);
    const auto maximum = SSL_get_max_proto_version(server);
    const auto disabled = modern ? SSL_OP_NO_TLSv1_3 : SSL_OP_NO_TLSv1_2;
    const bool outside_policy = version < minimum || (maximum && version > maximum);
    const bool blocked = (SSL_get_options(server) & disabled) != 0;

    if(outside_policy || blocked) return false;

    // SSL_accept checks the actual ClientHello against the one permitted
    // suite. No compatible offer means handshake failure, with no retry.
    const auto* key = SSL_get_privatekey(server);
    const int key_type = key ? EVP_PKEY_base_id(key) : EVP_PKEY_NONE;
    const auto* allowed = SSL_get_ciphers(server);

    for(int i = 0; i < sk_SSL_CIPHER_num(allowed); ++i) {
        const auto* cipher = sk_SSL_CIPHER_value(allowed, i);

        if(!matches_suite(cipher, selected, key_type)) continue;

        if(SSL_set_min_proto_version(server, version) != 1) return false;

        if(SSL_set_max_proto_version(server, version) != 1) return false;

        const auto* name = SSL_CIPHER_get_name(cipher);
        const bool configured = modern ? SSL_set_ciphersuites(server, name) == 1
                                       : SSL_set_cipher_list(server, name) == 1;
        return configured && apply_server_signature(server, upstream, cipher, cached_signature);
    }

    return false;
}
} // namespace socle::dupe
