#pragma once

#include <openssl/ssl.h>
#include <string>
#include <string_view>
#include <vector>

class buffer;

namespace socle::dupe {

// A capability snapshot, never a replayable ClientHello. IDs retain wire order.
// SNI, ALPN and trust settings remain under SOCle and application hook control.
struct Profile {
    std::vector<unsigned> versions;
    std::vector<unsigned> ciphers;
    std::vector<unsigned> groups;
    std::vector<unsigned> signatures;
    std::vector<unsigned> shares;
};

// Input is one reassembled TLS record from normalize_peer_hello_records().
// The parser borrows the record only for this call and throws on malformed input.
Profile parse_client_hello(const buffer& record);

// Inspect the local ClientHello in memory without connecting to a peer.
Profile local_offer(SSL_CTX* context);

// Intersect the peer and local profiles on the outgoing SSL after the
// upstream start hook. Discard the SSL if configuration throws.
// Returns the upstream offer fingerprint. An empty result disables caching.
std::string apply_profiles(SSL* ssl, const Profile& peer, const Profile& local,
                           std::string_view alpn = {});

// On resumption the peer does not send a new CertificateVerify.
const char* peer_signature(SSL* upstream, const char* cached);

// Use the negotiated group, including a fresh TLS 1.3 key exchange on resumption.
bool apply_server_groups(SSL* server, SSL* upstream);

// Match the upstream TLS version, cipher and signature on the client-facing
// SSL after installing its certificate and before calling SSL_accept().
bool apply_upstream_selection(SSL* server, SSL* upstream, const char* cached_signature = nullptr);

} // namespace socle::dupe
