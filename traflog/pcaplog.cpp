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

#include <traflog/pcaplog.hpp>
#include <privileged_socket.hpp>
#include <traflog/filewriter.hpp>
#include <xorshift.hpp>
#include <cstring>
#include <stdexcept>
#include <cerrno>

namespace socle::traflog {

    using namespace socle::pcap;

    namespace log {
        static const logan_lite pcaplog {"socle.pcaplog"};
    }

    int raw_socket_gre(int family, int ttl, std::string const& iface) {
        auto const& log = log::pcaplog;

        int sock = socle::socket(family, SOCK_RAW | SOCK_CLOEXEC, IPPROTO_GRE);

        if(sock < 0) {
            _err("raw_socket_gre: cannot create raw socket: %s", string_error().c_str());
            return sock;
        }

        int none = 0;

        if(not iface.empty()) {
            if (socle::setsockopt(sock, SOL_SOCKET, SO_BINDTODEVICE, iface.c_str(), iface.length()) == -1) {
                _err("raw_socket_gre: failed to bind raw socket to interface '%s'", iface.c_str());
                close(sock);
                return -1;
            }
            else {
                _deb("raw_socket_gre: ok - bind raw socket to interface '%s'", iface.c_str());
            }
        }

        if (socle::setsockopt (sock,
                        family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP,
                        family == AF_INET6 ? IPV6_HDRINCL : IP_HDRINCL,
                        &none, sizeof (none)) < 0) {
            _err("raw_socket_gre: cannot set HRDINCL");

            close(sock);
            return -1;
        }

        int n_ttl = ttl;

        if(socle::setsockopt(sock, family == AF_INET6 ? IPPROTO_IPV6 : IPPROTO_IP,
                         family == AF_INET6 ? IPV6_UNICAST_HOPS : IP_TTL,
                         &n_ttl, sizeof(n_ttl)) < 0) {

            _err("raw_socket_gre: cannot set TTL");
        }

        return sock;
    }

    PcapLog::PcapLog (baseProxy *parent, const char* d_dir, const char* f_prefix, const char* f_suffix, bool create_dirs) :
        parent(parent),
        FS(parent, d_dir, f_prefix, f_suffix, create_dirs) {

        if(not parent or not parent->com()) {
            _war("pcaplog::ctor: parent or parent com is nullptr");
            parent = nullptr; return;
        }

        auto &ls = parent->ls().empty() ? parent->lda() : parent->ls();
        auto &rs = parent->rs().empty() ? parent->rda() : parent->rs();

        if (ls.empty() or rs.empty()) {
            _war("pcaplog::ctor: ls or rs is empty");
            parent = nullptr; return;
        }

        SocketInfo s;
        s.src.str_host = ls[0]->host();
        s.dst.str_host = rs[0]->host();
        s.src.port = safe_val(ls[0]->port(), 0);
        s.dst.port = safe_val(rs[0]->port(), 0);
        s.src.family = ls.at(0)->com()->l3_proto();
        s.dst.family = rs.at(0)->com()->l3_proto();
        s.dst.pack();
        s.src.pack();

        if(not s.src) {
            _war("pcaplog::ctor: src info not created");
            return;
        } else {
            details.source = s.src.ss.value();
            _deb("pcaplog::ctor: src info: %s", s.src_ss_str().c_str());
        }



        if(not s.dst) {
            _war("pcaplog::ctor: dst info not created");
            return;
        }
        else {
            _deb("pcaplog::ctor: dst info: %s", s.dst_ss_str().c_str());
            details.destination = s.dst.ss.value();
        }

        // this could become more complex in the (probably far) future
        ls.at(0)->com()->l3_proto() == AF_INET6 ? details.ip_version = 6
                                              : details.ip_version = 4;

        ls.at(0)->com()->l4_proto() == SOCK_STREAM ? details.next_proto = connection_details::TCP
                                                 : details.next_proto = connection_details::UDP;



        // some tcp specific values
        if(details.next_proto == connection_details::TCP) {
            details.seq_in = xorshift::rand();
            details.seq_out = xorshift::rand();
        }

        init_writer();
    }

    PcapLog::~PcapLog() {
        // A failed/no-payload connection still needs its diagnostics, but must
        // not acquire a fabricated successful TCP handshake just for metadata.
        try { flush_pending_metadata(); } catch(...) {}
        if(writer_) {

            // if no parent is set, there is nothing to write
            if(parent) {

                try {
                    if (details.next_proto == connection_details::TCP) {
                        if (tcp_start_written) {
                            PcapLog *self = this;
                            if (single_only) self = &single_instance();
                            auto capture_lock = std::lock_guard(self->fs_lock_);
                            auto *writer = self->writer_;
                            auto const &fs = self->FS;

                            buffer out;
                            pcapng::pcapng_epb f1;
                            if (self->ip_packet_hook) f1.ip_packet_hook = self->ip_packet_hook;

                            f1.append_TCP(out, "", 0, 0, TCPFLAG_FIN | TCPFLAG_ACK, details);
                            pcapng::pcapng_epb f2;
                            if (self->ip_packet_hook) f2.ip_packet_hook = self->ip_packet_hook;

                            f2.append_TCP(out, "", 0, 1, TCPFLAG_FIN | TCPFLAG_ACK, details);

                            self->export_pcapng_records(out, details);

                            if (not ip_packet_hook_only)
                                writer->write(fs.filename_full, out);
                        }
                    }
                    writer_->flush(FS.filename_full);
                    writer_->close(FS.filename_full);
                }
                catch (mempool_error const& e) {
                    _err("pcaplog-dtor: mempool alloc error: %s", e.what());
                }
                catch (std::invalid_argument const& e) {
                    _err("pcaplog-dtor: invalid argument error: %s", e.what());
                }
                catch (std::out_of_range& e) {
                    _err("pcaplog-dtor: out of range error: %s", e.what());
                }
            }
            // do not delete threaded pool writer
            if(not use_pool_writer)
                delete writer_;
        }
    }

    void PcapLog::init_writer () {
        if(!use_pool_writer) {
            writer_ = new fileWriter();
        } else {
            writer_ = threadedPoolFileWriter::instance();
        }
    }


    bool PcapLog::prepare_file() {

        PcapLog *self = this;
        if (single_only) self = &single_instance();
        auto capture_lock = std::lock_guard(self->fs_lock_);

        auto *writer = self->writer_;
        auto const &fs = self->FS;

        // rotating logs is only possible for pcap_single mode
        if (single_only) {

            // don't allow rotating insanely low sizes (<10MiB). If 10MiB is too big for somebody, let me know.
            if (self->stat_bytes_quota > 0 and self->stat_bytes_quota <= 10000000LL) {
                self->stat_bytes_quota = 10000000LL;
            }


            if ((self->stat_bytes_quota > 0LL and self->stat_bytes_written >= self->stat_bytes_quota) or
                self->rotate_now) {

                const char* reason = self->rotate_now ? "request" : "quota";
                _dia("capture rotate phase=start reason=%s bytes=%llu quota=%llu",
                     reason, static_cast<unsigned long long>(self->stat_bytes_written),
                     static_cast<unsigned long long>(self->stat_bytes_quota));
                // Keep completed captures under their original timestamped names.
                // Reserve the replacement exclusively, including same-second rotations.
                auto next_fs = self->FS;
                auto base = next_fs.generate_filename_single("smithproxy", true);
                auto next = base;
                unsigned collision = 0;
                int fd;
                while ((fd = ::open(next.c_str(), O_CREAT | O_EXCL | O_WRONLY | O_CLOEXEC, 0600)) < 0) {
                    if (errno != EEXIST) {
                        const int error = errno;
                        const auto detail = string_error();
                        _dia("capture rotate phase=create result=failed errno=%d reason=%s", error, reason);
                        throw std::runtime_error("Cannot create rotated capture: " + detail);
                    }
                    auto dot = base.find_last_of('.');
                    next = base.substr(0, dot) + "-" + std::to_string(++collision) + base.substr(dot);
                }
                ::close(fd);
                try {
                    // FIFO close: every block already accepted for the old path
                    // reaches it before the worker releases its stream.
                    if (!writer->retire(fs.filename_full)) {
                        throw std::runtime_error("Cannot retire previous capture");
                    }
                } catch (...) {
                    ::unlink(next.c_str());
                    _dia("capture rotate phase=retire result=failed reason=%s", reason);
                    throw;
                }
                self->FS.filename_full = std::move(next);
                self->stat_bytes_written = 0;
                self->pcap_header_written = false;
                self->rotate_now = false;
                _dia("capture rotate phase=complete reason=%s collisions=%u", reason, collision);
                return true;
            }
        }

        if(writer->recreate(fs.filename_full)) {
            auto fd = creat(fs.filename_full.c_str(),O_CREAT|O_WRONLY|O_TRUNC);

            if(fd >= 0) {
                if(chmod(fs.filename_full.c_str(), 0600) != 0) {
                    _err("chmod failed: %s", string_error().c_str());
                }
                _not("new file %s created", fs.filename_full.c_str());
                ::close(fd);
            }

            return true;
        }

        return false;
    }

    void PcapLog::write_pcap_header(bool is_recreated) {

        if (not pcap_header_written or is_recreated) {
            buffer out;
            pcapng::pcapng_shb mag;
            mag.append(out);

            // interface block
            pcapng::pcapng_ifb hdr;
            hdr.append(out);


            if(not ip_packet_hook_only) {
                _deb("pcaplog::write[%s]/magic+ifb : about to write %dB", FS.filename_full.c_str(), out.size());
                _ext("pcaplog::write[%s]/magic+ifb : \r\n%s", FS.filename_full.c_str(),
                     hex_dump(out, 4, 0, true).c_str());

                auto wr = writer_->write(FS.filename_full, out);
                _dia("pcaplog::write[%s]/magic+ifb : written %dB", FS.filename_full.c_str(), wr);
                stat_bytes_written += wr;
            }


            pcap_header_written = true;
        }
    };

    std::uint64_t PcapLog::write_tcp_start(tcp_details& real_details) {

        auto const& log = log_write;

        buffer out;

        pcapng::pcapng_epb syn1;
        if(ip_packet_hook) syn1.ip_packet_hook = ip_packet_hook;

        syn1.append_TCP(out, "", 0, 0, TCPFLAG_SYN, real_details);

        pcapng::pcapng_epb syn_ack;
        if(ip_packet_hook) syn_ack.ip_packet_hook = ip_packet_hook;

        syn_ack.append_TCP(out, "", 0, 1, TCPFLAG_SYN|TCPFLAG_ACK, real_details);

        pcapng::pcapng_epb ack;
        if(ip_packet_hook) ack.ip_packet_hook = ip_packet_hook;
        ack.append_TCP(out, "", 0, 0, TCPFLAG_ACK, real_details);

        export_pcapng_records(out, real_details);

        if(not ip_packet_hook_only) {
            _deb("pcaplog::write[%s]/tcp-hs : about to write %dB", FS.filename_full.c_str(), out.size());
            _ext("pcaplog::write[%s]/tcp-hs : \r\n%s", FS.filename_full.c_str(), hex_dump(out, 4, 0, true).c_str());


            auto wr = writer_->write(FS.filename_full, out);
            writer_->flush(FS.filename_full);

            stat_bytes_written += wr;
            if (wr == out.size() && wr != 0) return 3;

            _dia("pcaplog::write[%s]/tcp-hs : written %dB", FS.filename_full.c_str(), wr);
        }
        return 0;
    }


    void PcapLog::export_pcapng_records(buffer const& blocks, connection_details const& real_details) {
        if (not pcapng_record_hook) return;

        // Handshakes and segmented writes can contain several native-endian
        // PCAPNG blocks. Export each whole block separately, in capture order;
        // the IP hook remains reserved for the legacy remote/traffic format.
        auto const* bytes = static_cast<unsigned char const*>(blocks.data());
        size_t offset = 0;
        while (offset < blocks.size()) {
            if (blocks.size() - offset < 12) {
                throw std::invalid_argument("truncated PCAPNG export block");
            }
            uint32_t length = 0;
            std::memcpy(&length, bytes + offset + 4, sizeof(length));
            if (length < 12 || length % 4 != 0 || length > blocks.size() - offset) {
                throw std::invalid_argument("invalid PCAPNG export block length");
            }
            uint32_t trailer = 0;
            std::memcpy(&trailer, bytes + offset + length - 4, sizeof(trailer));
            if (trailer != length) {
                throw std::invalid_argument("inconsistent PCAPNG export block length");
            }
            buffer record(bytes + offset, length);
            pcapng_record_hook->execute(real_details, record);
            offset += length;
        }
    }

    std::uint64_t PcapLog::write_tcp_data(side_t side, buffer const& b, tcp_details& real_details,
                                 std::string const& detection) {
        auto const& log = log_write;

        buffer out;
        pcapng::pcapng_epb data;
        if(ip_packet_hook) data.ip_packet_hook = ip_packet_hook;

        if(data.append_TCP(out, (const char*)b.data(), b.size(), side == side_t::RIGHT, TCPFLAG_ACK, real_details, detection) > 0) {

            export_pcapng_records(out, real_details);

            if(not ip_packet_hook_only) {
                _dum("pcaplog::write[%s]/tcp-data : about to write %dB", FS.filename_full.c_str(), out.size());
                _ext("pcaplog::write[%s]/tcp-data : \r\n%s", FS.filename_full.c_str(),
                     hex_dump(out, 4, 0, true).c_str());

                auto wr = writer_->write(FS.filename_full, out);
                _dia("pcaplog::write[%s]/tcp-data : written %dB", FS.filename_full.c_str(), wr);

                stat_bytes_written += wr;
                if (wr == out.size() && wr != 0) return b.empty() ? 1 : (real_details.max_data_size > 0
                    ? 1 + (b.size() - 1) / real_details.max_data_size : 1);
            }
        } else {
            _err("pcaplog::write: error appending TCP data");
        }
        return 0;
    }

    void PcapLog::write_annotation(side_t side, std::string const& text) {
        if (text.empty()) return;
        (void)side;

        PcapLog* self = single_only ? &single_instance() : this;
        auto capture_lock = std::lock_guard(self->fs_lock_);
        auto const local_output = not ip_packet_hook_only;
        if (not local_output and not self->pcapng_record_hook) return;

        auto const& fs = self->FS;
        baseFileWriter* writer = nullptr;
        if (local_output) {
            if (not self->writer_) self->init_writer();
            writer = self->writer_;
            if (not writer->opened() and not writer->open(fs.filename_full)) {
                _err("write '%s' failed to open dump file!", fs.filename_full.c_str());
                return;
            }
            if (not writer->opened()) return;

            bool const is_recreated = prepare_file();
            if (is_recreated) self->stat_bytes_written = 0LL;
            self->write_pcap_header(is_recreated);
        }

        buffer out;
        pcapng::pcapng_epb frame;
        frame.comment(text);
        frame.append(out);
        if (self->pcapng_record_hook) {
            auto record_details = pcap::connection_details(details);
            record_details.origin = pcap::connection_details::record_origin::packet;
            self->pcapng_record_hook->execute(record_details, out);
        }
        if(local_output) {
            auto const written = writer->write(fs.filename_full, out);
            self->stat_bytes_written += written;
        }
    }

    std::uint64_t PcapLog::write_udp_data(side_t side, buffer const& b, tcp_details& real_details,
                                 std::string const& detection) {
        auto const& log = log_write;

        buffer out;

        pcapng::pcapng_epb u1;
        if (!detection.empty()) u1.comment(detection);
        if(ip_packet_hook) u1.ip_packet_hook = ip_packet_hook;

        if(u1.append_UDP(out, (const char*)b.data(), b.size(), side == side_t::RIGHT, real_details) > 0) {

            export_pcapng_records(out, real_details);

            if(not ip_packet_hook_only) {
                _dum("pcaplog::write[%s]/udp : about to write %dB", FS.filename_full.c_str(), out.size());
                _ext("pcaplog::write[%s]/tcp : \r\n%s", FS.filename_full.c_str(), hex_dump(out, 4, 0, true).c_str());

                auto wr = writer_->write(FS.filename_full, out);
                _dia("pcaplog::write[%s]/udp : written %dB", FS.filename_full.c_str(), wr);

                stat_bytes_written += wr;
                if (wr == out.size() && wr != 0) return 1;
            }
        } else {
            _err("pcaplog::write: error appending UDP data");
        }
        return 0;
    }

    void PcapLog::write(side_t side, buffer const& b) {
        write_detected(side, b, {});
    }

    void PcapLog::write_detected(side_t side, buffer const& b, std::string const& detection) {
        PcapLog *self = this;
        if (single_only) self = &single_instance();
        auto capture_lock = std::lock_guard(self->fs_lock_);

        if (not self->writer_) self->init_writer();

        auto *writer = self->writer_;
        auto const &fs = self->FS;


        if (not writer->opened()) {
            if (writer->open(fs.filename_full)) {
                _dia("writer '%s' created", fs.filename_full.c_str());
            } else {
                _err("write '%s' failed to open dump file!", fs.filename_full.c_str());
            }
        }

        if(not ip_packet_hook_only) {

            if (not writer->opened()) return;

            bool is_recreated = prepare_file();

            // reset bytes written
            if(is_recreated) {
                _deb("pcaplog::write: capture file initialized");
                self->stat_bytes_written = 0LL;
            }

            // write header if needed
            self->write_pcap_header(is_recreated);
        }

        if(details.next_proto == connection_details::TCP) {

            if (not tcp_start_written) {
                capture_packets_ += self->write_tcp_start(details);
                tcp_start_written = true;
            }

            flush_pending_metadata();

            if (b.size() > 0)
                capture_packets_ += self->write_tcp_data(side, b, details, detection);

            // Fins are written with PcapLog destruction
        }
        else if(details.next_proto == connection_details::UDP) {

            capture_packets_ += self->write_udp_data(side, b, details, detection);
        }
        else {
            _err("pcaplog::write: unknown protocol to write: %d", details.next_proto);
        }

    }
    void PcapLog::write(side_t, const std::string&) {
        // Legacy text diagnostics belong to text loggers. Capture metadata is
        // emitted through the structured metadata API, not packet comments.
    }

    void PcapLog::write_packet(side_t side, buffer const& packet) {
        if (not status() || packet.empty()) return;

        auto const* bytes = static_cast<unsigned char const*>(packet.data());
        auto const ip_version = static_cast<uint8_t>(bytes[0] >> 4U);
        if (ip_version != 4 && ip_version != 6) {
            _err("pcaplog::write_packet: unsupported IP version %u", ip_version);
            return;
        }

        PcapLog* self = single_only ? &single_instance() : this;
        auto capture_lock = std::lock_guard(self->fs_lock_);
        auto const local_output = not ip_packet_hook_only;
        if (not local_output && not self->ip_packet_hook
            && not self->pcapng_record_hook) return;

        auto const& fs = self->FS;
        baseFileWriter* writer = nullptr;
        if (local_output) {
            if (not self->writer_) self->init_writer();
            writer = self->writer_;
            if (not writer->opened() && not writer->open(fs.filename_full)) {
                _err("write '%s' failed to open dump file!", fs.filename_full.c_str());
                return;
            }
            if (not writer->opened()) return;
            bool const is_recreated = prepare_file();
            if (is_recreated) self->stat_bytes_written = 0LL;
            self->write_pcap_header(is_recreated);
        }

        pcap::connection_details packet_details = details;
        packet_details.ip_version = ip_version;
        packet_details.origin = pcap::connection_details::record_origin::packet;
        pcapng::pcapng_epb frame;
        if (self->ip_packet_hook) frame.ip_packet_hook = self->ip_packet_hook;
        buffer output;
        if (frame.append_IP_packet(output, packet, side == side_t::RIGHT,
                                   packet_details) == 0) {
            _err("pcaplog::write_packet: cannot append IP packet");
            return;
        }
        if (self->pcapng_record_hook) {
            self->pcapng_record_hook->execute(packet_details, output);
        }
        if (local_output) {
            auto const written = writer->write(fs.filename_full, output);
            self->stat_bytes_written += written;
            if (written == output.size() && written != 0) ++capture_packets_;
        }
        native_packets_written_ = true;
        flush_pending_metadata();
    }

    void PcapLog::write_secret(traffic_secret_format format, buffer const& data) {
        if (not status() || format != traffic_secret_format::tls_key_log
            || data.empty()) return;

        PcapLog* self = single_only ? &single_instance() : this;
        auto capture_lock = std::lock_guard(self->fs_lock_);
        auto const local_output = not ip_packet_hook_only;
        if (not local_output && not self->pcapng_record_hook) return;

        auto const& fs = self->FS;
        baseFileWriter* writer = nullptr;
        if (local_output) {
            if (not self->writer_) self->init_writer();
            writer = self->writer_;
            if (not writer->opened() && not writer->open(fs.filename_full)) {
                _err("write '%s' failed to open dump file!", fs.filename_full.c_str());
                return;
            }
            if (not writer->opened()) return;

            bool const is_recreated = prepare_file();
            if (is_recreated) self->stat_bytes_written = 0LL;
            self->write_pcap_header(is_recreated);
        }

        // A TLS Key Log DSB may contain one or more NSS-format lines. Ensure
        // the final line is terminated so Wireshark accepts incremental blocks.
        auto secrets = std::make_shared<buffer>(data.size() + 1);
        secrets->append(data.data(), data.size());
        auto const* bytes = static_cast<unsigned char const*>(data.data());
        if (bytes[data.size() - 1] != '\n') secrets->append('\n');

        pcapng::pcapng_dsb block;
        block.secrets_data = std::move(secrets);
        buffer output;
        block.append(output);
        if (self->pcapng_record_hook) {
            auto record_details = pcap::connection_details(details);
            record_details.origin = pcap::connection_details::record_origin::packet;
            self->pcapng_record_hook->execute(record_details, output);
        }
        if (local_output) {
            auto const written = writer->write(fs.filename_full, output);
            self->stat_bytes_written += written;
        }
    }

    void PcapLog::write_metadata(buffer const& block) {
        if(not status() || block.empty()) return;

        // Synthetic TCP packets are created lazily by write(). Keep early
        // lifecycle/TLS records behind that handshake and before first data.
        // Do not defer datagrams or the shared sink's native packet records.
        if(parent && details.next_proto == connection_details::TCP
           && !tcp_start_written && !native_packets_written_) {
            // Metadata may be a borrowed view whose owner ends this call.
            pending_metadata_.emplace_back(block.data(), block.size());
            return;
        }
        write_metadata_now(block);
    }

    void PcapLog::flush_pending_metadata() {
        auto pending = std::move(pending_metadata_);
        pending_metadata_.clear();
        for(auto const& block : pending) write_metadata_now(block);
    }

    void PcapLog::write_metadata_now(buffer const& block) {

        PcapLog* self = single_only ? &single_instance() : this;
        auto capture_lock = std::lock_guard(self->fs_lock_);
        auto const local_output = not ip_packet_hook_only;
        if(not local_output && not self->pcapng_record_hook) return;

        auto const& fs = self->FS;
        baseFileWriter* writer = nullptr;
        if(local_output) {
            if(not self->writer_) self->init_writer();
            writer = self->writer_;
            if(not writer->opened() && not writer->open(fs.filename_full)) {
                _err("write '%s' failed to open dump file!", fs.filename_full.c_str());
                return;
            }
            if(not writer->opened()) return;

            bool const is_recreated = prepare_file();
            if(is_recreated) self->stat_bytes_written = 0LL;
            self->write_pcap_header(is_recreated);
        }

        if(self->pcapng_record_hook) {
            auto record_details = pcap::connection_details(details);
            record_details.origin = pcap::connection_details::record_origin::packet;
            self->pcapng_record_hook->execute(record_details, block);
        }
        if(local_output) {
            auto const written = writer->write(fs.filename_full, block);
            self->stat_bytes_written += written;
        }
    }
}
