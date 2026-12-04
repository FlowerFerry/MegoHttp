#ifndef MEGOHTTP_WEBSOCKET_DEFLATE_IMPL_HPP
#define MEGOHTTP_WEBSOCKET_DEFLATE_IMPL_HPP

#include <megohttp/websocket_deflate.hpp>
#include <megohttp/format.hpp>
#include <megohttp/string_adapter.hpp>

#include <algorithm>
#include <charconv>
#include <cstring>

#include <zlib.h>

namespace megohttp {

    using detail::ascii_iequals;
    using detail::sb_append;
    using detail::sb_release;

    namespace websocket_deflate_detail {

        inline string_view trim(string_view s) {
            size_t b = 0, e = s.size();
            while (b < e && (s[b] == ' ' || s[b] == '\t')) ++b;
            while (e > b && (s[e - 1] == ' ' || s[e - 1] == '\t')) --e;
            return s.substr(b, e - b);
        }

        inline std::vector<string_view> split_commas(string_view v) {
            std::vector<string_view> out;
            size_t pos = 0;
            for (;;) {
                const size_t comma = v.find(',', pos);
                const size_t end = (comma == string_view::npos) ? v.size() : comma;
                const string_view piece = trim(v.substr(pos, end - pos));
                if (!piece.empty()) out.push_back(piece);
                if (comma == string_view::npos) break;
                pos = comma + 1;
            }
            return out;
        }

        inline bool ieq(string_view a, string_view b) {
            return ascii_iequals(a, b);
        }

        inline bool parse_int(string_view v, int& out) {
            if (v.empty()) return false;
            int value = 0;
            const auto fr = std::from_chars(v.data(), v.data() + v.size(), value);
            if (fr.ec != std::errc{} || fr.ptr != v.data() + v.size()) return false;
            out = value;
            return true;
        }

        // RFC 7692 window-bits parameter: a decimal integer 8..15 written
        // without leading zeroes. Leading zeroes are an invalid value, not a
        // formatting quirk, so "08" must be refused rather than parsed as 8.
        inline bool parse_window_bits(string_view v, int& out) {
            if (!parse_int(v, out)) return false;
            if (v.size() > 1 && v[0] == '0') return false;
            return out >= 8 && out <= 15;
        }

        // Which parameters the client actually put in the offer is decided by
        // websocket_deflate.hpp's deflate_offer_has_*_window_bits() so the
        // offer builder and this validator cannot drift apart.

    } // namespace websocket_deflate_detail

    // -----------------------------------------------------------------------
    // Negotiation
    // -----------------------------------------------------------------------

    inline std::optional<DeflateOptions> parse_deflate_offer(const Headers& headers) {
        // RFC 7230 section 3.2.2: several field lines are one comma-joined
        // list, so a later line can carry the extension or its parameters.
        const string joined =
            detail::joined_field_value(headers, "sec-websocket-extensions");
        if (joined.empty()) return std::nullopt;

        for (const string_view ext :
             websocket_deflate_detail::split_commas(to_view(joined))) {
            const size_t semi = ext.find(';');
            const string_view name = websocket_deflate_detail::trim(
                semi == string_view::npos ? ext : ext.substr(0, semi));
            if (!websocket_deflate_detail::ieq(name, "permessage-deflate")) continue;

            DeflateOptions opts;
            opts.enabled = true;

            size_t pos = (semi == string_view::npos) ? ext.size() : semi + 1;
            while (pos < ext.size()) {
                size_t next = ext.find(';', pos);
                if (next == string_view::npos) next = ext.size();
                const string_view param =
                    websocket_deflate_detail::trim(ext.substr(pos, next - pos));
                pos = next + 1;
                if (param.empty()) continue;

                const size_t eq = param.find('=');
                const string_view pname = websocket_deflate_detail::trim(
                    eq == string_view::npos ? param : param.substr(0, eq));
                const string_view pvalue =
                    (eq == string_view::npos)
                        ? string_view{}
                        : websocket_deflate_detail::trim(param.substr(eq + 1));

                if (websocket_deflate_detail::ieq(pname, "server_max_window_bits")) {
                    int v = 0;
                    if (websocket_deflate_detail::parse_int(pvalue, v)) {
                        opts.server_max_window_bits = v;
                    }
                } else if (websocket_deflate_detail::ieq(pname, "client_max_window_bits")) {
                    int v = 0;
                    if (websocket_deflate_detail::parse_int(pvalue, v)) {
                        opts.client_max_window_bits = v;
                    }
                } else if (websocket_deflate_detail::ieq(pname, "server_no_context_takeover")) {
                    opts.server_no_context_takeover = true;
                } else if (websocket_deflate_detail::ieq(pname, "client_no_context_takeover")) {
                    opts.client_no_context_takeover = true;
                }
            }
            return opts;
        }
        return std::nullopt;
    }

    // -----------------------------------------------------------------------
    // Response validation (RFC 7692 section 7.1)
    // -----------------------------------------------------------------------
    //
    // Deliberately much stricter than parse_deflate_offer(). An offer parser
    // must tolerate whatever a peer sends because the server decides; a client
    // must instead refuse a response it cannot execute, rather than silently
    // running with a configuration it never agreed to (task book 12.1A:
    // "不得接受 RFC 不允许的额外参数或取值").
    inline DeflateResponse parse_deflate_response(const Headers& headers,
                                                  const DeflateOptions& offer) {
        using namespace websocket_deflate_detail;

        DeflateResponse out;
        // RFC 6455 section 11.3.2: a REQUEST may repeat this field (the lines
        // form one list) but a RESPONSE MUST NOT carry it more than once. A
        // second line is therefore a protocol violation, not a list to merge:
        // it could carry a negotiation the client would silently skip.
        const std::vector<string_view> fields =
            headers.get_all("sec-websocket-extensions");
        if (fields.size() > 1) {
            out.status = DeflateResponse::Status::Malformed;
            out.error = string("the response carries Sec-WebSocket-Extensions more than once");
            return out;
        }
        if (fields.empty() || fields.front().empty()) return out;   // NotPresent
        const string_view field = fields.front();

        // RFC 6455 section 9.1: the server must not accept the same extension
        // twice, and a client cannot tell which configuration would be in
        // effect, so two entries are a failure rather than "take the first".
        const std::vector<string_view> entries = split_commas(field);
        string_view entry;
        int found = 0;
        for (const string_view e : entries) {
            const size_t semi = e.find(';');
            const string_view name = trim(semi == string_view::npos ? e : e.substr(0, semi));
            if (!ieq(name, "permessage-deflate")) continue;
            ++found;
            if (found == 1) entry = e;
        }
        if (found == 0) return out;             // NotPresent
        if (found > 1) {
            out.status = DeflateResponse::Status::Malformed;
            out.error = string("the server returned permessage-deflate more than once");
            return out;
        }

        auto malformed = [&out](const char* why) {
            out.status = DeflateResponse::Status::Malformed;
            out.error = string(why);
            return out;
        };

        int server_bits = 15;
        int client_bits = 15;
        bool server_no_context_takeover = false;
        bool client_no_context_takeover = false;
        bool seen_server_bits = false;
        bool seen_client_bits = false;
        bool seen_server_nct = false;
        bool seen_client_nct = false;

        size_t pos = entry.find(';');
        while (pos != string_view::npos) {
            const size_t start = pos + 1;
            const size_t next = entry.find(';', start);
            const string_view param = trim(entry.substr(
                start, (next == string_view::npos ? entry.size() : next) - start));
            // RFC 6455 section 11.3.2 ABNF: every ';' introduces an
            // extension-param, so an empty one ("permessage-deflate;;" or a
            // trailing ';') is a syntax error, not something to skip.
            if (param.empty()) {
                return malformed("the response contains an empty extension parameter");
            }

            const size_t eq = param.find('=');
            const bool has_value = (eq != string_view::npos);
            const string_view pname =
                trim(has_value ? param.substr(0, eq) : param);
            string_view pvalue = has_value ? trim(param.substr(eq + 1)) : string_view{};
            // RFC 6455 extension-param allows a token or a quoted-string value,
            // and requires the value AFTER unescaping to conform to token. Strip
            // the quotes and resolve quoted-pair escapes before interpreting.
            // Parse scratch, not library-owned text: memepp::string has no
            // reserve/push_back, and this buffer only lives for the iteration.
            std::vector<char> unescaped;
            if (has_value && pvalue.size() >= 2 &&
                pvalue.front() == '"' && pvalue.back() == '"') {
                unescaped.reserve(pvalue.size() - 2);
                for (size_t i = 1; i + 1 < pvalue.size(); ++i) {
                    if (pvalue[i] == '\\' && i + 2 < pvalue.size()) ++i;
                    unescaped.push_back(pvalue[i]);
                }
                pvalue = string_view(unescaped.data(), unescaped.size());
            }

            if (ieq(pname, "server_max_window_bits")) {
                if (seen_server_bits) {
                    return malformed("server_max_window_bits appears more than once");
                }
                seen_server_bits = true;
                if (!has_value) {
                    return malformed("server_max_window_bits requires a value in a response");
                }
                int v = 0;
                if (!parse_window_bits(pvalue, v)) {
                    return malformed("server_max_window_bits is not an integer in 8..15 "
                                     "without leading zeroes");
                }
                if (deflate_offer_has_server_max_window_bits(offer) &&
                    v > offer.server_max_window_bits) {
                    return malformed("server_max_window_bits is larger than the value offered");
                }
                server_bits = v;
            } else if (ieq(pname, "client_max_window_bits")) {
                if (seen_client_bits) {
                    return malformed("client_max_window_bits appears more than once");
                }
                seen_client_bits = true;
                if (!has_value) {
                    // Only an OFFER may carry this parameter without a value.
                    return malformed("client_max_window_bits requires a value in a response");
                }
                if (!deflate_offer_has_client_max_window_bits(offer)) {
                    return malformed("client_max_window_bits was returned although the offer "
                                     "did not include it");
                }
                int v = 0;
                if (!parse_window_bits(pvalue, v)) {
                    return malformed("client_max_window_bits is not an integer in 8..15 "
                                     "without leading zeroes");
                }
                // RFC 7692 7.1.2.2: the value on the offer is only a hint, so
                // a larger legal value in the response is not an error; the
                // clamp to what we promised happens after the loop.
                // zlib silently promotes a raw-deflate window of 8 to 9
                // (deflate.c: "until 256-byte window bug fixed"), so a
                // compressor cannot honour a negotiated 256-byte window. Using
                // the promoted size would emit back-references the peer has no
                // window for, which is exactly the "must be able to execute
                // what was negotiated" rule in 12.1A.
                if (v == 8) {
                    return malformed("a 256-byte window (8) cannot be used for the send "
                                     "direction by this build");
                }
                client_bits = v;
            } else if (ieq(pname, "server_no_context_takeover")) {
                if (seen_server_nct) {
                    return malformed("server_no_context_takeover appears more than once");
                }
                seen_server_nct = true;
                if (has_value) {
                    return malformed("server_no_context_takeover takes no value");
                }
                server_no_context_takeover = true;
            } else if (ieq(pname, "client_no_context_takeover")) {
                if (seen_client_nct) {
                    return malformed("client_no_context_takeover appears more than once");
                }
                seen_client_nct = true;
                if (has_value) {
                    return malformed("client_no_context_takeover takes no value");
                }
                client_no_context_takeover = true;
            } else {
                return malformed("the response contains an extension parameter not defined "
                                 "for permessage-deflate");
            }
            pos = next;
        }

        // RFC 7692 7.1.2.1: an offer that carries server_max_window_bits can
        // only be accepted by returning it with the same or a smaller value.
        // Omission therefore claims the 15-bit default, which is wider than
        // what was offered and cannot be decompressed by this client.
        if (deflate_offer_has_server_max_window_bits(offer) && !seen_server_bits) {
            return malformed("the offer carried server_max_window_bits but the response "
                             "does not return it");
        }

        // RFC 7692 7.1.2.2: a value on the offer is a promise about the SEND
        // window. The negotiated value stays whatever the server answered (15
        // when it said nothing); the promise can only lower the window the
        // compressor uses, so the two are reported separately instead of one
        // overwriting the other. Constraints judge the negotiated value.
        int client_bits_used = client_bits;
        if (deflate_offer_has_client_max_window_bits(offer) &&
            client_bits_used > offer.client_max_window_bits) {
            client_bits_used = offer.client_max_window_bits;
        }

        out.status = DeflateResponse::Status::Accepted;
        out.agreed.enabled = true;
        out.agreed.server_window_bits = server_bits;
        out.agreed.client_window_bits = client_bits;
        out.agreed.client_window_bits_used = client_bits_used;
        out.agreed.server_no_context_takeover = server_no_context_takeover;
        out.agreed.client_no_context_takeover = client_no_context_takeover;
        out.server_max_window_bits_present = seen_server_bits;
        out.client_max_window_bits_present = seen_client_bits;
        return out;
    }

    inline VoidResult validate_deflate_constraints(const DeflateResponse& response,
                                                   const DeflateConstraints& constraints) {
        // Nothing was agreed, so there is nothing to constrain: the session
        // continues uncompressed, which is not a failure.
        if (response.status != DeflateResponse::Status::Accepted) return VoidResult{};

        const DeflateNegotiated& agreed = response.agreed;
        auto reject = [](string what) -> VoidResult {
            return Error{ErrorCode::WsCompressionNegotiationFailed, ErrorPhase::TargetProtocol,
                         what};
        };

        // --- acceptable range -------------------------------------------------
        if (constraints.min_server_window_bits != 0 &&
            agreed.server_window_bits < constraints.min_server_window_bits) {
            return reject(format("permessage-deflate rejected: the server chose a {} bit window, "
                                 "below the configured minimum {}",
                                 agreed.server_window_bits,
                                 constraints.min_server_window_bits));
        }
        if (constraints.max_server_window_bits != 0 &&
            agreed.server_window_bits > constraints.max_server_window_bits) {
            return reject(format("permessage-deflate rejected: the server chose a {} bit window, "
                                 "above the configured maximum {}",
                                 agreed.server_window_bits,
                                 constraints.max_server_window_bits));
        }
        if (constraints.min_client_window_bits != 0 &&
            agreed.client_window_bits < constraints.min_client_window_bits) {
            return reject(format("permessage-deflate rejected: the agreed send window is {} bits, "
                                 "below the configured minimum {}",
                                 agreed.client_window_bits,
                                 constraints.min_client_window_bits));
        }
        if (constraints.max_client_window_bits != 0 &&
            agreed.client_window_bits > constraints.max_client_window_bits) {
            return reject(format("permessage-deflate rejected: the agreed send window is {} bits, "
                                 "above the configured maximum {}",
                                 agreed.client_window_bits,
                                 constraints.max_client_window_bits));
        }

        // --- hard constraints -------------------------------------------------
        if (constraints.require_server_no_context_takeover &&
            !agreed.server_no_context_takeover) {
            return reject(string("permessage-deflate rejected: the configuration requires "
                                 "server_no_context_takeover but the server keeps its context "
                                 "between messages"));
        }
        if (constraints.forbid_server_no_context_takeover &&
            agreed.server_no_context_takeover) {
            return reject(string("permessage-deflate rejected: the configuration forbids "
                                 "server_no_context_takeover but the server returned it"));
        }
        if (constraints.forbid_server_max_window_bits &&
            response.server_max_window_bits_present) {
            return reject(string("permessage-deflate rejected: the response contains "
                                 "server_max_window_bits, which the configuration forbids"));
        }
        if (constraints.forbid_client_max_window_bits &&
            response.client_max_window_bits_present) {
            return reject(string("permessage-deflate rejected: the response contains "
                                 "client_max_window_bits, which the configuration forbids"));
        }
        return VoidResult{};
    }

    inline VoidResult validate_deflate_local_config(const DeflateOptions& options,
                                                    const DeflateConstraints& constraints) {
        auto bad = [](string why) -> VoidResult {
            return Error{ErrorCode::WsCompressionUnsupportedLocalConfig,
                         ErrorPhase::TargetProtocol, why};
        };

        // 0 means "do not offer the parameter"; anything else must be a window
        // this build can actually execute. The two directions differ on 8: the
        // decompressor handles a 256-byte window, but zlib silently promotes a
        // deflate window of 8 to 9 (deflate.c: "until 256-byte window bug
        // fixed"), so the send direction must never promise it.
        auto server_window_ok = [](int v) { return v == 0 || (v >= 8 && v <= 15); };
        auto client_window_ok = [](int v) { return v == 0 || (v >= 9 && v <= 15); };
        if (!server_window_ok(options.server_max_window_bits)) {
            return bad(format("permessage-deflate: server_max_window_bits {} is not 0 or 8..15",
                              options.server_max_window_bits));
        }
        if (!client_window_ok(options.client_max_window_bits)) {
            return bad(format("permessage-deflate: client_max_window_bits {} is not 0 or 9..15 "
                              "(a 256-byte deflate window is not supported)",
                              options.client_max_window_bits));
        }

        auto bound_ok = [](int v) { return v == 0 || (v >= 8 && v <= 15); };
        if (!bound_ok(constraints.min_server_window_bits) ||
            !bound_ok(constraints.max_server_window_bits) ||
            !bound_ok(constraints.min_client_window_bits) ||
            !bound_ok(constraints.max_client_window_bits)) {
            return bad(string("permessage-deflate: a window bound is outside 0 or 8..15"));
        }

        if (constraints.min_server_window_bits != 0 &&
            constraints.max_server_window_bits != 0 &&
            constraints.min_server_window_bits > constraints.max_server_window_bits) {
            return bad(string("permessage-deflate: min_server_window_bits is greater than "
                              "max_server_window_bits"));
        }
        if (constraints.min_client_window_bits != 0 &&
            constraints.max_client_window_bits != 0 &&
            constraints.min_client_window_bits > constraints.max_client_window_bits) {
            return bad(string("permessage-deflate: min_client_window_bits is greater than "
                              "max_client_window_bits"));
        }
        if (constraints.require_server_no_context_takeover &&
            constraints.forbid_server_no_context_takeover) {
            return bad(string("permessage-deflate: require_server_no_context_takeover and "
                              "forbid_server_no_context_takeover contradict each other"));
        }
        // RFC 7692 7.1.2.1: accepting an offer that carries
        // server_max_window_bits REQUIRES echoing the parameter, so forbidding
        // the echo can never be satisfied. Say so at start() instead of at the
        // handshake.
        if (constraints.forbid_server_max_window_bits &&
            deflate_offer_has_server_max_window_bits(options)) {
            return bad(string("permessage-deflate: forbid_server_max_window_bits contradicts "
                              "an offer that carries server_max_window_bits"));
        }
        return VoidResult{};
    }

    inline string build_deflate_response(const DeflateNegotiated& params) {
        if (!params.enabled) return string{};

        string_builder b;
        sb_append(b, "permessage-deflate");
        // RFC 7692: omitting a window-bits parameter means 15 (the default), so
        // only a non-default value needs to be written.
        if (params.server_window_bits != 15) {
            sb_append(b, "; server_max_window_bits=");
            sb_append(b, to_view(format("{}", params.server_window_bits)));
        }
        if (params.client_window_bits != 15) {
            sb_append(b, "; client_max_window_bits=");
            sb_append(b, to_view(format("{}", params.client_window_bits)));
        }
        if (params.server_no_context_takeover) sb_append(b, "; server_no_context_takeover");
        if (params.client_no_context_takeover) sb_append(b, "; client_no_context_takeover");
        return sb_release(b);
    }

    // -----------------------------------------------------------------------
    // Compressor
    // -----------------------------------------------------------------------

    struct DeflateCompressor::Impl {
        z_stream strm{};
        DeflateNegotiated params;
        bool initialised{false};
        bool in_message{false};

        explicit Impl(const DeflateNegotiated& p) : params(p) {
            // RAW deflate (negative window bits): RFC 7692 forbids the zlib or
            // gzip wrapper on each message. Compress with the effective window:
            // never wider than the negotiated one, and never wider than the
            // value this client promised in the offer.
            const int bits = params.client_window_bits_used < params.client_window_bits
                                 ? params.client_window_bits_used
                                 : params.client_window_bits;
            if (deflateInit2(&strm, Z_DEFAULT_COMPRESSION, Z_DEFLATED,
                             -bits, 8,
                             Z_DEFAULT_STRATEGY) == Z_OK) {
                initialised = true;
            }
        }
        ~Impl() {
            if (initialised) deflateEnd(&strm);
        }
        void reset() {
            if (initialised) deflateReset(&strm);
        }
    };

    inline DeflateCompressor::DeflateCompressor(const DeflateNegotiated& params)
        : impl_(std::make_unique<Impl>(params)) {}

    inline DeflateCompressor::~DeflateCompressor() = default;

    inline VoidResult DeflateCompressor::begin_message() {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("a permessage-deflate message is already open")};
        }
        // Context takeover keeps the stream between messages; no_context_takeover
        // resets it before each message (RFC 7692 7.1.1). Resetting at begin
        // rather than end means a failed message cannot contaminate the next one.
        if (impl_->params.client_no_context_takeover) impl_->reset();
        impl_->in_message = true;
        return VoidResult{};
    }

    inline Result<std::vector<uint8_t>> DeflateCompressor::compress_chunk(
        const uint8_t* data, size_t size) {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (!impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("no permessage-deflate message is open")};
        }

        std::vector<uint8_t> out;
        if (size == 0) return out;

        size_t offset = 0;
        while (offset < size) {
            // zlib's avail_in is uInt; feed a bounded slice for huge inputs.
            const size_t take = (std::min)(size - offset,
                                           static_cast<size_t>(0x40000000));
            impl_->strm.next_in = const_cast<Bytef*>(data + offset);
            impl_->strm.avail_in = static_cast<uInt>(take);

            for (;;) {
                uint8_t buf[32 * 1024];
                impl_->strm.next_out = buf;
                impl_->strm.avail_out = static_cast<uInt>(sizeof buf);
                const uInt before_in = impl_->strm.avail_in;
                const int rc = deflate(&impl_->strm, Z_NO_FLUSH);
                const size_t produced = sizeof buf - impl_->strm.avail_out;
                if (produced) out.insert(out.end(), buf, buf + produced);

                if (rc != Z_OK && rc != Z_BUF_ERROR) {
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionFailed, ErrorPhase::Send,
                                 string("permessage-deflate compression failed")};
                }
                // Stop once all input is consumed and the output buffer was not
                // filled. A full buffer means zlib has more pending output.
                if (impl_->strm.avail_in == 0 && impl_->strm.avail_out != 0) break;
                // Defensive: no progress with input still pending is a broken
                // stream state, not something to spin on.
                if (produced == 0 && impl_->strm.avail_in == before_in &&
                    impl_->strm.avail_in != 0) {
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionFailed, ErrorPhase::Send,
                                 string("permessage-deflate compression made no progress")};
                }
            }
            offset += take;
        }
        return out;
    }

    inline Result<std::vector<uint8_t>> DeflateCompressor::end_message() {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (!impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("no permessage-deflate message is open")};
        }

        std::vector<uint8_t> out;
        impl_->strm.next_in = nullptr;
        impl_->strm.avail_in = 0;
        for (;;) {
            uint8_t buf[16 * 1024];
            impl_->strm.next_out = buf;
            impl_->strm.avail_out = static_cast<uInt>(sizeof buf);
            const int rc = deflate(&impl_->strm, Z_SYNC_FLUSH);
            const size_t produced = sizeof buf - impl_->strm.avail_out;
            if (produced) out.insert(out.end(), buf, buf + produced);

            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                impl_->in_message = false;
                return Error{ErrorCode::WsCompressionFailed, ErrorPhase::Send,
                             string("permessage-deflate flush failed")};
            }
            // Z_SYNC_FLUSH is complete once the output buffer was not filled.
            if (impl_->strm.avail_out != 0) break;
        }
        impl_->in_message = false;

        // RFC 7692 7.2.1: the sender removes the trailing 0x00 0x00 0xFF 0xFF;
        // the receiver appends it back before inflating.
        if (out.size() >= 4 && out[out.size() - 4] == 0x00 && out[out.size() - 3] == 0x00 &&
            out[out.size() - 2] == 0xFF && out[out.size() - 1] == 0xFF) {
            out.resize(out.size() - 4);
        }
        return out;
    }

    inline bool DeflateCompressor::message_open() const noexcept {
        return impl_->in_message;
    }

    inline std::vector<uint8_t> DeflateCompressor::compress(const std::vector<uint8_t>& input) {
        // Legacy convenience entry point: it has no error channel, so a
        // compression failure returns the input unchanged. New code must use
        // begin_message/compress_chunk/end_message and check the Result.
        if (!impl_->initialised) return input;
        if (impl_->in_message) return input;
        if (!begin_message()) return input;
        auto chunk = compress_chunk(input.data(), input.size());
        if (!chunk) return input;
        auto tail = end_message();
        if (!tail) return input;
        std::vector<uint8_t> out = std::move(chunk.value());
        const auto& t = tail.value();
        out.insert(out.end(), t.begin(), t.end());
        return out;
    }

    // -----------------------------------------------------------------------
    // Decompressor
    // -----------------------------------------------------------------------

    struct DeflateDecompressor::Impl {
        z_stream strm{};
        DeflateNegotiated params;
        bool initialised{false};
        bool in_message{false};

        explicit Impl(const DeflateNegotiated& p) : params(p) {
            if (inflateInit2(&strm, -params.server_window_bits) == Z_OK) {
                initialised = true;
            }
        }
        ~Impl() {
            if (initialised) inflateEnd(&strm);
        }
        void reset() {
            if (initialised) inflateReset(&strm);
        }
    };

    inline DeflateDecompressor::DeflateDecompressor(const DeflateNegotiated& params)
        : impl_(std::make_unique<Impl>(params)) {}

    inline DeflateDecompressor::~DeflateDecompressor() = default;

    inline Result<std::vector<uint8_t>> DeflateDecompressor::decompress(
        const std::vector<uint8_t>& input, size_t max_output_bytes) {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::Receive,
                         string("permessage-deflate is not available in this build")};
        }

        if (impl_->params.server_no_context_takeover) impl_->reset();

        // The sender strips the 0x00 0x00 0xFF 0xFF tail; restore it, because
        // that is what lets zlib finish the block.
        std::vector<uint8_t> data = input;
        if (data.size() >= 4 && data[data.size() - 4] == 0x00 &&
            data[data.size() - 3] == 0x00 && data[data.size() - 2] == 0xFF &&
            data[data.size() - 1] == 0xFF) {
            data.resize(data.size() - 4);
        }
        data.push_back(0x00);
        data.push_back(0x00);
        data.push_back(0xFF);
        data.push_back(0xFF);

        // Start small and grow. The buffer never exceeds max_output_bytes, so a
        // 1000:1 expansion is refused while it is still small instead of after
        // the whole message has been materialised.
        const size_t cap = (max_output_bytes == 0) ? 0 : max_output_bytes;
        size_t initial = input.size() * 4;
        if (initial < 1024) initial = 1024;
        if (cap != 0 && initial > cap) initial = cap;
        std::vector<uint8_t> out(initial);

        impl_->strm.next_in = data.data();
        impl_->strm.avail_in = static_cast<uInt>(data.size());

        size_t written = 0;
        for (;;) {
            if (written == out.size()) {
                if (cap != 0 && out.size() == cap) {
                    // Exactly at the cap with a full buffer: one spare byte lets
                    // a message that ends exactly at the cap finish, while a
                    // byte produced into it proves the overflow (checked below).
                    out.resize(cap + 1);
                } else if (cap != 0 && out.size() > cap) {
                    return Error{ErrorCode::WsCompressionResourceExceeded,
                                 ErrorPhase::Compression,
                                 string("decompressed message exceeded the output limit")};
                } else {
                    size_t next = out.size() * 2;
                    if (next == 0) next = 1024;
                    if (cap != 0 && next > cap) next = cap;
                    out.resize(next);
                }
            }
            impl_->strm.next_out = out.data() + written;
            impl_->strm.avail_out = static_cast<uInt>(out.size() - written);
            const size_t before = written;

            const int rc = inflate(&impl_->strm, Z_SYNC_FLUSH);
            written = out.size() - impl_->strm.avail_out;

            // The probe byte was produced: the message really is over the cap.
            if (cap != 0 && written > cap) {
                return Error{ErrorCode::WsCompressionResourceExceeded,
                             ErrorPhase::Compression,
                             string("decompressed message exceeded the output limit")};
            }

            if (rc == Z_STREAM_END) break;
            // permessage-deflate never ends the stream: a message ends when the
            // input is consumed and inflate produced nothing more.
            if (impl_->strm.avail_in == 0) {
                if (rc == Z_BUF_ERROR || written == before) break;
            }
            if (rc == Z_OK || rc == Z_BUF_ERROR) continue;
            return Error{ErrorCode::WsCompressionMalformedData, ErrorPhase::Receive,
                         string("permessage-deflate payload could not be decoded")};
        }

        out.resize(written);
        return out;
    }

    inline VoidResult DeflateDecompressor::decompress_streaming(
        const std::vector<uint8_t>& input, size_t max_output_bytes,
        const ChunkSink& on_chunk) {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::Receive,
                         string("permessage-deflate is not available in this build")};
        }

        if (impl_->params.server_no_context_takeover) impl_->reset();

        // The sender strips the 0x00 0x00 0xFF 0xFF tail; restore it, because
        // that is what lets zlib finish the block.
        std::vector<uint8_t> data = input;
        if (data.size() >= 4 && data[data.size() - 4] == 0x00 &&
            data[data.size() - 3] == 0x00 && data[data.size() - 2] == 0xFF &&
            data[data.size() - 1] == 0xFF) {
            data.resize(data.size() - 4);
        }
        data.push_back(0x00);
        data.push_back(0x00);
        data.push_back(0xFF);
        data.push_back(0xFF);

        const size_t cap = (max_output_bytes == 0) ? 0 : max_output_bytes;
        size_t initial = input.size() * 4;
        if (initial < 1024) initial = 1024;
        if (cap != 0 && initial > cap) initial = cap;
        std::vector<uint8_t> out(initial);

        impl_->strm.next_in = data.data();
        impl_->strm.avail_in = static_cast<uInt>(data.size());

        size_t written = 0;
        for (;;) {
            if (written == out.size()) {
                if (cap != 0 && out.size() == cap) {
                    // Exactly at the cap: one spare byte distinguishes "ends at
                    // the cap" from "overflows it".
                    out.resize(cap + 1);
                } else if (cap != 0 && out.size() > cap) {
                    return Error{ErrorCode::WsCompressionResourceExceeded,
                                 ErrorPhase::Compression,
                                 string("decompressed message exceeded the output limit")};
                } else {
                    size_t next = out.size() * 2;
                    if (next == 0) next = 1024;
                    if (cap != 0 && next > cap) next = cap;
                    out.resize(next);
                }
            }
            impl_->strm.next_out = out.data() + written;
            impl_->strm.avail_out = static_cast<uInt>(out.size() - written);
            const size_t before = written;

            const int rc = inflate(&impl_->strm, Z_SYNC_FLUSH);
            written = out.size() - impl_->strm.avail_out;

            // The probe byte was produced: the message really is over the cap,
            // and the sink must not see it.
            if (cap != 0 && written > cap) {
                return Error{ErrorCode::WsCompressionResourceExceeded,
                             ErrorPhase::Compression,
                             string("decompressed message exceeded the output limit")};
            }

            // Hand the newly-produced bytes to the caller's sink.
            if (written > before) {
                if (!on_chunk(out.data() + before, written - before)) {
                    return Error{ErrorCode::WsCompressionResourceExceeded,
                                 ErrorPhase::Compression,
                                 string("decompressed message exceeded the output limit")};
                }
            }

            if (rc == Z_STREAM_END) break;
            if (impl_->strm.avail_in == 0) {
                if (rc == Z_BUF_ERROR || written == before) break;
            }
            if (rc == Z_OK || rc == Z_BUF_ERROR) continue;
            return Error{ErrorCode::WsCompressionMalformedData, ErrorPhase::Receive,
                         string("permessage-deflate payload could not be decoded")};
        }

        return VoidResult{};
    }

    inline VoidResult DeflateDecompressor::begin_message() {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("a permessage-deflate receive message is already open")};
        }
        if (impl_->params.server_no_context_takeover) impl_->reset();
        impl_->in_message = true;
        return VoidResult{};
    }

    inline Result<std::vector<uint8_t>> DeflateDecompressor::decompress_chunk(
        const uint8_t* data, size_t size, size_t max_output_bytes) {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (!impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("no permessage-deflate receive message is open")};
        }

        std::vector<uint8_t> out;
        if (size == 0) return out;

        size_t offset = 0;
        while (offset < size) {
            const size_t take = (std::min)(size - offset,
                                           static_cast<size_t>(0x40000000));
            impl_->strm.next_in = const_cast<Bytef*>(data + offset);
            impl_->strm.avail_in = static_cast<uInt>(take);

            for (;;) {
                uint8_t buf[32 * 1024];
                impl_->strm.next_out = buf;
                impl_->strm.avail_out = static_cast<uInt>(sizeof buf);
                const uInt before_in = impl_->strm.avail_in;
                const int rc = inflate(&impl_->strm, Z_SYNC_FLUSH);
                const size_t produced = sizeof buf - impl_->strm.avail_out;
                if (produced) {
                    if (max_output_bytes != 0 &&
                        out.size() + produced > max_output_bytes) {
                        impl_->in_message = false;
                        return Error{ErrorCode::WsCompressionResourceExceeded,
                                     ErrorPhase::Compression,
                                     string("decompressed message exceeded the output limit")};
                    }
                    out.insert(out.end(), buf, buf + produced);
                }

                if (rc == Z_STREAM_END) {
                    // RFC 7692 messages use Z_SYNC_FLUSH and never terminate the
                    // DEFLATE stream; a real end marker mid-message is malformed.
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionMalformedData,
                                 ErrorPhase::Receive,
                                 string("unexpected end of permessage-deflate stream")};
                }
                if (rc != Z_OK && rc != Z_BUF_ERROR) {
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionMalformedData,
                                 ErrorPhase::Receive,
                                 string("permessage-deflate payload could not be decoded")};
                }
                if (impl_->strm.avail_in == 0 &&
                    (impl_->strm.avail_out != 0 || produced == 0)) {
                    break;
                }
                if (produced == 0 && impl_->strm.avail_in == before_in &&
                    impl_->strm.avail_in != 0) {
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionMalformedData,
                                 ErrorPhase::Receive,
                                 string("permessage-deflate inflate made no progress")};
                }
            }
            offset += take;
        }
        return out;
    }

    inline Result<std::vector<uint8_t>> DeflateDecompressor::end_message(
        size_t max_output_bytes) {
        if (!impl_->initialised) {
            return Error{ErrorCode::WsCompressionNotCompiled, ErrorPhase::TargetProtocol,
                         string("permessage-deflate is not available in this build")};
        }
        if (!impl_->in_message) {
            return Error{ErrorCode::WsInvalidState, ErrorPhase::TargetProtocol,
                         string("no permessage-deflate receive message is open")};
        }

        const uint8_t tail[4] = {0x00, 0x00, 0xFF, 0xFF};
        impl_->strm.next_in = const_cast<Bytef*>(tail);
        impl_->strm.avail_in = 4;

        std::vector<uint8_t> out;
        for (;;) {
            uint8_t buf[16 * 1024];
            impl_->strm.next_out = buf;
            impl_->strm.avail_out = static_cast<uInt>(sizeof buf);
            const uInt before_in = impl_->strm.avail_in;
            const int rc = inflate(&impl_->strm, Z_SYNC_FLUSH);
            const size_t produced = sizeof buf - impl_->strm.avail_out;
            if (produced) {
                if (max_output_bytes != 0 &&
                    out.size() + produced > max_output_bytes) {
                    impl_->in_message = false;
                    return Error{ErrorCode::WsCompressionResourceExceeded,
                                 ErrorPhase::Compression,
                                 string("decompressed message exceeded the output limit")};
                }
                out.insert(out.end(), buf, buf + produced);
            }

            if (rc == Z_STREAM_END) break;
            if (rc != Z_OK && rc != Z_BUF_ERROR) {
                impl_->in_message = false;
                return Error{ErrorCode::WsCompressionMalformedData,
                             ErrorPhase::Receive,
                             string("permessage-deflate payload could not be decoded")};
            }
            if (impl_->strm.avail_in == 0 && impl_->strm.avail_out != 0) break;
            if (produced == 0 && impl_->strm.avail_in == before_in &&
                impl_->strm.avail_in != 0) {
                impl_->in_message = false;
                return Error{ErrorCode::WsCompressionMalformedData,
                             ErrorPhase::Receive,
                             string("permessage-deflate flush made no progress")};
            }
        }

        impl_->in_message = false;
        return out;
    }

    inline bool DeflateDecompressor::message_open() const noexcept {
        return impl_->in_message;
    }

} // namespace megohttp

#endif // MEGOHTTP_WEBSOCKET_DEFLATE_IMPL_HPP
