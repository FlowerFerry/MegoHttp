#ifndef MEGOHTTP_WEBSOCKET_DEFLATE_HPP
#define MEGOHTTP_WEBSOCKET_DEFLATE_HPP

#include <megohttp/config.hpp>
#include <megohttp/error.hpp>
#include <megohttp/headers.hpp>


#include <cstdint>
#include <functional>
#include <memory>
#include <optional>
#include <string>
#include <vector>

// zlib is needed for permessage-deflate. The MEGOHTTP_HAS_WEBSOCKET_DEFLATE
// macro is true only when the feature is enabled AND zlib is available. The
// session-level check at websocket_session_impl.hpp refuses enable_deflate at
// runtime when this macro is false, turning a link error into a hard error.
#if MEGOHTTP_HAS_WEBSOCKET_DEFLATE
#   include <zlib.h>
#endif

namespace megohttp {

// permessage-deflate configuration (RFC 7692)
//
// The two window parameters are NOT symmetric (RFC 7692 7.1.2.1 vs 7.1.2.2):
//   server_max_window_bits  limits the RECEIVE direction. When it is offered
//                           (8..14) the server can only accept the offer by
//                           returning the parameter with the same or a smaller
//                           value; a response that omits it claims the 15-bit
//                           default and fails the handshake.
//   client_max_window_bits  is a HINT about the SEND direction. The server may
//                           answer with a larger legal value or omit it; this
//                           client still compresses with the offered value, so
//                           the window actually used is the smaller of the two.
// 15 expresses "omit the parameter" (the RFC default); 0 means "never offer
// this parameter at all". See deflate_offer_has_*_window_bits(), which is the
// single definition of that rule for both the offer builder and the validator.
struct DeflateOptions {
    bool enabled = false;
    int server_max_window_bits = 15;  // 8-15
    int client_max_window_bits = 15;  // 8-15
    bool server_no_context_takeover = false;
    bool client_no_context_takeover = false;
};

// Whether the offer built from `options` carries each window-bits parameter.
// RFC 7692: absence of a window-bits parameter means 15, so 15 is expressed by
// omitting it; 8..14 is expressed with that value; 0 means "never offer this
// parameter", which is how a caller refuses to let the peer shrink that
// direction's window. One definition, used by both the offer builder and the
// response validator, so they can never disagree about what was asked for.
inline bool deflate_offer_has_server_max_window_bits(const DeflateOptions& o) noexcept {
    return o.server_max_window_bits > 0 && o.server_max_window_bits < 15;
}

inline bool deflate_offer_has_client_max_window_bits(const DeflateOptions& o) noexcept {
    return o.client_max_window_bits > 0 && o.client_max_window_bits < 15;
}

// Negotiated parameters after handshake. The send direction carries TWO
// values: the negotiated one (what the server answered) and the effective one
// (what this client will use), because RFC 7692 7.1.2.2 lets the answer be
// larger than the hint in the offer while the client still promised not to
// exceed the hint. Constraints are checked against the negotiated value.
//
// This is a PUBLIC AGGREGATE: callers may brace-initialise it positionally, so
// a new member is APPENDED at the end and never inserted in the middle. An
// inserted field shifts every value after it -- a bool landing in a window
// field is 1, which silently kills the compressor.
struct DeflateNegotiated {
    bool enabled = false;
    int server_window_bits = 15;  // receive direction, as agreed
    int client_window_bits = 15;  // send direction, as AGREED by the server
                                  // (15 when the answer omits the parameter)
    bool server_no_context_takeover = false;
    bool client_no_context_takeover = false;
    // Window this client actually compresses with: min(client_window_bits, the
    // value hinted in the offer). Never larger than client_window_bits.
    int client_window_bits_used = 15;
};

// Caller-side acceptance policy for ONE negotiation result (task book 6.6 and
// 12.1A, RFC 7692 section 7.1). Three layers, weakest to strongest:
//
//   preference        DeflateOptions above. What the client ASKS for in the
//                     offer. The server may legally answer differently and
//                     that is not an error.
//   acceptable range  the *_window_bits bounds here. The numeric result the
//                     application is willing to run with. Outside the bounds
//                     -> handshake fails with WsCompressionNegotiationFailed.
//   hard constraint   the require_/forbid_ flags here. Structural facts about
//                     the accepted configuration. A violation also fails the
//                     handshake, and the message names the constraint.
//
// Direction naming follows RFC 7692: client_* is the client's SEND direction
// (we compress), server_* is the client's RECEIVE direction (we decompress).
// The receive direction is the one that costs this client memory for a peer
// that may pick any legal window, so it is the one worth constraining.
//
// A bound of 0 means "no bound on that side"; any non-zero bound must be
// 8..15. Bounds apply to the AGREED values, including the RFC default of 15
// when the server omits the parameter: max_server_window_bits = 12 therefore
// rejects a response that says nothing, because silence means 15. For the send
// direction the agreed value is the server's answer (client_window_bits), not
// the smaller window the client compresses with (client_window_bits_used).
struct DeflateConstraints {
    int min_server_window_bits = 0;   // receive direction, inclusive
    int max_server_window_bits = 0;
    int min_client_window_bits = 0;   // send direction, inclusive
    int max_client_window_bits = 0;

    // Receiving with context takeover keeps the LZ77 window alive across
    // messages; refusing it bounds the per-connection decompression memory.
    bool require_server_no_context_takeover = false;
    // The opposite policy, kept separate so "I do not care" (both false) is
    // distinguishable from "must be absent" (forbid).
    bool forbid_server_no_context_takeover = false;

    // Reject the result if the server put these parameters in the response at
    // all, even with a legal value, so an application that needs a stable
    // window may prefer to refuse the negotiation. The two flags are NOT
    // symmetric, because the server's freedom differs:
    //
    //   server_max_window_bits  RFC 7692 7.1.2.1 lets a server return it even
    //                           when the offer did not carry it, so this flag
    //                           is a real defence against an unasked choice.
    //   client_max_window_bits  7.1.2.2 forbids the server from returning it
    //                           unless the offer included it, and the parser
    //                           already fails that case. The flag therefore
    //                           only bites when the offer did ask (as a hint),
    //                           where it refuses the echo.
    bool forbid_server_max_window_bits = false;
    bool forbid_client_max_window_bits = false;
};

// Outcome of parsing one server response (task book 12.1A: the three cases
// must stay distinguishable).
//
//   NotPresent  the server did not return the extension -> continue
//               UNCOMPRESSED. This is legal and is NOT a failure.
//   Accepted    the server accepted it with parameters that pass RFC 7692.
//               Caller constraints are checked separately.
//   Malformed   the response breaks RFC 7692 -> the handshake must fail with
//               WsCompressionNegotiationFailed, not "extension declined".
struct DeflateResponse {
    enum class Status { NotPresent, Accepted, Malformed };

    Status status = Status::NotPresent;
    DeflateNegotiated agreed{};
    // Whether each window-bits parameter actually appeared. The agreed values
    // cannot express that: an explicit "server_max_window_bits=15" and an
    // omitted parameter both mean 15, but only the first is inspectable.
    bool server_max_window_bits_present = false;
    bool client_max_window_bits_present = false;
    // Why the response was Malformed; empty otherwise.
    string error{};
};

// Everything below needs zlib, so it exists only when the feature is compiled
// in. The two POD structs above stay unconditional: WebSocketOptions holds a
// DeflateOptions by value and must remain a complete type even in a build that
// disabled the feature (a preprocessor-gated member would break every user that
// names the struct). MEGOHTTP_HAS_WEBSOCKET_DEFLATE == 0 means "not compiled",
// and websocket_session_impl.hpp rejects enable_deflate at start() with
// WsCompressionNotCompiled, so nothing can reach these symbols.
#if MEGOHTTP_HAS_WEBSOCKET_DEFLATE

// Parse Sec-WebSocket-Extensions header for permessage-deflate offers
// Returns nullopt if not offered or malformed
std::optional<DeflateOptions> parse_deflate_offer(const Headers& headers);

// Parse and RFC-7692-validate a server's response against the offer this
// client sent. This is the strict opposite-number of parse_deflate_offer: the
// offer parser is deliberately lenient (a peer may send anything, the server
// decides), while a client MUST fail the connection on a response that is not
// something it asked for and can honour (RFC 7692 section 7.1):
//
//   - an extension parameter not defined for a response
//   - an extension parameter with an invalid value (range, leading zero,
//     a value on a parameter that takes none, a missing value on one that
//     requires it)
//   - the same parameter twice, or the extension entry twice
//   - client_max_window_bits when the offer did not include it (a larger value
//     than the offered hint IS legal; the offer value is a hint, see below)
//
// `offer` is the same DeflateOptions used to build the offer; the function
// derives which parameters were offered exactly as the offer builder does.
//
// RFC 6455 section 11.3.2 allows a REQUEST to repeat this field (the lines form
// one list) but forbids a RESPONSE from carrying it more than once, so a second
// response line is Malformed even when both entries were offered. Two
// consequences of RFC 7692 follow:
//   - an offer that carried server_max_window_bits must be echoed (same or
//     smaller value); omission is Malformed, not a smaller default;
//   - a client_max_window_bits answer larger than the offer is LEGAL (the offer
//     value is a hint). client_window_bits keeps the negotiated value and
//     client_window_bits_used reports the smaller window the compressor uses.
DeflateResponse parse_deflate_response(const Headers& headers,
                                       const DeflateOptions& offer);

// Check an accepted negotiation result against the caller's policy.
// Returns Error{WsCompressionNegotiationFailed} naming the violated bound or
// constraint; a NotPresent response passes (nothing was agreed).
VoidResult validate_deflate_constraints(const DeflateResponse& response,
                                        const DeflateConstraints& constraints);

// Reject a self-contradictory local configuration before anything goes on the
// wire (task book 12.1A: an unsupported local window configuration must be
// refused before the handshake, not discovered after a reply arrives).
// Returns Error{WsCompressionUnsupportedLocalConfig}.
VoidResult validate_deflate_local_config(const DeflateOptions& options,
                                         const DeflateConstraints& constraints);

// Build Sec-WebSocket-Extensions response header from negotiated parameters
string build_deflate_response(const DeflateNegotiated& params);

// Compress a WebSocket message payload using permessage-deflate
// - Appends 0x00 0x00 0xFF 0xFF tail (RFC 7692 §7.2.1)
// - Uses Z_SYNC_FLUSH
// - Returns compressed bytes
class DeflateCompressor {
public:
    DeflateCompressor(const DeflateNegotiated& params);
    ~DeflateCompressor();

    // Compress one message
    // If no_context_takeover is true, resets state after each message
    std::vector<uint8_t> compress(const std::vector<uint8_t>& input);

    // Incremental form for ONE RFC 7692 message (task book 6.6 / 12.1A).
    //
    //   begin_message()
    //   compress_chunk(data, size)  0..n times
    //   end_message()
    //
    // compress_chunk() returns whatever zlib has produced so far, which may
    // be empty; end_message() flushes with Z_SYNC_FLUSH and removes the
    // trailing 0x00 0x00 0xFF 0xFF. The caller sends the returned bytes as
    // one or more WebSocket frames; frame boundaries inside a compressed
    // message are not significant to the receiver.
    //
    // These calls are not thread-safe on their own: WebSocketSession
    // serializes them with its send mutex. begin_message() must be paired
    // with end_message(); an aborted message leaves the zlib context in an
    // undefined position and requires closing the connection.
    VoidResult begin_message();
    Result<std::vector<uint8_t>> compress_chunk(const uint8_t* data, size_t size);
    Result<std::vector<uint8_t>> end_message();
    bool message_open() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

// Decompress a WebSocket message payload using permessage-deflate
// - Strips 0x00 0x00 0xFF 0xFF tail before decompression
// - Uses Z_SYNC_FLUSH
// - Returns decompressed bytes
//
// `max_output_bytes` is enforced INCREMENTALLY, inside the inflate loop: the
// output buffer grows only up to that cap and the call fails with
// WsCompressionResourceExceeded as soon as the cap would be passed. Passing 0
// disables the cap, which no caller inside this library does -- a compressed
// message is attacker-controlled input and an unbounded inflate is a
// decompression bomb (task book 12.1A).
class DeflateDecompressor {
public:
    DeflateDecompressor(const DeflateNegotiated& params);
    ~DeflateDecompressor();

    // Decompress one message
    // If no_context_takeover is true, resets state after each message
    Result<std::vector<uint8_t>> decompress(const std::vector<uint8_t>& input,
                                            size_t max_output_bytes);

    // Decompress one message, handing each output chunk to `on_chunk` as it is
    // produced instead of returning one buffer. This is what lets the caller
    // validate UTF-8, enforce limits and deliver incrementally while the
    // payload is still being inflated (task book 12.1A).
    //
    // `on_chunk` returns false to abort: the message is then reported as
    // WsCompressionResourceExceeded if the cap was hit, otherwise the caller's
    // own error is expected to have been recorded. A complete message produces
    // no trailing empty chunk.
    using ChunkSink = std::function<bool(const uint8_t* data, size_t size)>;
    VoidResult decompress_streaming(const std::vector<uint8_t>& input,
                                    size_t max_output_bytes,
                                    const ChunkSink& on_chunk);

    // Incremental receive form (task book 6.6 / 12.1A). begin_message(),
    // decompress_chunk() 0..n times, end_message(). The caller feeds the
    // compressed bytes of each frame as they arrive; end_message() appends the
    // RFC 7692 0x00 0x00 0xFF 0xFF tail and returns the final output.
    //
    // max_output_bytes is a cap for THIS call, not the whole message; the
    // caller passes the remaining message budget. A cap breach is reported as
    // WsCompressionResourceExceeded before the output is materialised.
    VoidResult begin_message();
    Result<std::vector<uint8_t>> decompress_chunk(const uint8_t* data, size_t size,
                                                  size_t max_output_bytes);
    Result<std::vector<uint8_t>> end_message(size_t max_output_bytes);
    bool message_open() const noexcept;

private:
    struct Impl;
    std::unique_ptr<Impl> impl_;
};

#endif // MEGOHTTP_HAS_WEBSOCKET_DEFLATE

} // namespace megohttp

// The implementation is compiled only when MEGOHTTP_HAS_WEBSOCKET_DEFLATE holds
// (feature enabled AND zlib available). A build with ENABLE_WEBSOCKET_DEFLATE=OFF
// must not compile the DEFLATE code at all (task book 3.21: an explicitly
// disabled feature must not keep its dependency), even when zlib is present for
// HTTP gzip.
#if MEGOHTTP_HAS_WEBSOCKET_DEFLATE
#include <megohttp/websocket_deflate_impl.hpp>
#endif

#endif // MEGOHTTP_WEBSOCKET_DEFLATE_HPP
