# MegoHttp

A header-only C++17 HTTP/1.1 client library (namespace `megohttp`), with an
additional coroutine interface under C++20. The network backend is libuv **or**
standalone Asio; TLS is built with OpenSSL, mbedTLS, or disabled entirely.

> Status: the feature set below is implemented and exercised by the test
> matrix, the examples and the CI sanitizer jobs. Known gaps are listed under
> [Known limitations](#known-limitations); the main ones are thread-sanitizer
> coverage, runtime coverage of the proxy/DoT/DoH suites outside Windows, and
> device testing.

## Features

- HTTP/1.1: strict parsing, chunked transfer, trailers (read and controlled
  send), 1xx, `Expect: 100-continue`, connection-close-delimited bodies.
- Request trailers: a chunked upload can send static fields or EOF-computed
  fields in the terminating chunk (`set_trailers` / `set_trailer_source`); the
  `Trailer` declaration is generated and validated for you.
- Streaming upload/download: `BodySource` / `BodySink` with backpressure
  (`BodySinkFlow`); `set_head_callback` delivers the response head before the
  body is read. `FileSource` reads the file on a worker thread and `BodySource`
  only pops from a bounded queue, so file I/O never runs on the event loop.
- Connection pool (Keep-Alive), redirects, automatic retries, HTTP forward
  proxy / CONNECT / HTTPS proxy / SOCKS5.
- Timeouts: DNS / unified connection stage / send / receive / total.
  `send_timeout` and `recv_timeout` are **idle** timeouts (re-armed after every
  successful write/read); a user pause on the receive side stops the clock;
  waiting for `100-continue` counts as send idle time.
- Cookies (with a PSL check against public suffixes), gzip / Brotli content
  coding (automatic response decompression plus opt-in request-body
  compression), multipart request encoding and streaming response parsing.
  Multipart responses discard preamble/epilogue per RFC 2046 by default; override
  `MultipartSink::on_preamble_data` / `on_epilogue_data` to opt in, and
  `multipart_part_content_range()` parses a part's `Content-Range`.
- TLS: composable `TlsStream` (wraps any `AsyncByteStream`, which is what makes
  two-layer TLS for an HTTPS proxy possible); `TlsConfig::cert_file/key_file`
  provide mTLS client certificates. HTTP-facing TLS (HTTPS, HTTPS proxy, DoH,
  WSS) advertises ALPN `http/1.1` only — never h2/h3 — while DoT keeps its own
  protocol configuration and sends no HTTP ALPN.
- Encrypted DNS: DoT (RFC 7858) and DoH (RFC 8484) with positive/negative TTL
  caching; both can go through an HTTP, HTTPS or SOCKS5 proxy, where
  `proxy_bootstrap_ip` / `use_system_bootstrap` resolve the proxy name and the
  proxy TLS identity stays separate from the DNS endpoint identity.
- Long-lived sessions: SSE (reconnect, `Last-Event-ID`, `SseFlow`
  backpressure/pause-resume) and WebSocket (RFC 6455 + permessage-deflate +
  optional auto-reconnect + `send_begin/send_data/send_end` incremental send,
  `set_incremental_message_callbacks` incremental receive,
  `pause_receive/resume_receive` frame-level backpressure).
- Four call styles share one state machine: callback, future, synchronous,
  C++20 coroutine.

Explicitly not supported: HTTP/2, HTTP/3, DoQ, PAC/NTLM/Kerberos, on-disk
Cookie persistence, automatic resend of WebSocket messages.

## Requirements

| Dependency | Version | Required? |
|---|---|---|
| C++17 compiler | MSVC 2022 / GCC / Clang | required |
| libuv **or** standalone Asio | 1.53.0 / 1.38.0 | one of them |
| OpenSSL **or** mbedTLS | 1.1.1+ / 3.6.7 | one of them, or `MGHTTP_TLS_NONE` |
| fmt | 12.1.0 | required (the only formatting facility) |
| zlib | 1.3.1 | optional (gzip, permessage-deflate) |
| Brotli | 1.1.0 | optional |
| MemeString | 0.0.5 | optional (`MGHTTP_USE_MEMESTRING=ON` switches the text layer to MemeString; the default is `std::string`) |
| Catch2 | 3.7.1 | tests only |

The build looks for these trees under `deps/` in the source tree; that directory
is deliberately not tracked, so a fresh clone must fetch the pinned versions
listed above. Each dependency keeps its own licence. `CMakeLists.txt` carries
the per-dependency build commands in its comments.

## Licence

MegoHttp itself is distributed under the BSD 3-Clause licence; the full text is
in [`LICENSE`](LICENSE). The dependencies in the table above are not
vendored into the repository and each keeps its own licence — check the tree you
fetch for the exact terms.

## Build

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release
cmake --build build
```

The default configuration is: libuv backend, OpenSSL, `std::string` (MemeString
off), the uvw wrapper on (`MGHTTP_USE_UVW=ON`), gzip/Brotli/SSE/WebSocket/DoT/DoH
all enabled, and tests/examples built by default. `cmake --build` accepts `-j N`;
keep it modest on a shared machine.

Verification uses the complete backend × TLS × string matrix — 2 backends
(libuv / Asio) × 3 TLS modes (OpenSSL / mbedTLS / disabled) × 2 string modes
(std / MemeString) — plus two `no_uvw` dependency-trimming variants, fourteen
configurations in total. `tests/build_matrix.py` builds them and
`tests/run_matrix.py` runs them; each entry is just the usual CMake flags
(`-DMGHTTP_BACKEND_LIBUV=OFF -DMGHTTP_BACKEND_ASIO=ON`, `-DMGHTTP_TLS_*`,
`-DMGHTTP_USE_MEMESTRING=OFF`, `-DMGHTTP_USE_UVW=OFF`).

### Using it in your project

MegoHttp is header-only, but it is consumed as a CMake package: install the build
once, then point your project at that prefix.

```bash
cmake -S . -B build -DCMAKE_BUILD_TYPE=Release
cmake --build build
cmake --install build --prefix /path/to/megohttp
```

```cmake
find_package(MegoHttp CONFIG REQUIRED)
target_link_libraries(app PRIVATE MegoHttp::megohttp)
```

Configure your project with `-DCMAKE_PREFIX_PATH=/path/to/megohttp`. The package
recreates the dependency targets it was built with (OpenSSL or mbedTLS, fmt,
zlib), so those must be discoverable if they came from system packages. With
`MGHTTP_USE_MEMESTRING=ON` the runtime needs `libmeme_string.dll` on `PATH` or
next to the executable; the import library is installed, the DLL is not.
`tests/consumer/` is the executable form of this snippet.

### Tests

```bash
python tests/run_tests.py build
```

`run_tests.py` discovers `<build-dir>/tests/test_*.exe` and classifies each
binary by its own summary: Catch2 v3 prints
`All tests passed (N assertions in M test cases)`, and the multi-translation-unit
link test prints `[PASS]`. A run whose output matches none of those is reported
as `FAIL`.

When every case in a binary is skipped, Catch2 prints `test cases: N | N skipped`
and exits with code **4**, not 0. `run_tests.py` accepts only exit code 0, so such
a binary is reported as `FAIL`: that is the harness saying an optional fixture is
missing (for example Python's `websockets` package for `test_websocket_interop`),
not that the library failed. CTest reports the same exit code as `Skipped` because
`tests/CMakeLists.txt` sets `SKIP_RETURN_CODE 4` for those suites.

Two harness caveats:

- Binaries produced by the **Visual Studio generator** land in
  `<build-dir>/tests/Release/`, which `run_tests.py` does not scan. Use
  `tests/run_matrix.py` for those configurations, or run the binaries directly.
- Routine local runs use `run_tests.py` / `run_matrix.py`. CI runs the suites
  through `ctest` (including the skip mapping above); a full local ctest run hung
  once on the reference Windows host, which is why it is not the daily driver
  here.

### CI

`.github/workflows/ci.yml` covers the platform/backend/TLS/string axes. Job names
follow `platform toolchain | backend + tls + string | features | scope`, so the
enabled combination is readable without opening the file.

- **Runtime** (builds and runs the suite): Windows MSVC x64/x86 on Asio +
  TLS_NONE; Windows MSVC x64 on libuv + mbedTLS with every optional feature on
  (the Windows runner is the only place the process-spawning fixtures can run);
  Linux GCC/Clang x64/x86 on Asio + TLS_NONE (eight portable suites through a
  `ctest` filter); a Linux Asio + OpenSSL job running the TLS, mTLS, layered-TLS
  and proxy suites; a native `ubuntu-24.04-arm` job running the portable core on
  a real arm64 CPU; five Clang ASan+UBSan jobs, one per suite group
  (core / http / dns+content / multipart / client), each bounded by
  `ctest --timeout` so a hanging binary fails in minutes instead of holding a
  job for hours.
- **Build only**: Linux libuv + OpenSSL (also installs the package and builds
  `tests/consumer` against it), Linux Asio + mbedTLS, Linux libuv + OpenSSL +
  MemeString, macOS libuv + OpenSSL, a libuv + uvw build, a C++20 coroutines
  build that additionally runs `test_task`, and a 12-cell
  backend × TLS × string matrix.
- **Compile only**: Android arm64, iOS arm64 and Linux aarch64/armv7l
  cross-compile smoke targets.

The Linux/macOS build-only jobs do not run the suite because the Python
fixtures that serve proxies, DoT/DoH endpoints and two-layer TLS spawn
processes through Windows APIs; runtime coverage outside Windows is limited to
the portable-core and sanitizer jobs until those fixtures gain POSIX process
management.

The reference platform is **Windows + MSVC 2022 x64** (Ninja and the Visual
Studio generator; OpenSSL 1.1.1g). CI adds Linux (GCC/Clang,
x64/x86/aarch64/armv7) and macOS arm64 builds with a subset of the runtime
suites, plus Android/iOS cross-compilation. A successful cross-compile is not a
device run, and device testing is a separate step.

### Examples

`examples/` contains twenty-four example programs, each gated on the feature it
demonstrates: when that feature is off, CMake does not build the example at all
(there is no skip placeholder) — from sync GET and future/callback forms through
external loops, HTTPS with a custom CA, multipart upload/streaming, SSE, WebSocket
(echo, permessage-deflate negotiation, streaming compression, reconnects with
credential refresh and re-negotiation) and proxies (HTTP/SOCKS5 with a cookie jar,
HTTPS proxy to HTTP, HTTPS proxy to HTTPS with separate proxy/target CAs, WSS
through an HTTPS proxy with deflate) to DoT/DoH/strict bootstrap and the C++20
coroutine GET. `examples/README.md` lists the local server each one needs (the
demo servers live in `examples/servers/`).

```bash
cmake -S . -B build -G Ninja -DCMAKE_BUILD_TYPE=Release -DMGHTTP_BUILD_EXAMPLES=ON
cmake --build build
python -m http.server 8080                       # another terminal
build/examples/megohttp_example_sync_get http://127.0.0.1:8080/
```

The coroutine example additionally needs `-DCMAKE_CXX_STANDARD=20
-DMGHTTP_ENABLE_COROUTINES=ON`.

## Minimal usage

The snippets below are fragments that share one `client` created by the first
example; variables such as `req`, `url`, `ws_opts` and `ws_policy` are yours to
supply. Synchronous (`get_sync` blocks the calling thread; do not call it from the
thread that drives this Client's executor — from `main()` it is always safe):

```cpp
#include <megohttp/client.hpp>

#include <cstdio>

int main() {
    megohttp::Client client;   // owns its own loop thread
    auto r = client.get_sync("http://example.com/");
    if (!r) {                  // transport / protocol failure only
        std::printf("request failed: code=%d phase=%d\n",
                    static_cast<int>(r.error().code()),
                    static_cast<int>(r.error().phase()));
        return 1;
    }

    const megohttp::Response& resp = r.value();
    std::printf("status %d, %zu bytes\n",
                resp.head().status_code, resp.body_bytes().size());
    // Example policy: any parsed response is success. 4xx/5xx are HTTP
    // transactions, not library errors; inspect head().status_code if you need
    // to react to them. Redirects are returned as-is unless enabled.
    return 0;
}
```

Callback plus cross-thread cancellation (the callback runs on the Client's I/O
thread):

```cpp
auto handle = client.get("http://example.com/",
    [](megohttp::Result<megohttp::Response> r) {
        if (!r) return;                       // Cancelled arrives here too
        // use r.value()
    });
// From a timeout, another thread, a UI action -- idempotent:
handle.cancel();
```

Request-body compression (off by default; buffered `set_body` only — a
`BodySource` is rejected with `NotImplemented` rather than silently sending
plaintext):

```cpp
megohttp::Request req(megohttp::Method::Post, "http://example.com/upload");
req.set_body("...");                                  // buffered, replayable
req.set_compress_body(megohttp::Request::Compression::Gzip);
auto r = client.request_sync(req);                    // gzip + compressed Content-Length
```

Response head before the body (a streaming download can inspect status /
Content-Type / Content-Length first; the callback itself cannot cancel the
request, use `CancelHandle` or the async form for that):

```cpp
megohttp::Request req(megohttp::Method::Get, "http://example.com/big.bin");
req.set_head_callback([](const megohttp::ResponseHead& head) {
    // Runs on the I/O thread; the reference is valid only during the call.
    // A followed redirect does not call it; a retry may call it once per attempt.
});
auto flow = std::make_shared<megohttp::Request::BodySinkFlow>();
req.set_body_sink([](megohttp::string_view) { return true; },
                  [](megohttp::VoidResult) {}, flow);
client.request_sync(req);
```

With response decoding enabled, MegoHttp decodes all concatenated gzip members
in order, regardless of HTTP chunk boundaries. Wire and decoded byte limits
apply to the whole response. A sink can receive data before the member's
trailer is checked, so check the completion result for truncation or corruption.

`Response::wire_body_length()` counts body bytes before content decoding.
`decoded_body_length()` reports the size of `body_bytes()`, which is zero for
a streamed response. To measure bytes delivered to a sink, sum its chunk sizes.

Request trailers (chunked upload only, i.e. `BodySource`; sent in the
terminating chunk):

```cpp
megohttp::Request req(megohttp::Method::Post, "http://example.com/upload");

// A BodySource is a pull callback: return (chunk, eof). An empty chunk with
// eof=false means "not ready, ask again"; the view must stay valid until the
// next call. This one sends one chunk and then reports EOF.
megohttp::Request::BodySource source =
    []() -> megohttp::Result<std::pair<megohttp::string_view, bool>> {
        static const char payload[] = "hello";
        return std::make_pair(megohttp::string_view(payload), true);
    };
req.set_body_source(source);                       // streaming upload (chunked)

megohttp::Headers tr;
tr.add("X-Checksum", "...");                       // known up front
req.set_trailers(tr);
// Values only computable at EOF: the name must be declared in advance.
req.headers().set("trailer", "X-Body-Length");
req.set_trailer_source([]() -> megohttp::Result<megohttp::Headers> {
    megohttp::Headers h;
    h.add("X-Body-Length", "1234");
    return h;
});
client.request_sync(req);
```

File upload (`FileSource` reads on a worker thread with a bounded queue;
`attach_to` sets `Content-Length` when the size is known):

```cpp
#include <megohttp/file_source.hpp>

auto opened = megohttp::FileSource::open("big.bin");
if (!opened) return 1;                            // open failure is synchronous
auto file = opened.value();

megohttp::Request req(megohttp::Method::Post, "http://example.com/upload");
if (!file->attach_to(req)) return 1;              // Content-Length when known
auto r = client.request_sync(req);                // no file I/O on the I/O thread
```

A multipart file field can take a path directly; the builder keeps the exact
`Content-Length`:

```cpp
#include <megohttp/multipart.hpp>

megohttp::MultipartBuilder form;
if (!form.add_file_field("file", "big.bin", "application/octet-stream", "big.bin")) {
    return;                                    // the file could not be opened
}
if (!form.apply_to(req)) {
    return;                                    // body/framing already set on req
}
```
Both overloads return `VoidResult`; check them. `apply_to` also sets the
`Content-Type: multipart/form-data; boundary=...` header and keeps the exact
`Content-Length` when every file size is known.

SSE backpressure (optional `SseFlow`; pause granularity is a line/event
boundary, retained bytes are capped at 4 MiB by default):

```cpp
megohttp::Request req(megohttp::Method::Get, "http://example.com/events");
req.headers().set("Accept", "text/event-stream");

auto flow = std::make_shared<megohttp::Request::SseFlow>();
req.set_sse_callback(
    [flow](const megohttp::SseEvent& e) {
        // Runs on the I/O thread. Process the event; call flow->pause() here
        // (or from any thread) if you need time. Retained bytes while paused
        // are bounded by max_paused_buffer_bytes (4 MiB default).
        (void)e;
        return megohttp::VoidResult{};
    },
    {},                       // SseParser::Limits, e.g. max_paused_buffer_bytes
    flow);

// Submit asynchronously: the stream is long-lived, so do not block on it.
auto handle = client.request(req, [](megohttp::Result<megohttp::Response> r) {
    // Terminal result: success for a clean EOF, error for transport/cancel.
});

// Later, from any thread (a worker, a timer, another event):
flow->resume();               // replays retained bytes and resumes reads
```

`SseSession` (reconnect + `Last-Event-ID`) exposes `pause_receive()` /
`resume_receive()` / `is_receive_paused()` with the same line/event-boundary
semantics.

WebSocket incremental send (one logical message, possibly many frames;
compressed per chunk when permessage-deflate is active). Call it after the
session reports open: `open_websocket()` returns before the handshake finishes,
and sending earlier fails with `WsNotOpen`.

```cpp
auto ws = client.open_websocket(url, ws_opts, ws_policy);
ws->send_begin(megohttp::WsMessageType::Text);
ws->send_data(megohttp::string_view("first "));    // or (const uint8_t*, size)
ws->send_data(megohttp::string_view("second"));
ws->send_end([](const megohttp::Error& e) {         // exactly once, after the last frame
    // non-empty e = the message failed; a disconnect aborts it, never replayed.
});
```

`send_data` reports synchronous rejection through `VoidResult` (not open,
`max_message_size` exceeded, queue full). Those rejections happen before
compression, so the same chunk can be retried.

Queue observability: `pending_send_bytes()` is the encoded wire bytes in the
queue (including the frame being written); `pending_send_raw_bytes()` is the
uncompressed input attributed to those frames. A compressed message is
attributed proportionally across its frames and the last frame takes the
rounding remainder; bytes zlib has consumed but not yet emitted are excluded
from the raw gauge.

permessage-deflate is configured in three layers, and the difference matters.
`DeflateOptions` is what you ASK for; `DeflateConstraints` is what you ACCEPT:

```cpp
megohttp::WebSocketOptions ws_opts;
ws_opts.enable_deflate = true;

// 1. Preference -- what goes into the offer. 15 is the RFC 7692 default and is
//    expressed by omitting the parameter; 0 means "never offer this one".
ws_opts.deflate.server_max_window_bits = 12;   // ask the server for a 4 KiB window

// 2. Acceptable range -- inclusive bounds on the AGREED values, 0 = unbounded.
//    Silence means 15, so max = 12 also rejects a server that says nothing.
ws_opts.deflate_constraints.max_server_window_bits = 12;
ws_opts.deflate_constraints.min_server_window_bits = 9;

// 3. Hard constraints -- structural facts about the result.
ws_opts.deflate_constraints.require_server_no_context_takeover = true;  // bound receive memory
ws_opts.deflate_constraints.forbid_server_max_window_bits = false;      // true: reject it even when legal
```

A server that declines the extension is not a failure: the session continues
uncompressed. A server that accepts it but violates the range or a hard
constraint fails the handshake with `WsCompressionNegotiationFailed` (never
silently downgraded). A self-contradictory local policy — `min > max`, a bound
outside 8..15, `require_*_takeover` with `forbid_*_takeover`, a 256-byte window
for the send direction (zlib promotes it to 512), or `forbid_server_max_window_bits`
while the offer itself carries it — is refused before the offer is written, with
`WsCompressionUnsupportedLocalConfig`.
`parse_deflate_response()` and `validate_deflate_constraints()` expose the same
checks for code that does its own negotiation.

The two window parameters are not symmetric (RFC 7692 7.1.2.1 vs 7.1.2.2).
`server_max_window_bits` in the offer is a limit: a server can only accept by
answering with the same or a smaller value, so a bare `permessage-deflate`
reply is refused rather than treated as window 15. `client_max_window_bits` is
a hint: the server may answer with a larger legal value or omit it.
`negotiated_deflate().client_window_bits` keeps the negotiated value (what the
server answered), `client_window_bits_used` is the smaller window the client
actually compresses with, and `deflate_constraints` judge the negotiated
value. A response must carry `Sec-WebSocket-Extensions` at most once (RFC 6455
11.3.2; a request may repeat it), so two response lines fail the handshake even
when both entries were offered.

WebSocket receive limits are counted on three different things, so wire
traffic and application-visible memory can be bounded separately (`0` means
unlimited for `max_frame_size` / `max_message_size`; the two newer fields
default to `0`, which inherits `max_message_size`):

  max_frame_size            wire FRAME bytes: header + mask + payload
  max_wire_message_size     wire MESSAGE bytes: the sum of frame payloads, no
                            headers or mask - the compressed size on the wire
                            for a compressed message
  max_decoded_message_size  DECODED payload bytes of one message (what the
                            application sees); it applies to uncompressed
                            messages too, so a peer cannot bypass it by not
                            compressing
  max_message_size          legacy: inbound decoded bytes, outbound raw bytes

All three limits are inclusive (a frame or message of exactly the limit is
accepted), and the frame limit covers control frames too - inbound and
outbound: an encoded frame carries its length header (2 bytes for payloads up
to 125 bytes, 4 or 10 bytes above that; control frames always use the 2-byte
form), a 4-byte mask, and the payload. A `max_frame_size` too small to hold one
makes the send fail with `WsFrameTooLarge`. The wire message limit is checked
from the length field before the payload is buffered, so an oversized frame is
refused instead of being read into memory first. A compressed message may be
tiny on the wire and still be refused for its decoded size, and the reverse.

WebSocket incremental receive (set after `on_open`; once set, `on_message` is
not called and returning false from `data` requests a pause):

```cpp
ws->set_incremental_message_callbacks(
    [](megohttp::WsMessageType type, bool compressed) {
        // Once per logical message; compressed is the first frame's RSV1.
    },
    [](const uint8_t* data, size_t size) {
        // Uncompressed: one frame's payload. Compressed: one frame's inflate output.
        // Valid only during this call; copy to keep. Return false to pause.
        return true;
    },
    []() {
        // Exactly once per complete message; not called on disconnect or error.
    });
ws->pause_receive();      // any thread; stops before the next data frame
ws->resume_receive();     // replays buffered frames and resumes reads
```

Receive pause granularity is a frame boundary; buffered control frames are
still delivered while paused. Pausing inside a frame (saving the inflate state)
is not implemented.

C++20 coroutines (`Task` is eager, single-consumer, has no `Task<void>`, and
there is no `spawn()` or blocking `get()`; `examples/coroutine_get.cpp` shows a
`main()` driver that keeps the Task alive until `done()` and calls
`await_resume()` once, while another coroutine can simply `co_await` it):

```cpp
megohttp::Task<int> fetch(megohttp::Client& client) {
    auto r = co_await client.get_co("http://127.0.0.1:8080/");
    co_return r ? r.value().head().status_code : -1;
}
```

## Semantics you must know

Six topics that are easy to get wrong. The summary below is normative.

**Ownership and lifetimes.** Header names/values and library text are owning
`string` objects. Views (`string_view`) returned by lookups or handed to
callbacks are borrowed: valid only during the call that produced them — copy
them if you keep them. `CancelHandle` is copyable, shared cancellation state and
does NOT keep the operation alive. A `Task` must stay alive until the code that
consumes it runs; the Client must outlive any WebSocket/SSE session created from
it.

**Callback threads and external loops.** Every accepted request completes
exactly once, on the Client's I/O thread (with a borrowed `Executor`, on that
executor's loop). `ClientOptions::executor` BORROWS the loop: the library never
creates, stops, destroys or joins it, posts a work guard only for the duration
of a job, and `shutdown()` does not wait for the queue of a borrowed loop —
destroy the Client before the loop dies. `is_in_loop_thread()` is exact for
internal loops; an external Asio context answers true only inside its handlers
and an external libuv loop cannot answer at all, so `request_sync` inside an
external handler is not universally detectable.

**TLS trust.** Each layer (proxy vs target, DoT/DoH endpoint, HTTP client)
carries its own `TlsConfig`, so one layer's CA never vouches for the other.
Trust comes from `ca_file` / `ca_path` when set, otherwise from the backend's
default store (Windows ROOT, macOS Keychain, OpenSSL default paths, mbedTLS
bundle); `verify_peer` and `verify_host` default to true, and turning them off
must be explicit. A failed identity check never downgrades to an unverified
connection.

**Retry and redirect safety.** Retries only happen for safe methods with a
replayable body and retryable statuses/errors; POST is never retried blindly,
and TLS identity failures and protocol violations are never retried. 301/302/303
drop the body, 307/308 keep it only when it is replayable; a cross-origin
redirect strips sensitive headers. `total_timeout` covers the whole chain
(redirects + retries), not one attempt.

**Reconnect re-negotiates everything.** A reconnect is a NEW physical
connection: it re-resolves, re-dials, re-runs the proxy/TLS handshake and
re-negotiates the subprotocol AND permessage-deflate. No compression context
survives a reconnect, and no WebSocket message is ever re-sent; business-level
resume is the caller's job.

**System resolver vs DoT/DoH.** By default names are resolved through the
system resolver. `ClientOptions::resolver` replaces it with `DotResolver` /
`DohResolver`; their strict bootstrap mode never falls back to system DNS (a
name that is not covered by `bootstrap_ip` is a `ConfigurationError`), and DoH
endpoints must speak HTTP/1.1 because the library speaks nothing else. Caching
follows real TTLs (including negative TTLs); there is no plaintext-DNS fallback
behind DoT/DoH.

## Configuration macros

CMake options turn into macros of the same name; they can also be defined
directly in header-only consumption. **Every translation unit of one program
must use the same set of configuration macros.**

| Macro | CMake default | Meaning |
|---|---|---|
| `MGHTTP_BACKEND_LIBUV` / `MGHTTP_BACKEND_ASIO` | ON / OFF | exactly one must be chosen |
| `MGHTTP_TLS_OPENSSL` / `MGHTTP_TLS_MBEDTLS` / `MGHTTP_TLS_NONE` | ON / OFF / OFF | exactly one must be chosen |
| `MGHTTP_USE_MEMESTRING` | OFF | OFF (default) keeps `std::string`, so the string layer needs no third-party code; ON switches every library-owned text type to `memepp::string` |
| `MGHTTP_USE_UVW` | ON | C++ wrapper on top of the libuv backend only |
| `MGHTTP_ENABLE_GZIP` / `MGHTTP_ENABLE_BROTLI` | ON | not defined when the library is missing, so nothing is advertised that cannot be decoded |
| `MGHTTP_ENABLE_SSE` / `MGHTTP_ENABLE_WEBSOCKET` | ON | |
| `MGHTTP_ENABLE_WEBSOCKET_DEFLATE` | follows `MGHTTP_ENABLE_WEBSOCKET` (ON by default) | needs zlib; an explicit ON with WebSocket disabled is a compile error; the runtime switch is still off by default |
| `MGHTTP_ENABLE_DOT` / `MGHTTP_ENABLE_DOH` | ON | require TLS; combining either with `TLS_NONE` is a compile-time error |
| `MGHTTP_ENABLE_COROUTINES` | ON under C++20 | explicitly enabling it in a C++17 build is a configuration error, never a silent downgrade |
| `MGHTTP_BUILD_TESTS` / `MGHTTP_BUILD_EXAMPLES` | ON | |

Macros are interpreted **numerically**: undefined and `=0` both mean off, `=1`
means on.

## Known limitations

- HTTP/1.1 only; DoH endpoints must support HTTP/1.1 as well.
- Environment-variable proxies require an explicit
  `ProxyOptions::from_env = true`; PAC / NTLM / Kerberos are not supported.
- Cookies live in memory only and are never written to disk
  (`export_all()` / `import_all()` are the caller's responsibility).
- A non-ASCII host name must be converted to an IDNA A-label by the caller;
  `parse_url` rejects it outright.
- No progress callbacks, no `Client::wait_for_complete()`, no `stats()`.
- A `BodySink` returning `false` always means pause, so a streaming download
  must attach a `BodySinkFlow`; submitting without one fails synchronously with
  `InvalidArgument` instead of silently continuing. Multipart needs a
  `MultipartSinkFlow`, SSE needs `Request::SseFlow` (or
  `SseSession::pause_receive`).
- `FileSource` uses one background reader thread and a bounded queue of
  `max_queued_chunks` per instance; opening is synchronous (normally from the
  submitting thread) while `BodySource` itself performs no file I/O. A
  non-seekable source cannot provide `Content-Length` and falls back to chunked.
- SSE pause granularity is a line/event boundary, not inside a line; retained
  bytes while paused are bounded by `max_paused_buffer_bytes` (4 MiB default).
- Multipart responses do not decode a part's `Content-Transfer-Encoding` or its
  own `Content-Encoding`; those headers are preserved verbatim.
- Multipart parsing is ONE level deep and has no raw pass-through mode: every
  part body is delivered through the sink callbacks, and a part whose body is
  itself multipart is handed over as bytes, never recursed into.
  `basic_parse_unvalidated` only relaxes the subtype check (mixed / related /
  byteranges / x-mixed-replace are the validated ones).
- `multipart/byteranges` parts are surfaced one by one (each with an optional
  `ContentRange` parsed by `multipart_part_content_range()`); the library does
  not reassemble the ranges into a file.
- WebSocket incremental receive pauses at data-frame boundaries (a frame's
  inflate output is produced as one chunk); pausing inside a frame is not
  implemented. Sending while disconnected fails immediately (`WsNotOpen`) and
  is never queued.
- `permessage-deflate` is off at runtime by default, and compression leaks
  length information; WSS does not remove that side channel.
- For DoT/DoH through a proxy, the endpoint name is handed to the proxy;
  SOCKS5 local-DNS DoT requires `bootstrap_ip` to be an IP literal, and DoH
  remains subject to the underlying Client's SOCKS5 local-DNS restriction.

## Layout

```
include/megohttp/   the library (headers only)
tests/              unit / integration / matrix / per-header include / install-consumer
examples/           examples (feature-gated)
cmake/              package config and cross-compile toolchains
.github/            CI workflows
CMakeLists.txt      the single build entry point
```

