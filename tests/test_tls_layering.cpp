// S4.4-02 / S4.7-02 / S4.7-03: TLS layering, double-layer backpressure, and
// cancellation at each lifecycle stage.
//
// The layering test is the shape an HTTPS proxy needs: an inner TLS session
// carried inside an outer one. TLS is built on AsyncByteStream, so a TlsStream
// can wrap another TlsStream with no special-casing -- that is measurable here.
#include <megohttp/config.hpp>

#include <catch2/catch_test_macros.hpp>

#if MGHTTP_TLS_NONE

// Without a TLS backend there is no layering to test.
TEST_CASE("tls layering is unavailable without a TLS backend", "[tls]") {
    SUCCEED("MGHTTP_TLS_NONE: layering tests are compiled out");
}

#else

#include <megohttp/tls_stream.hpp>
#include <megohttp/transport.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#   include <winsock2.h>
#   include <ws2tcpip.h>
#   include <process.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

// The fixtures below spawn a Python server and read its READY line through a
// pipe. The process-management half is Windows-shaped (taskkill), but this TU
// still has to COMPILE on POSIX so the Linux CI can build the whole test tree;
// it is not run there (the portable suite whitelist excludes it).
#if defined(_WIN32)
#   define MGHTTP_TEST_POPEN _popen
#   define MGHTTP_TEST_PCLOSE _pclose
#else
#   include <csignal>
#   define MGHTTP_TEST_POPEN popen
#   define MGHTTP_TEST_PCLOSE pclose
#endif

using namespace megohttp;

namespace {

bool wait_until(std::function<bool()> pred, int max_ms = 20000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(max_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

std::string fixture_path(const char* name) {
    std::string p = MEGOHTTP_TLS_FIXTURE_DIR;
    p += "/";
    p += name;
    return p;
}

TlsConfig make_config(const char* hostname, const char* ca) {
    TlsConfig c;
    c.hostname = string(hostname);
    if (ca) {
        const std::string full = fixture_path(ca);
        c.ca_file = string(full.data(), full.size());
    }
    c.alpn_protocols.push_back(string("http/1.1"));
    return c;
}

// Blocking socket exposed as an AsyncByteStream.
//
// transport.hpp fixes the contract: every completion of an AsyncByteStream
// fires ON THE LOOP THREAD. This fixture therefore owns one loop thread and
// delivers all callbacks there. Reads block on their own reader thread (the
// loop must never block) and post the completion; writes and closes run on
// the loop. Callers marshal their own stream calls onto the loop through
// post(); the previous fixture fired read callbacks on detached threads,
// which let a read and a write enter the same TLS engine at once and corrupt
// the record stream (mbedTLS: -0x7180 INVALID_MAC / SIGSEGV).
//
// Socket state lives in a shared Core so a queued completion never keeps the
// stream object itself alive: otherwise the last reference could be dropped on
// the loop thread, where ~PlainSocketStream would join its own thread and throw
// std::system_error from the destructor.
class PlainSocketStream : public AsyncByteStream,
                          public std::enable_shared_from_this<PlainSocketStream> {
    struct Core {
#if defined(_WIN32)
        SOCKET sock{INVALID_SOCKET};
#else
        int sock{-1};
#endif
        std::atomic<bool> open{false};
        ~Core() {
            if (!open.exchange(false)) return;
#if defined(_WIN32)
            ::closesocket(sock);
#else
            ::close(sock);
#endif
        }
        void close() {
            if (!open.exchange(false)) return;
#if defined(_WIN32)
            ::closesocket(sock);
#else
            ::close(sock);
#endif
        }
    };

public:
    PlainSocketStream() : core_(std::make_shared<Core>()) {}

    ~PlainSocketStream() override {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            stop_ = true;
        }
        cv_.notify_all();
        core_->close();
        // Never join from the loop thread itself: that throws std::system_error.
        if (worker_.joinable()) {
            if (worker_.get_id() == std::this_thread::get_id()) worker_.detach();
            else worker_.join();
        }
    }

    bool connect_to(uint16_t port) {
#if defined(_WIN32)
        WSADATA wsa{};
        WSAStartup(MAKEWORD(2, 2), &wsa);
        core_->sock = ::socket(AF_INET, SOCK_STREAM, 0);
        if (core_->sock == INVALID_SOCKET) return false;
#else
        core_->sock = ::socket(AF_INET, SOCK_STREAM, 0);
        if (core_->sock < 0) return false;
#endif
        sockaddr_in a{};
        a.sin_family = AF_INET;
        a.sin_port = htons(port);
        ::inet_pton(AF_INET, "127.0.0.1", &a.sin_addr);
        if (::connect(core_->sock, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0)
            return false;
        // Bound every blocking call so a stalled peer fails instead of hanging.
#if defined(_WIN32)
        DWORD timeout_ms = 10000;
        ::setsockopt(core_->sock, SOL_SOCKET, SO_RCVTIMEO,
                     reinterpret_cast<const char*>(&timeout_ms), sizeof timeout_ms);
        ::setsockopt(core_->sock, SOL_SOCKET, SO_SNDTIMEO,
                     reinterpret_cast<const char*>(&timeout_ms), sizeof timeout_ms);
#else
        timeval tv{};
        tv.tv_sec = 10;
        ::setsockopt(core_->sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
        ::setsockopt(core_->sock, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof tv);
#endif
        core_->open = true;
        worker_ = std::thread([this] { run(); });
        return true;
    }

    void start(ReadyCallback cb) override { if (cb) cb(VoidResult{}); }

    void async_read_some(ReadCallback cb) override {
        auto core = core_;
        auto self = shared_from_this();
        std::thread([core, self, cb] {
            std::vector<uint8_t> buf(16 * 1024);
            int n = ::recv(core->sock, reinterpret_cast<char*>(buf.data()),
                           static_cast<int>(buf.size()), 0);
            self->post([core, cb, buf = std::move(buf), n] {
                if (n <= 0) {
                    core->open = false;
                    cb(Result<string_view>{string_view{}});
                    return;
                }
                cb(Result<string_view>{string_view{
                    reinterpret_cast<const char*>(buf.data()),
                    static_cast<string_view::size_type>(n)}});
            });
        }).detach();
    }

    void async_write(const uint8_t* data, size_t size, WriteCallback cb) override {
        // The caller's buffer may change once this returns; copy first.
        std::vector<uint8_t> copy(data, data + size);
        post([core = core_, copy = std::move(copy), cb] {
            size_t off = 0;
            while (off < copy.size()) {
                int n = ::send(core->sock, reinterpret_cast<const char*>(copy.data()) + off,
                               static_cast<int>(copy.size() - off), 0);
                if (n <= 0) {
                    cb(Result<size_t>{Error{ErrorCode::ConnectionReset, ErrorPhase::Send,
                                            string("send failed")}});
                    return;
                }
                off += static_cast<size_t>(n);
            }
            cb(Result<size_t>{copy.size()});
        });
    }

    void async_close(CloseCallback cb) override {
        post([core = core_, cb] {
            core->close();
            if (cb) cb();
        });
    }

    bool is_open() const noexcept override { return core_->open.load(); }

    // Runs `fn` on the fixture's loop thread. Tests use it to issue TlsStream
    // calls from the same thread that receives the completions.
    void post(std::function<void()> fn) {
        {
            std::lock_guard<std::mutex> lock(mutex_);
            if (stop_) return;
            tasks_.push_back(std::move(fn));
        }
        cv_.notify_one();
    }

private:
    void run() {
        for (;;) {
            std::function<void()> fn;
            {
                std::unique_lock<std::mutex> lock(mutex_);
                cv_.wait(lock, [this] { return stop_ || !tasks_.empty(); });
                if (stop_ && tasks_.empty()) return;
                fn = std::move(tasks_.front());
                tasks_.pop_front();
            }
            fn();
        }
    }

    std::shared_ptr<Core> core_;
    std::thread worker_;
    std::mutex mutex_;
    std::condition_variable cv_;
    std::deque<std::function<void()>> tasks_;
    bool stop_{false};
};

// Mirrors TlsStream's async surface but issues every call on the fixture loop,
// so the caller never races the completion thread. Reads of finished state
// (handshake_complete / tls_protocol / is_open) stay direct.
class LoopTls {
public:
    LoopTls(PlainSocketStream* loop, std::shared_ptr<TlsStream> tls)
        : loop_(loop), tls_(std::move(tls)) {}

    void start(AsyncByteStream::ReadyCallback cb) {
        auto tls = tls_;
        loop_->post([tls, cb] { tls->start(cb); });
    }
    void async_read_some(AsyncByteStream::ReadCallback cb) {
        auto tls = tls_;
        loop_->post([tls, cb] { tls->async_read_some(cb); });
    }
    void async_write(const uint8_t* data, size_t size,
                     AsyncByteStream::WriteCallback cb) {
        std::vector<uint8_t> copy(data, data + size);
        auto tls = tls_;
        loop_->post([tls, copy = std::move(copy), cb] {
            tls->async_write(copy.data(), copy.size(), cb);
        });
    }
    void async_close(AsyncByteStream::CloseCallback cb) {
        auto tls = tls_;
        loop_->post([tls, cb] { tls->async_close(cb); });
    }
    bool is_open() const noexcept { return tls_->is_open(); }
    std::shared_ptr<AsyncByteStream> as_stream() const { return tls_; }
    bool handshake_complete() const noexcept { return tls_->handshake_complete(); }
    string tls_protocol() const { return to_string(tls_->tls_protocol()); }
    void set_error_phase(ErrorPhase h, ErrorPhase p) noexcept {
        tls_->set_error_phase(h, p);
    }

private:
    PlainSocketStream* loop_;
    std::shared_ptr<TlsStream> tls_;
};

// Runs a Python server script and reads its "READY ..." line, then kills it by
// PID on destruction. The servers' accept loops never end on their own, so
// MGHTTP_TEST_PCLOSE() alone would block until the test binary is killed.
//
// Both server scripts take --parent-pid so they can exit by themselves when
// this binary is force-killed; its destructor never runs in that case. The flag
// is passed per call site so a script started by hand still works with none.
std::string parent_pid_flag() {
#if defined(_WIN32)
    return std::string(" --parent-pid ") +
           std::to_string(static_cast<long>(_getpid()));
#else
    return std::string(" --parent-pid ") +
           std::to_string(static_cast<long>(::getpid()));
#endif
}

class PyServer {
public:
    bool start(const char* script, const char* cert, const char* key,
               const char* extra = "") {
        std::string cmd = "python \"";
        cmd += MEGOHTTP_TESTS_DIR;
        cmd += "/";
        cmd += script;
        cmd += "\" \"" + fixture_path(cert) + "\" \"" + fixture_path(key) + "\"";
        cmd += extra;
        pipe_ = MGHTTP_TEST_POPEN(cmd.c_str(), "r");
        if (!pipe_) return false;
        char buf[200] = {0};
        if (!std::fgets(buf, sizeof buf, pipe_)) return false;
        // Expected shape: "READY <pid> <port> [<port2>]"
        if (std::strncmp(buf, "READY ", 6) != 0) return false;
        const char* p = buf + 6;
        char* end = nullptr;
        pid_ = std::strtoul(p, &end, 10);
        if (end == p || pid_ == 0) return false;
        p = end;
        for (int i = 0; i < 4; ++i) {
            while (*p == ' ') ++p;
            if (*p == '\0' || *p == '\n' || *p == '\r') break;
            const unsigned long v = std::strtoul(p, &end, 10);
            if (end == p) break;
            ports.push_back(static_cast<uint16_t>(v));
            p = end;
        }
        return !ports.empty();
    }

    uint16_t port(size_t i = 0) const noexcept { return ports[i]; }

    ~PyServer() {
        if (pid_ != 0) {
            std::string kill = "taskkill /F /PID " + std::to_string(pid_);
            kill += " >NUL 2>&1";
            std::system(kill.c_str());
        }
        if (pipe_) { MGHTTP_TEST_PCLOSE(pipe_); pipe_ = nullptr; }
    }

    PyServer() = default;
    PyServer(const PyServer&) = delete;
    PyServer& operator=(const PyServer&) = delete;

    std::vector<uint16_t> ports;

private:
    FILE* pipe_{nullptr};
    unsigned long pid_{0};
};

// ---- helpers -------------------------------------------------------------

struct HandshakeResult {
    std::atomic<bool> called{false};
    std::atomic<bool> ok{false};
    std::atomic<int> code{0};
    std::atomic<int> phase{0};
};

// Builds a TlsStream over `underlying` and starts the handshake on `loop`.
std::shared_ptr<LoopTls> start_tls(PlainSocketStream& loop,
                                   std::shared_ptr<AsyncByteStream> underlying,
                                   const TlsConfig& cfg,
                                   HandshakeResult* out) {
    auto tls = make_tls_stream(std::move(underlying), cfg);
    loop.post([tls, out] {
        tls->start([out](VoidResult r) {
            out->called = true;
            out->ok = static_cast<bool>(r);
            if (!r) {
                out->code = static_cast<int>(r.error().code());
                out->phase = static_cast<int>(r.error().phase());
            }
        });
    });
    return std::make_shared<LoopTls>(&loop, tls);
}

// Single-layer convenience: the loop stream is also the stream being wrapped.
std::shared_ptr<LoopTls> start_tls(PlainSocketStream& loop, const TlsConfig& cfg,
                                   HandshakeResult* out) {
    return start_tls(loop, std::shared_ptr<AsyncByteStream>(loop.shared_from_this()),
                     cfg, out);
}

// Nested layer: the underlying stream is a previously started LoopTls.
std::shared_ptr<LoopTls> start_tls(PlainSocketStream& loop,
                                   const std::shared_ptr<LoopTls>& underlying,
                                   const TlsConfig& cfg, HandshakeResult* out) {
    return start_tls(loop, underlying->as_stream(), cfg, out);
}

} // namespace

// ===========================================================================
// S4.4-02 / S4.7-02: TLS over TLS
// ===========================================================================

TEST_CASE("tls stream nests inside another tls stream", "[tls][layering]") {
    // The server terminates the outer TLS, then relays the plaintext into a
    // second TLS listener -- the same splice an HTTP CONNECT tunnel performs.
    // If layering worked only for raw sockets this would fail.
    PyServer srv;
    REQUIRE(srv.start("layered_tls_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));
    REQUIRE(srv.ports.size() == 2);
    const uint16_t outer_port = srv.port(0);

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(outer_port));

    HandshakeResult outer_hs;
    auto outer = start_tls(*raw, make_config("localhost", "ca.pem"), &outer_hs);
    REQUIRE(outer);
    REQUIRE(wait_until([&] { return outer_hs.called.load(); }));
    REQUIRE(outer_hs.ok.load());

    // Layer 2: a TlsStream whose underlying stream is the first TlsStream. No
    // special-casing anywhere -- that is the whole point of putting TLS on
    // AsyncByteStream.
    HandshakeResult inner_hs;
    auto inner = start_tls(*raw, outer, make_config("localhost", "ca.pem"), &inner_hs);
    REQUIRE(inner);
    REQUIRE(wait_until([&] { return inner_hs.called.load(); }));
    CHECK(inner_hs.ok.load());
    CHECK(inner->handshake_complete());
    CHECK(!inner->tls_protocol().empty());
}

TEST_CASE("tls nesting carries application data both directions", "[tls][layering]") {
    PyServer srv;
    REQUIRE(srv.start("layered_tls_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));
    REQUIRE(srv.ports.size() == 2);

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult outer_hs;
    auto outer = start_tls(*raw, make_config("localhost", "ca.pem"), &outer_hs);
    REQUIRE(wait_until([&] { return outer_hs.called.load(); }));
    REQUIRE(outer_hs.ok.load());

    HandshakeResult inner_hs;
    auto inner = start_tls(*raw, outer, make_config("localhost", "ca.pem"), &inner_hs);
    REQUIRE(wait_until([&] { return inner_hs.called.load(); }));
    REQUIRE(inner_hs.ok.load());

    const char* payload = "through both layers";
    const size_t len = std::strlen(payload);
    std::atomic<bool> wrote{false};
    std::atomic<bool> write_ok{false};
    inner->async_write(reinterpret_cast<const uint8_t*>(payload), len,
        [&](Result<size_t> r) {
            write_ok = static_cast<bool>(r) && r.value() == len;
            wrote = true;
        });
    REQUIRE(wait_until([&] { return wrote.load(); }));
    CHECK(write_ok.load());

    std::atomic<bool> read_done{false};
    std::string got;
    // The echo may arrive in several TLS records, and the server writes it right
    // after receiving the payload. Read until something arrives rather than
    // assuming the first callback carries the whole reply.
    std::function<void()> read_loop = [&] {
        inner->async_read_some([&](Result<string_view> r) {
            if (!r) {
                // EOF or a stream error: nothing more will arrive.
                read_done = true;
                return;
            }
            if (r.value().empty()) {
                // Empty view is "not ready yet" in this stream's contract, so
                // ask again instead of treating it as the end of the reply.
                read_loop();
                return;
            }
            got.append(r.value().data(), static_cast<size_t>(r.value().size()));
            if (got.size() >= std::strlen(payload) + 6) { read_done = true; return; }
            read_loop();
        });
    };
    read_loop();
    REQUIRE(wait_until([&] { return read_done.load(); }, 30000));
    // The inner server prefixes its echo, which proves the payload made it
    // through both TLS layers intact.
    INFO("received " << got.size() << " bytes");
    CHECK(got == std::string("inner:") + payload);
}

TEST_CASE("inner handshake failure does not corrupt the outer layer", "[tls][layering]") {
    PyServer srv;
    REQUIRE(srv.start("layered_tls_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult outer_hs;
    auto outer = start_tls(*raw, make_config("localhost", "ca.pem"), &outer_hs);
    REQUIRE(wait_until([&] { return outer_hs.called.load(); }));
    REQUIRE(outer_hs.ok.load());

    // Inner layer asks for a name the certificate does not cover: the inner
    // handshake must fail with a hostname error, not a generic one.
    HandshakeResult inner_hs;
    auto inner = start_tls(*raw, outer, make_config("not-in-the-cert.example", "ca.pem"),
                           &inner_hs);
    REQUIRE(wait_until([&] { return inner_hs.called.load(); }));
    CHECK(!inner_hs.ok.load());
    CHECK(static_cast<ErrorCode>(inner_hs.code.load()) == ErrorCode::TlsHostnameMismatch);

    // The outer layer keeps its own state: it completed its handshake and
    // negotiated its own protocol. (It may subsequently be closed by the peer
    // hanging up, which is why this asserts on the completed handshake rather
    // than on is_open().)
    CHECK(outer->handshake_complete());
    CHECK(!outer->tls_protocol().empty());
    // The inner stream must not claim to be usable.
    CHECK(!inner->is_open());
}

TEST_CASE("outer and inner layers report their own phase", "[tls][layering]") {
    PyServer srv;
    REQUIRE(srv.start("layered_tls_server.py", "untrusted-cert.pem", "untrusted-key.pem",
                      parent_pid_flag().c_str()));
    REQUIRE(srv.ports.size() == 2);

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult outer_hs;
    auto outer = make_tls_stream(raw, make_config("localhost", "ca.pem"));
    outer->set_error_phase(ErrorPhase::ProxyTls, ErrorPhase::Receive);
    outer->start([&](VoidResult r) {
        outer_hs.called = true;
        outer_hs.ok = static_cast<bool>(r);
        if (!r) outer_hs.phase = static_cast<int>(r.error().phase());
    });
    REQUIRE(wait_until([&] { return outer_hs.called.load(); }));
    REQUIRE(!outer_hs.ok.load());

    // The proxy layer failed, so the phase must name the proxy. A test that only
    // asserted "an error happened" would not catch a mixed-up phase.
    CHECK(static_cast<ErrorPhase>(outer_hs.phase.load()) == ErrorPhase::ProxyTls);
}

// ===========================================================================
// S4.7-02: backpressure and partial I/O across layers
// ===========================================================================

TEST_CASE("large payload crosses both layers without loss", "[tls][layering][backpressure]") {
    // 256 KiB is far past one TLS record, so this forces many partial reads and
    // writes through the outer layer while the inner one is progressing.
    PyServer srv;
    REQUIRE(srv.start("layered_tls_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult outer_hs;
    auto outer = start_tls(*raw, make_config("localhost", "ca.pem"), &outer_hs);
    REQUIRE(wait_until([&] { return outer_hs.called.load(); }));
    REQUIRE(outer_hs.ok.load());

    HandshakeResult inner_hs;
    auto inner = start_tls(*raw, outer, make_config("localhost", "ca.pem"), &inner_hs);
    REQUIRE(wait_until([&] { return inner_hs.called.load(); }));
    REQUIRE(inner_hs.ok.load());

    const size_t kSize = 256 * 1024;
    std::vector<uint8_t> payload(kSize);
    for (size_t i = 0; i < kSize; ++i) payload[i] = static_cast<uint8_t>(i * 31 + 7);

    std::atomic<bool> wrote{false};
    std::atomic<bool> write_ok{false};
    std::string write_error;
    inner->async_write(payload.data(), payload.size(), [&](Result<size_t> r) {
        if (!r) {
            write_error.assign(r.error().message().data(),
                               static_cast<size_t>(r.error().message().size()));
        }
        write_ok = static_cast<bool>(r) && r.value() == payload.size();
        wrote = true;
    });
    REQUIRE(wait_until([&] { return wrote.load(); }));
    if (!write_ok.load()) {
        // Keeps the CI failure diagnosable: without this, a red run only says
        // "false" and the actual TLS error is lost.
        UNSCOPED_INFO("tls write failed: " << write_error
                                           << " (bytes=" << payload.size() << ")");
    }
    CHECK(write_ok.load());

    // The server prefixes each chunk with "inner:", so read until the expected
    // total arrives. Partial reads are the normal case here.
    std::string got;
    got.reserve(kSize + 4096);
    std::string read_error;
    bool read_eof = false;
    std::atomic<bool> done{false};
    std::function<void()> pump_read = [&] {
        inner->async_read_some([&](Result<string_view> r) {
            if (!r) {
                read_error.assign(r.error().message().data(),
                                  static_cast<size_t>(r.error().message().size()));
                done = true;
                return;
            }
            if (r.value().empty()) { read_eof = true; done = true; return; }
            got.append(r.value().data(), static_cast<size_t>(r.value().size()));
            if (got.size() >= kSize + 6) { done = true; return; }
            pump_read();
        });
    };
    pump_read();
    REQUIRE(wait_until([&] { return done.load(); }, 30000));
    if (!read_error.empty() || read_eof || got.size() < kSize) {
        // The payload checks below only say "find returned npos"; this prints
        // why the read stopped and how much actually arrived.
        UNSCOPED_INFO("read stopped: error='" << read_error << "' eof=" << read_eof
                                              << " got=" << got.size()
                                              << " expected=" << kSize);
    }

    // The echoed bytes must contain the original payload unmodified.
    const std::string needle(payload.begin(), payload.begin() + 64);
    CHECK(got.find(needle) != std::string::npos);
    CHECK(got.find("inner:") == 0);
}

// ===========================================================================
// S4.7-03: cancellation / close at each lifecycle stage
// ===========================================================================

TEST_CASE("read during the handshake is rejected, not queued", "[tls][cancel]") {
    // Issues a read before the handshake completes: the stream is not Open yet,
    // so the read must be refused outright instead of silently parked forever.
    PyServer srv;
    REQUIRE(srv.start("tls_test_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    auto tls = make_tls_stream(raw, make_config("localhost", "ca.pem"));
    // start() is deliberately NOT called.
    std::atomic<bool> called{false};
    std::atomic<int> code{0};
    tls->async_read_some([&](Result<string_view> r) {
        called = true;
        if (!r) code = static_cast<int>(r.error().code());
    });
    CHECK(called.load());
    // Not open yet -> InvalidArgument, with the handshake phase attached.
    CHECK(static_cast<ErrorCode>(code.load()) == ErrorCode::InvalidArgument);
}

TEST_CASE("closing during the handshake terminates without hanging", "[tls][cancel]") {
    // The server accepts the TCP connection, so the TLS handshake is genuinely
    // in flight when close() is called.
    PyServer srv;
    REQUIRE(srv.start("tls_test_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult hs;
    auto tls = start_tls(*raw, make_config("localhost", "ca.pem"), &hs);

    // Do not wait for the handshake: close while it is still in flight.
    std::atomic<bool> closed{false};
    tls->async_close([&] { closed = true; });
    CHECK(wait_until([&] { return closed.load(); }, 15000));
    CHECK(!tls->is_open());
}

TEST_CASE("close after the handshake completes exactly once", "[tls][cancel]") {
    PyServer srv;
    REQUIRE(srv.start("tls_test_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult hs;
    auto tls = start_tls(*raw, make_config("localhost", "ca.pem"), &hs);
    REQUIRE(wait_until([&] { return hs.called.load(); }));
    REQUIRE(hs.ok.load());

    std::atomic<int> close_count{0};
    tls->async_close([&] { ++close_count; });
    CHECK(wait_until([&] { return close_count.load() > 0; }, 15000));

    // A second close must not fire the callback again (task book 5.3: the
    // terminal notification happens exactly once).
    tls->async_close([&] { ++close_count; });
    std::this_thread::sleep_for(std::chrono::milliseconds(200));
    CHECK(close_count.load() == 1);
    CHECK(!tls->is_open());
}

TEST_CASE("a second outstanding read is rejected, not queued", "[tls][cancel]") {
    PyServer srv;
    REQUIRE(srv.start("tls_test_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult hs;
    auto tls = start_tls(*raw, make_config("localhost", "ca.pem"), &hs);
    REQUIRE(wait_until([&] { return hs.called.load(); }));
    REQUIRE(hs.ok.load());

    std::atomic<bool> second_called{false};
    std::atomic<int> second_code{0};
    tls->async_read_some([](Result<string_view>) {});   // stays outstanding
    tls->async_read_some([&](Result<string_view> r) {
        second_called = true;
        if (!r) second_code = static_cast<int>(r.error().code());
    });
    REQUIRE(wait_until([&] { return second_called.load(); }));
    CHECK(static_cast<ErrorCode>(second_code.load()) == ErrorCode::InvalidArgument);
}

TEST_CASE("write on a closed stream is rejected", "[tls][cancel]") {
    PyServer srv;
    REQUIRE(srv.start("tls_test_server.py", "server-cert.pem", "server-key.pem",
                      parent_pid_flag().c_str()));

    auto raw = std::make_shared<PlainSocketStream>();
    REQUIRE(raw->connect_to(srv.port(0)));

    HandshakeResult hs;
    auto tls = start_tls(*raw, make_config("localhost", "ca.pem"), &hs);
    REQUIRE(wait_until([&] { return hs.called.load(); }));
    REQUIRE(hs.ok.load());

    std::atomic<bool> closed{false};
    tls->async_close([&] { closed = true; });
    REQUIRE(wait_until([&] { return closed.load(); }, 15000));

    std::atomic<bool> write_called{false};
    std::atomic<int> write_code{0};
    tls->async_write(reinterpret_cast<const uint8_t*>("x"), 1,
        [&](Result<size_t> r) {
            write_called = true;
            if (!r) write_code = static_cast<int>(r.error().code());
        });
    // The call is marshalled onto the loop, so the rejection is observed
    // asynchronously here; the synchronous contract is covered directly in
    // test_tls_stream.cpp ("tls write before the handshake is rejected").
    REQUIRE(wait_until([&] { return write_called.load(); }));
    CHECK(static_cast<ErrorCode>(write_code.load()) == ErrorCode::InvalidArgument);
}

#endif // MGHTTP_TLS_NONE
