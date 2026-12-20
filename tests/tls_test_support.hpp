#ifndef MEGOHTTP_TLS_TEST_SUPPORT_HPP_INCLUDED
#define MEGOHTTP_TLS_TEST_SUPPORT_HPP_INCLUDED

// Shared scaffolding for the TLS test suites.
//
// PlainSocketStream gives the TLS pump real network reads and writes without
// pulling in the whole transport layer, and PythonTlsServer starts
// tests/tls_test_server.py on a dynamic port with an explicit READY signal
// (task book 13: no fixed ports, no sleep-based readiness).
//
// This lives in a header because three suites need the identical harness; a
// fourth copy would be three copies too many.

#include <megohttp/config.hpp>
#include <megohttp/error.hpp>
#include <megohttp/tls_stream.hpp>
#include <megohttp/transport.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#   include <winsock2.h>
#   include <ws2tcpip.h>
#else
#   include <arpa/inet.h>
#   include <netinet/in.h>
#   include <sys/socket.h>
#   include <unistd.h>
#endif

#include "process_job.hpp"

#if !defined(_WIN32)
// The fixture historically used the MSVC spellings. macOS/Linux expose the
// POSIX popen/pclose names; keep one implementation for both test hosts.
#   ifndef _popen
#       define _popen popen
#   endif
#   ifndef _pclose
#       define _pclose pclose
#   endif
#endif

namespace tls_test_support {

inline bool wait_until(std::function<bool()> pred, int max_ms = 10000) {
    const auto deadline = std::chrono::steady_clock::now() +
                          std::chrono::milliseconds(max_ms);
    while (std::chrono::steady_clock::now() < deadline) {
        if (pred()) return true;
        std::this_thread::sleep_for(std::chrono::milliseconds(5));
    }
    return pred();
}

inline std::string fixture_path(const char* name) {
    std::string p = MEGOHTTP_TLS_FIXTURE_DIR;
    p += "/";
    p += name;
    return p;
}

// Blocking socket exposed as an AsyncByteStream.
//
// transport.hpp fixes the contract: every completion of an AsyncByteStream fires
// ON THE LOOP THREAD. This fixture therefore owns one loop thread and delivers
// all callbacks there. Reads block on their own reader thread (the loop must
// never block) and post the completion; writes and closes run on the loop.
// Callers marshal their own stream calls onto the loop through post().
//
// Both bugs this shape fixed were caused by the earlier version, which fired
// read callbacks on detached threads: a read and a write could enter one TLS
// engine at the same time (mbedTLS: -0x7180 INVALID_MAC, or SIGSEGV), and on
// Linux/GCC the EOF completion won the race against handshake classification --
// a protocol-version refusal (alert record immediately followed by FIN) was
// then reported as ConnectionClosed instead of TlsProtocolVersionUnsupported.
//
// Keep the socket and event queue alive until the loop and all pending
// blocking reads have returned. A callback may release the last stream
// reference on the loop itself.
class PlainSocketStream : public megohttp::AsyncByteStream,
                          public std::enable_shared_from_this<PlainSocketStream> {
    struct Core {
#if defined(_WIN32)
        SOCKET sock{INVALID_SOCKET};
#else
        int sock{-1};
#endif
        std::atomic<bool> open{false};
        ~Core() {
#if defined(_WIN32)
            if (sock != INVALID_SOCKET) ::closesocket(sock);
#else
            if (sock >= 0) ::close(sock);
#endif
        }
        void close() {
            // Wake recv now, but never release a handle still in use by recv.
            if (!open.exchange(false)) return;
#if defined(_WIN32)
            ::shutdown(sock, SD_BOTH);
#else
            ::shutdown(sock, SHUT_RDWR);
#endif
        }

        void post(std::function<void()> fn) {
            {
                std::lock_guard<std::mutex> lock(mutex_);
                if (stop_) return;
                tasks_.push_back(std::move(fn));
            }
            cv_.notify_one();
        }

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

        std::mutex mutex_;
        std::condition_variable cv_;
        std::deque<std::function<void()>> tasks_;
        bool stop_{false};
    };

public:
    PlainSocketStream() : core_(std::make_shared<Core>()) {}

    ~PlainSocketStream() override {
        {
            std::lock_guard<std::mutex> lock(core_->mutex_);
            core_->stop_ = true;
        }
        core_->cv_.notify_all();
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
        worker_ = std::thread([core = core_] { core->run(); });
        return true;
    }

    void start(ReadyCallback cb) override { if (cb) cb(megohttp::VoidResult{}); }

    void async_read_some(ReadCallback cb) override {
        auto core = core_;
        std::thread([core, cb] {
            std::vector<uint8_t> buf(16 * 1024);
            int n = ::recv(core->sock, reinterpret_cast<char*>(buf.data()),
                           static_cast<int>(buf.size()), 0);
            core->post([core, cb, buf = std::move(buf), n] {
                if (n <= 0) {
                    core->open = false;
                    cb(megohttp::Result<megohttp::string_view>{megohttp::string_view{}});
                    return;
                }
                cb(megohttp::Result<megohttp::string_view>{megohttp::string_view{
                    reinterpret_cast<const char*>(buf.data()),
                    static_cast<megohttp::string_view::size_type>(n)}});
            });
        }).detach();
    }

    void async_write(const uint8_t* data, size_t size, WriteCallback cb) override {
        // The caller's buffer may change once this returns; copy first.
        std::vector<uint8_t> copy(data, data + size);
        post([core = core_, copy = std::move(copy), cb] {
            size_t off = 0;
            while (off < copy.size()) {
                int n = ::send(core->sock,
                               reinterpret_cast<const char*>(copy.data()) + off,
                               static_cast<int>(copy.size() - off), 0);
                if (n <= 0) {
                    cb(megohttp::Result<size_t>{megohttp::Error{
                        megohttp::ErrorCode::ConnectionReset, megohttp::ErrorPhase::Send,
                        megohttp::string("send failed")}});
                    return;
                }
                off += static_cast<size_t>(n);
            }
            cb(megohttp::Result<size_t>{copy.size()});
        });
    }

    void async_close(CloseCallback cb) override {
        post([core = core_, cb] {
            core->close();
            if (cb) cb();
        });
    }

    bool is_open() const noexcept override { return core_->open.load(); }

    // Runs `fn` on the fixture's loop thread. The test thread uses this to issue
    // stream calls from the thread that receives the completions.
    void post(std::function<void()> fn) { core_->post(std::move(fn)); }

private:
    std::shared_ptr<Core> core_;
    std::thread worker_;
};

// Runs tls_test_server.py and reads "READY <pid> <port>" from its stdout.
// The PID is printed so the harness can terminate the server explicitly: the
// accept loop never ends on its own, so _pclose would hang forever.
class PythonTlsServer {
public:
    bool start(const char* cert, const char* key, const char* extra = "") {
        std::string cmd = "python \"";
        cmd += MEGOHTTP_TESTS_DIR;
        cmd += "/tls_test_server.py\" \"" + fixture_path(cert) + "\" \"" +
               fixture_path(key) + "\" ";
        cmd += extra;
        pipe_ = _popen(cmd.c_str(), "r");
        if (!pipe_) return false;
        char buf[160] = {0};
        if (!std::fgets(buf, sizeof buf, pipe_)) return false;
        int pid = 0, p = 0;
        if (std::sscanf(buf, "READY %d %d", &pid, &p) != 2) return false;
        pid_ = static_cast<unsigned long>(pid);
        port_ = static_cast<uint16_t>(p);
#if defined(_WIN32)
        HANDLE hp = OpenProcess(PROCESS_SET_QUOTA | PROCESS_TERMINATE, FALSE,
                                static_cast<DWORD>(pid_));
        if (hp) {
            job_assigned_ = job_.assign(hp);
            CloseHandle(hp);
        }
#endif
        return port_ != 0;
    }

    uint16_t port() const noexcept { return port_; }

    ~PythonTlsServer() {
#if defined(_WIN32)
        if (job_assigned_) {
            job_.terminate();
            pid_ = 0;
        } else if (pid_ != 0) {
            mghttp_test::terminate_child(static_cast<DWORD>(pid_));
            pid_ = 0;
        }
        job_.close();
#endif
        // POSIX: kill the child by the pid from the READY banner before
        // pclose(), which would otherwise wait for a server that never exits.
        if (pid_ != 0) {
            mghttp_test::terminate_child(pid_);
            pid_ = 0;
        }
        if (pipe_) {
            _pclose(pipe_);
            pipe_ = nullptr;
        }
    }

    PythonTlsServer() = default;
    PythonTlsServer(const PythonTlsServer&) = delete;
    PythonTlsServer& operator=(const PythonTlsServer&) = delete;

private:
    FILE* pipe_{nullptr};
    uint16_t port_{0};
    unsigned long pid_{0};
    mghttp_test::ProcessJob job_;
    bool job_assigned_{false};
};

inline megohttp::TlsConfig make_config(const char* hostname, const char* ca) {
    megohttp::TlsConfig c;
    c.hostname = megohttp::string(hostname);
    if (ca) {
        const std::string full = fixture_path(ca);
        c.ca_file = megohttp::string(full.data(), full.size());
    }
    // TlsConfig leaves alpn_protocols unset on purpose: the library must not
    // offer a protocol the caller did not ask for. These tests are HTTP-shaped,
    // so they opt in explicitly (an engaged list, not the scenario default).
    c.alpn_protocols = std::vector<megohttp::string>{megohttp::string("http/1.1")};
    return c;
}

struct HandshakeOutcome {
    std::atomic<bool> called{false};
    std::atomic<bool> ok{false};
    std::atomic<int> code{0};
    std::atomic<int> phase{0};
    std::string protocol;
    std::string alpn;
};

// Owns both halves of a handshake attempt: the fixture stream (and therefore its
// loop thread) and the TLS layer on top of it. Callers that need to drive the
// stream afterwards do it through raw->post(), never from the test thread.
struct TlsHarness {
    std::shared_ptr<PlainSocketStream> raw;
    std::shared_ptr<megohttp::TlsStream> tls;
};

inline TlsHarness handshake(const megohttp::TlsConfig& cfg, uint16_t port,
                            HandshakeOutcome* out) {
    auto raw = std::make_shared<PlainSocketStream>();
    if (!raw->connect_to(port)) {
        out->called = true;
        out->code = static_cast<int>(megohttp::ErrorCode::ConnectFailed);
        out->phase = static_cast<int>(megohttp::ErrorPhase::TcpConnect);
        return TlsHarness{raw, nullptr};
    }
    auto tls = megohttp::make_tls_stream(raw, cfg);
    raw->post([out, tls] {
        tls->start([out, tls](megohttp::VoidResult r) {
            out->ok = static_cast<bool>(r);
            if (!r) {
                out->code = static_cast<int>(r.error().code());
                out->phase = static_cast<int>(r.error().phase());
            } else {
                const megohttp::string_view proto = tls->tls_protocol();
                const megohttp::string alpn_s = tls->negotiated_alpn();
                out->protocol.assign(proto.data(), static_cast<size_t>(proto.size()));
                out->alpn.assign(alpn_s.data(), static_cast<size_t>(alpn_s.size()));
            }
            out->called = true;
        });
    });
    wait_until([&] { return out->called.load(); });
    return TlsHarness{raw, tls};
}

} // namespace tls_test_support

#endif // MEGOHTTP_TLS_TEST_SUPPORT_HPP_INCLUDED
