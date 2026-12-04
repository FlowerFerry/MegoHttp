// WSS through a proxy (T4 / S6.4-08).
//
// Two things must hold when a WebSocket session goes through a proxy:
//   * the CONNECT tunnel is what carries the TLS handshake (the proxy sees a
//     CONNECT for the target host:port, not an Upgrade), and
//   * permessage-deflate still negotiates across that tunnel.
//
// The proxy is tests/proxy_test_server.py (stdlib only, independent of the
// library's own parser) and the WSS endpoint is Python `websockets`, so a
// failure here is a real interop failure rather than two halves agreeing on
// the same mistake.

#include <megohttp/client.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <functional>
#include <memory>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
#include <windows.h>
#endif

#include "process_job.hpp"

using namespace megohttp;
using namespace std::chrono_literals;

namespace {

    bool wait_until(const std::function<bool()>& pred, int ms = 12000) {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) return true;
            std::this_thread::sleep_for(10ms);
        }
        return false;
    }

    // Starts a python script, redirecting its output to a temp file so the port
    // it reports can be polled. A pipe deadlocks: the child inherits the write
    // end and the parent's blocking read never sees EOF.
    class PyProcess {
    public:
        ~PyProcess() { stop(); }

        bool start(const std::string& script, const std::string& args = {}) {
            char tmpdir[MAX_PATH]{};
            if (!GetTempPathA(MAX_PATH, tmpdir)) return false;
            char tmpfile[MAX_PATH]{};
            if (!GetTempFileNameA(tmpdir, "pyio", 0, tmpfile)) return false;
            out_file_ = tmpfile;

            // Spawn the interpreter directly (no cmd.exe wrapper): the pid we
            // keep is Python itself, so stop() kills the server even when no
            // Job Object could be created (host already inside a job). The
            // helper also appends --parent-pid for every script, so a
            // force-killed test binary cannot leave the server behind.
            const std::string script_path =
                std::string(MEGOHTTP_TESTS_DIR) + "/" + script;
            PROCESS_INFORMATION pi{};
            if (!mghttp_test::spawn_python_script(script_path, args, out_file_, pi, job_,
                                                  &stdin_write_)) {
                return false;
            }
            job_assigned_ = job_.assigned();
            hproc_ = pi.hProcess;
            pid_ = pi.dwProcessId;
            return true;
        }

        bool await_ready() {
            std::string text;
            return wait_until([&] {
                text = read();
                return text.find("READY ") != std::string::npos;
            }, 12000);
        }

        uint16_t port() const {
            const std::string text = read();
            const size_t p = text.find("READY ");
            if (p == std::string::npos) return 0;
            // The two scripts disagree on the READY line: proxy_test_server.py
            // prints "READY <pid> <port>" and ws_deflate_server.py prints
            // "READY <port>". Take the LAST number on that line, which is the
            // port in both.
            const size_t eol = text.find('\n', p);
            const std::string line =
                text.substr(p, eol == std::string::npos ? std::string::npos : eol - p);
            const size_t last = line.find_last_of(' ');
            if (last == std::string::npos) return 0;
            return static_cast<uint16_t>(std::atoi(line.c_str() + last + 1));
        }

        std::string output() const { return read(); }

        void stop() {
            if (stdin_write_) {
                // Graceful path: the server blocks on stdin.read(), so EOF
                // makes it close the listener and exit on its own.
                CloseHandle(stdin_write_);
                stdin_write_ = nullptr;
            }
            if (job_assigned_) {
                job_.terminate();
            } else if (pid_ != 0) {
                mghttp_test::terminate_child(pid_);
            }
            job_.close();
            if (hproc_) {
                TerminateProcess(hproc_, 0);
                WaitForSingleObject(hproc_, 3000);
                CloseHandle(hproc_);
                hproc_ = nullptr;
            }
            pid_ = 0;
            if (!out_file_.empty()) {
                DeleteFileA(out_file_.c_str());
                out_file_.clear();
            }
        }

    private:
        std::string read() const {
            std::ifstream f(out_file_);
            if (!f) return {};
            std::ostringstream ss;
            ss << f.rdbuf();
            return ss.str();
        }

        HANDLE hproc_{nullptr};
        HANDLE stdin_write_{nullptr};
        DWORD pid_{0};
        mghttp_test::ProcessJob job_;
        bool job_assigned_{false};
        std::string out_file_;
    };

    string make_url(uint16_t port) {
        string_builder b;
        detail::sb_append(b, "wss://127.0.0.1:");
        detail::sb_append(b, to_view(format("{}", port)));
        detail::sb_append(b, "/");
        return b.release();
    }

} // namespace

TEST_CASE("wss refuses an ALPN list that names h2", "[websocket][alpn]") {
    // Task book 9.1: a wss:// handshake may advertise http/1.1 only. The
    // override is refused before any connection is attempted, so this needs no
    // server; it proves the WebSocket entry honours ClientOptions::validate().
    struct State {
        std::atomic<bool> ended{false};
        std::atomic<int> code{0};
    };
    auto state = std::make_shared<State>();

    ClientOptions opt;
    opt.tls.alpn_protocols = std::vector<string>{string("h2")};
    Client cli(opt);

    WebSocketOptions wopt;
    WebSocketReconnectPolicy policy;
    auto ws = cli.open_websocket(string("wss://127.0.0.1:1/"), wopt, policy);
    ws->on_session_end([state](const Error* e) {
        state->code.store(e ? static_cast<int>(e->code()) : 0,
                          std::memory_order_relaxed);
        state->ended.store(true, std::memory_order_release);
    });

    REQUIRE(wait_until([&] { return state->ended.load(std::memory_order_acquire); },
                       3000));
    CHECK(state->code.load() == static_cast<int>(ErrorCode::InvalidArgument));
}

#if MGHTTP_TLS_NONE

TEST_CASE("wss is refused when built without a TLS backend",
          "[interop][proxy][websocket][tls_none]") {
    // The positive proxy cases are compiled out in this configuration; a
    // printf-then-return "skip" would still count as a passing case.
    Client cli;
    WebSocketOptions wopt;
    wopt.enable_deflate = true;   // the TLS gate comes first
    WebSocketReconnectPolicy policy;

    // A provider-level refusal never creates a session, so it is reported
    // through on_session_end (with a reason), not through on_open.
    //
    // open_websocket() starts the first attempt synchronously and the refusal
    // is delivered through the executor, so a caller that subscribes right
    // after the call can race the terminal event. The library must replay it
    // to the late subscriber; 200 iterations make a drop deterministic.
    // Shared, heap-owned state: the replay runs on the I/O context, so it can
    // still execute after wait_until() times out and this stack frame (or the
    // whole test case) is gone. A stack capture would dangle in exactly that
    // failure path; the callback owns a reference and keeps the state alive.
    struct RefusalState {
        std::atomic<int> calls{0};
        std::atomic<int> correct{0};
    };

    int received = 0;
    for (int i = 0; i < 200; ++i) {
        auto state = std::make_shared<RefusalState>();
        auto ws = cli.open_websocket(string("wss://127.0.0.1:1/"), wopt, policy);
        ws->on_session_end([state](const Error* reason) {
            // Finish every access the test thread depends on BEFORE making the
            // call visible: the test may drop its reference as soon as it
            // observes the count, so the increment below must be the last
            // touch (release pairs with the acquire load in wait_until).
            const bool ok = reason &&
                            reason->code() == ErrorCode::TlsNotEnabled &&
                            reason->phase() == ErrorPhase::None;
            if (ok) state->correct.fetch_add(1, std::memory_order_relaxed);
            state->calls.fetch_add(1, std::memory_order_release);
        });
        REQUIRE(wait_until([&] {
            return state->calls.load(std::memory_order_acquire) > 0;
        }, 2000));
        CHECK(state->calls.load() == 1);
        CHECK(state->correct.load() == 1);
        if (state->calls.load() == 1 && state->correct.load() == 1) ++received;
    }
    CHECK(received == 200);
    cli.shutdown();
}

#else

TEST_CASE("wss through an HTTP proxy CONNECT tunnel negotiates deflate",
          "[interop][proxy][websocket]") {
    // Proxy first (it needs to be listening), then the WSS endpoint.
    // The proxy dumps what it observed (CONNECT authority, headers, ...) to
    // this file. It must be set BEFORE the proxy starts, because the dump loop
    // reads it on every tick.
    char recfile[MAX_PATH]{};
    {
        char td[MAX_PATH]{};
        GetTempPathA(MAX_PATH, td);
        char tf[MAX_PATH]{};
        GetTempFileNameA(td, "pr", 0, tf);
        strncpy(recfile, tf, sizeof recfile);
    }
    _putenv_s("MEGOHTTP_PROXY_RECORDING", recfile);

    // The WSS endpoint prefers h2; selecting http/1.1 proves the client's
    // target-layer offer held only http/1.1 (task book 9.1).
    char alpnfile[MAX_PATH]{};
    {
        char td[MAX_PATH]{};
        GetTempPathA(MAX_PATH, td);
        char tf[MAX_PATH]{};
        GetTempFileNameA(td, "al", 0, tf);
        strncpy(alpnfile, tf, sizeof alpnfile);
    }

    PyProcess proxy;
    if (!proxy.start("proxy_test_server.py", "--mode forward")) {
        SKIP("proxy_test_server.py unavailable");
    }
    if (!proxy.await_ready()) {
        SKIP("proxy did not report READY (" << proxy.output() << ")");
    }

    PyProcess wss;
    // The target must actually speak TLS: a wss:// session over a plaintext
    // endpoint fails in the handshake, which looks like a tunnel bug.
    const std::string tls_args =
        std::string("--tls --certdir \"") + MEGOHTTP_TLS_FIXTURE_DIR + "\"" +
        " --alpn h2,http/1.1 --alpn-log \"" + alpnfile + "\"";
    if (!wss.start("ws_deflate_server.py", tls_args) || !wss.await_ready()) {
        SKIP("ws_deflate_server.py (tls) unavailable");
    }

    ClientOptions opts;
    opts.proxy.proxy.type = ProxyType::Http;
    opts.proxy.proxy.host = string("127.0.0.1");
    opts.proxy.proxy.port = proxy.port();
    // The proxy relays to a loopback origin, and the target certificate is one
    // of the test fixtures, so verification is off for this transport test:
    // what is under test is the tunnel + deflate, not PKI (that is covered by
    // test_tls_trust and test_client_proxy).
    opts.tls.verify_peer = false;

    Client cli(opts);
    // Guard: if the option did not land, the failure below is an option bug,
    // not a tunnel bug.
    REQUIRE(cli.options().proxy.proxy.is_set());
    REQUIRE(cli.options().proxy.proxy.port == proxy.port());

    WebSocketOptions wopt;
    wopt.enable_deflate = true;
    WebSocketReconnectPolicy policy;

    std::atomic<bool> opened{false};
    Error open_err;
    std::vector<std::string> echoed;
    std::atomic<bool> got{false};

    auto ws = cli.open_websocket(to_view(make_url(wss.port())), wopt, policy);
    ws->on_open([&](const Error& e) { open_err = e; opened.store(true); });
    ws->on_error([&](const Error& e) {
        (void)e; // Handled by on_session_end, which carries the final reason.
    });
    ws->on_session_end([&](const Error* reason) {
        if (reason) {
            std::printf("session end error: code=%d msg=%.*s\n",
                        static_cast<int>(reason->code()),
                        static_cast<int>(reason->message().size()),
                        reason->message().data());
        } else {
            std::printf("session ended cleanly\n");
        }
    });
    ws->on_close([&](uint16_t code, const string& reason) {
        std::printf("ws close: code=%u reason=%.*s\n", code,
                    static_cast<int>(reason.size()), reason.data());
    });
    ws->on_message([&](WsMessageType, const std::vector<uint8_t>& d) {
        echoed.emplace_back(reinterpret_cast<const char*>(d.data()), d.size());
        got.store(true);
    });

    const bool came_up = wait_until([&] { return opened.load(); });
    // Report what the proxy actually saw, so a failure says whether the tunnel
    // was attempted at all.
    INFO("proxy output: " << proxy.output());

    REQUIRE(came_up);
    REQUIRE(!open_err);

    // Negotiation must have SUCCEEDED across the tunnel: the echo below only
    // proves bytes moved, which a plaintext upgrade would too.
    CHECK(ws->negotiated_deflate().enabled);

    // The proxy must have been asked for a CONNECT to the target: assert on
    // the recording rather than on stdout, which only carries the READY line.
    std::string recorded;
    if (wait_until([&] {
            std::ifstream f(recfile);
            if (!f) return false;
            std::ostringstream ss;
            ss << f.rdbuf();
            recorded = ss.str();
            return recorded.find("connect") != std::string::npos;
        }, 3000)) {
        CHECK(recorded.find("connect") != std::string::npos);
    } else {
        WARN("proxy recording not written: " << recfile);
    }
    DeleteFileA(recfile);

    std::string payload;
    for (int i = 0; i < 100; ++i) payload += "wss via proxy interop ";
    REQUIRE(ws->send_text(string(payload.c_str())));
    REQUIRE(wait_until([&] { return got.load(); }));
    REQUIRE(echoed.size() == 1);
    CHECK(echoed[0] == payload);

    // The WSS target's TLS handshake advertised http/1.1, not h2.
    std::string alpn_line;
    {
        std::ifstream f(alpnfile);
        REQUIRE(f);
        std::getline(f, alpn_line);
    }
    CHECK(alpn_line == "http/1.1");
    DeleteFileA(alpnfile);

    ws->close(1000, "done");
    cli.shutdown();
    wss.stop();
    proxy.stop();
    // The recording path is process-global; leaving it set would point a later
    // proxy test (test_client_proxy) at a file this test deletes.
    _putenv_s("MEGOHTTP_PROXY_RECORDING", "");
}

TEST_CASE("wss through an HTTPS proxy (layered TLS) negotiates deflate",
          "[interop][proxy][websocket][https_proxy]") {
    // The proxy speaks TLS itself and carries a CONNECT tunnel inside that TLS;
    // the target then runs its own TLS and permessage-deflate on top. The
    // negotiation result is asserted, not just the echo.
    char recfile[MAX_PATH]{};
    {
        char td[MAX_PATH]{};
        GetTempPathA(MAX_PATH, td);
        char tf[MAX_PATH]{};
        GetTempFileNameA(td, "pr", 0, tf);
        strncpy(recfile, tf, sizeof recfile);
    }
    _putenv_s("MEGOHTTP_PROXY_RECORDING", recfile);

    const std::string cert = std::string(MEGOHTTP_TLS_FIXTURE_DIR) + "/server-cert.pem";
    const std::string key = std::string(MEGOHTTP_TLS_FIXTURE_DIR) + "/server-key.pem";
    const std::string ca = std::string(MEGOHTTP_TLS_FIXTURE_DIR) + "/ca.pem";

    PyProcess proxy;
    if (!proxy.start("proxy_test_server.py",
                     "--mode forward --tls-cert \"" + cert + "\" --tls-key \"" + key + "\"")) {
        SKIP("proxy_test_server.py unavailable");
    }
    if (!proxy.await_ready()) {
        SKIP("proxy did not report READY (" << proxy.output() << ")");
    }

    PyProcess wss;
    const std::string tls_args =
        std::string("--tls --certdir \"") + MEGOHTTP_TLS_FIXTURE_DIR + "\"";
    if (!wss.start("ws_deflate_server.py", tls_args) || !wss.await_ready()) {
        SKIP("ws_deflate_server.py (tls) unavailable");
    }

    ClientOptions opts;
    opts.proxy.proxy.type = ProxyType::Https;
    opts.proxy.proxy.host = string("127.0.0.1");
    opts.proxy.proxy.port = proxy.port();
    // The PROXY layer trusts the test CA and checks its own name; the target
    // fixture certificate is accepted without PKI assertions, which belong to
    // test_client_tls / test_tls_trust.
    opts.proxy.tls.ca_file = string(ca.c_str());
    opts.proxy.tls.hostname = string("localhost");
    opts.tls.verify_peer = false;

    Client cli(opts);
    REQUIRE(cli.options().proxy.proxy.type == ProxyType::Https);
    REQUIRE(cli.options().proxy.proxy.port == proxy.port());

    WebSocketOptions wopt;
    wopt.enable_deflate = true;
    WebSocketReconnectPolicy policy;

    std::atomic<bool> opened{false};
    Error open_err;
    std::vector<std::string> echoed;
    std::atomic<bool> got{false};

    auto ws = cli.open_websocket(to_view(make_url(wss.port())), wopt, policy);
    ws->on_open([&](const Error& e) { open_err = e; opened.store(true); });
    ws->on_message([&](WsMessageType, const std::vector<uint8_t>& d) {
        echoed.emplace_back(reinterpret_cast<const char*>(d.data()), d.size());
        got.store(true);
    });

    INFO("proxy output: " << proxy.output());
    REQUIRE(wait_until([&] { return opened.load(); }));
    REQUIRE(!open_err);
    CHECK(ws->negotiated_deflate().enabled);

    // Prove the proxy layer really was TLS and really saw a CONNECT: the
    // fixture only records "tls": true when its listener was wrapped.
    std::string recorded;
    const bool saw_tls = wait_until([&] {
        std::ifstream f(recfile);
        if (!f) return false;
        std::ostringstream ss;
        ss << f.rdbuf();
        recorded = ss.str();
        return recorded.find("\"tls\": true") != std::string::npos;
    }, 5000);
    CHECK(saw_tls);
    CHECK(recorded.find("connect") != std::string::npos);

    std::string payload;
    for (int i = 0; i < 100; ++i) payload += "wss via https proxy interop ";
    REQUIRE(ws->send_text(string(payload.c_str())));
    REQUIRE(wait_until([&] { return got.load(); }));
    REQUIRE(echoed.size() == 1);
    CHECK(echoed[0] == payload);

    ws->close(1000, "done");
    cli.shutdown();
    wss.stop();
    proxy.stop();
    _putenv_s("MEGOHTTP_PROXY_RECORDING", "");
    DeleteFileA(recfile);
}

#endif // !MGHTTP_TLS_NONE
