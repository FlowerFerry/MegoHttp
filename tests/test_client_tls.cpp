// S4 Client integration: an https:// request runs end to end over TLS.
//
// This is the item that makes the TLS work count: without it the TLS layer is
// only exercised by its own unit tests and no real HTTP request ever uses it.
#include <megohttp/config.hpp>
#include <megohttp/client.hpp>
#include <megohttp/request.hpp>
#include <megohttp/response.hpp>

#include <catch2/catch_test_macros.hpp>

#if MGHTTP_TLS_NONE

TEST_CASE("client refuses https when built without a TLS backend", "[tls][client]") {
    megohttp::Client c;
    megohttp::Request req(megohttp::Method::Get,
                          megohttp::string("https://127.0.0.1:1/"));
    auto r = c.request_sync(req);
    REQUIRE(!r);
    CHECK(r.error().code() == megohttp::ErrorCode::TlsNotEnabled);
}

#else

#include <atomic>
#include <chrono>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <functional>
#include <memory>
#include <string>
#include <thread>

#include "process_job.hpp"

// The HTTPS fixture spawns a Python server through popen(). The process helpers
// are Windows-specific, so the POSIX spellings keep this TU buildable on Linux
// (compiled there, not run).
#if defined(_WIN32)
#   define MGHTTP_TEST_POPEN _popen
#   define MGHTTP_TEST_PCLOSE _pclose
#   define MGHTTP_TEST_GETPID() static_cast<unsigned long>(GetCurrentProcessId())
#else
#   include <unistd.h>
#   define MGHTTP_TEST_POPEN popen
#   define MGHTTP_TEST_PCLOSE pclose
#   define MGHTTP_TEST_GETPID() static_cast<unsigned long>(::getpid())
#endif

using namespace megohttp;

namespace {

bool wait_until(std::function<bool()> pred, int max_ms = 15000) {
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

// Runs the local HTTPS server and reports the port it bound to.
class HttpsServer {
public:
    bool start(const char* cert, const char* key, const char* extra = "") {
        std::string cmd = MEGHTTP_PYTHON " \"";
        cmd += MEGOHTTP_TESTS_DIR;
        cmd += "/https_test_server.py\" \"" + fixture_path(cert) + "\" \"" +
               fixture_path(key) + "\" ";
        // Lets the server exit if this test binary is force-killed: its
        // destructor never runs in that case.
        cmd += " --parent-pid ";
        cmd += std::to_string(MGHTTP_TEST_GETPID());
        cmd += " ";
        cmd += extra;
        pipe_ = MGHTTP_TEST_POPEN(cmd.c_str(), "r");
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

    ~HttpsServer() {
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
        // POSIX has no job object: kill the child by the pid from the READY
        // banner, otherwise pclose() waits for a server that never exits.
        if (pid_ != 0) {
            mghttp_test::terminate_child(pid_);
            pid_ = 0;
        }
        if (pipe_) {
            MGHTTP_TEST_PCLOSE(pipe_);
            pipe_ = nullptr;
        }
    }

    HttpsServer() = default;
    HttpsServer(const HttpsServer&) = delete;
    HttpsServer& operator=(const HttpsServer&) = delete;

private:
    FILE* pipe_{nullptr};
    uint16_t port_{0};
    unsigned long pid_{0};
    mghttp_test::ProcessJob job_;
    bool job_assigned_{false};
};

ClientOptions https_options(uint16_t port) {
    ClientOptions opt;
    const std::string ca = fixture_path("ca.pem");
    opt.tls.ca_file = string(ca.data(), ca.size());
    // The certificate covers "localhost"; connect to it by that name so the
    // DNS lookup and the identity check agree.
    (void)port;
    return opt;
}

std::string url_for(uint16_t port, const char* path = "/") {
    std::string u = "https://localhost:";
    u += std::to_string(port);
    u += path;
    return u;
}

string to_s(const std::string& s) { return string(s.data(), s.size()); }

} // namespace

TEST_CASE("client performs an https GET end to end", "[tls][client]") {
    HttpsServer srv;
    REQUIRE(srv.start("server-cert.pem", "server-key.pem"));

    Client c(https_options(srv.port()));
    const std::string url = url_for(srv.port());
    Request req(Method::Get, to_s(url));

    auto r = c.request_sync(req);
    REQUIRE(r);
    CHECK(r.value().head().status_code == 200);
    CHECK(r.value().body_text() == string_view("hello over https"));
}

TEST_CASE("client surfaces a certificate failure as TlsCertificateInvalid", "[tls][client]") {
    HttpsServer srv;
    // Server presents a certificate from a CA the client does not trust.
    REQUIRE(srv.start("untrusted-cert.pem", "untrusted-key.pem"));

    Client c(https_options(srv.port()));   // trusts ca.pem only
    Request req(Method::Get, to_s(url_for(srv.port())));

    auto r = c.request_sync(req);
    REQUIRE(!r);
    CHECK(r.error().code() == ErrorCode::TlsCertificateInvalid);
    CHECK(r.error().phase() == ErrorPhase::TargetTls);
}

TEST_CASE("client surfaces a hostname mismatch separately", "[tls][client]") {
    HttpsServer srv;
    REQUIRE(srv.start("wrongname-cert.pem", "wrongname-key.pem"));

    Client c(https_options(srv.port()));
    Request req(Method::Get, to_s(url_for(srv.port())));

    auto r = c.request_sync(req);
    REQUIRE(!r);
    CHECK(r.error().code() == ErrorCode::TlsHostnameMismatch);
}

TEST_CASE("client does not silently downgrade https to http", "[tls][client]") {
    HttpsServer srv;
    REQUIRE(srv.start("server-cert.pem", "server-key.pem"));

    // No CA configured: the default trust store does not know the test CA, so
    // the request must fail rather than go out in the clear.
    ClientOptions opt;
    Client c(opt);
    Request req(Method::Get, to_s(url_for(srv.port())));

    auto r = c.request_sync(req);
    REQUIRE(!r);
    CHECK(r.error().phase() == ErrorPhase::TargetTls);
}

TEST_CASE("client validates a certificate signed by an intermediate CA",
          "[tls][client][chain]") {
    // Server presents leaf + intermediate; client trusts only the root.
    // The TLS backend must build the chain leaf -> intermediate -> root to
    // succeed.
    HttpsServer srv;
    REQUIRE(srv.start("intermediate-server-fullchain.pem",
                      "intermediate-server-key.pem"));

    TlsConfig tls;
    tls.hostname = string("localhost");
    // Trust only the root CA; the intermediate is NOT in this file, so the
    // backend must use the intermediate the server sent.
    const std::string ca = fixture_path("ca.pem");
    tls.ca_file = string(ca.data(), ca.size());
    tls.alpn_protocols.push_back(string("http/1.1"));

    ClientOptions opt;
    opt.tls = std::move(tls);
    Client c(opt);
    Request req(Method::Get, to_s(url_for(srv.port())));

    auto r = c.request_sync(req);
    REQUIRE(r);
    CHECK(r.value().head().status_code == 200);
}

TEST_CASE("handshake timeout aborts a stalled server", "[tls][client][timeout]") {
    // The server accepts the TCP connection but then waits 30 s before ever
    // touching TLS. Nothing but a bounded connection stage can escape this:
    // TCP succeeded, so a per-TCP timeout is not in play.
    HttpsServer srv;
    REQUIRE(srv.start("server-cert.pem", "server-key.pem",
                      "--handshake-delay 30"));

    TlsConfig tls;
    tls.hostname = string("localhost");
    const std::string ca = fixture_path("ca.pem");
    tls.ca_file = string(ca.data(), ca.size());

    ClientOptions opt;
    opt.tls = std::move(tls);
    // connect_timeout covers DNS + TCP + target TLS. total_timeout stays off so
    // this test cannot pass on the general backstop instead of the stage
    // deadline (S5.8-01).
    opt.connect_timeout = std::chrono::milliseconds(500);
    opt.total_timeout = std::chrono::milliseconds(0);
    Client c(opt);
    Request req(Method::Get, to_s(url_for(srv.port())));

    const auto t0 = std::chrono::steady_clock::now();
    auto r = c.request_sync(req);
    const auto elapsed = std::chrono::duration_cast<std::chrono::milliseconds>(
        std::chrono::steady_clock::now() - t0);
    REQUIRE(!r);
    // The phase is now pinned rather than accepted as "one of several": the
    // connection stage reports the handshake it was actually in.
    CHECK(r.error().code() == ErrorCode::TimeoutConnect);
    CHECK(r.error().phase() == ErrorPhase::TargetTls);
    // Fired well before the 30 s stall would have ended.
    CHECK(elapsed < std::chrono::milliseconds(5000));
}

#endif // MGHTTP_TLS_NONE
