// SSE session integration test (task book 11, S6.1 reconnect).
//
// A local server that sends events, then drops the connection. The session must
// reconnect, send Last-Event-ID, and keep delivering.

#include <megohttp/client.hpp>
#include <megohttp/sse_session.hpp>

#include <catch2/catch_test_macros.hpp>

#include <atomic>
#include <mutex>
#include <chrono>
#include <cstring>
#include <functional>
#include <string>
#include <thread>
#include <vector>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#pragma comment(lib, "ws2_32.lib")
using sock_t = SOCKET;
const sock_t kBadSock = INVALID_SOCKET;
inline void sock_close(sock_t s) { ::closesocket(s); }
inline bool sock_init() {
    static bool once = [] {
        WSADATA w{};
        return WSAStartup(MAKEWORD(2, 2), &w) == 0;
    }();
    return once;
}
#else
#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>
#include <unistd.h>
using sock_t = int;
const sock_t kBadSock = -1;
inline void sock_close(sock_t s) { ::close(s); }
inline bool sock_init() { return true; }
#endif

using namespace megohttp;
using namespace std::chrono_literals;

namespace {

    bool wait_until(const std::function<bool()>& pred, int ms = 4000) {
        const auto deadline = std::chrono::steady_clock::now() +
                              std::chrono::milliseconds(ms);
        while (std::chrono::steady_clock::now() < deadline) {
            if (pred()) return true;
            std::this_thread::sleep_for(5ms);
        }
        return false;
    }

    std::string lower(std::string s) {
        for (char& c : s) c = static_cast<char>(::tolower(static_cast<unsigned char>(c)));
        return s;
    }

    std::string header_value(const std::string& head, const std::string& name) {
        const std::string lh = lower(head);
        const std::string needle = lower(name) + ":";
        size_t pos = lh.find(needle);
        if (pos == std::string::npos) return {};
        size_t vs = pos + needle.size();
        size_t ve = head.find("\r\n", vs);
        if (ve == std::string::npos) return {};
        while (vs < ve && (head[vs] == ' ' || head[vs] == '\t')) ++vs;
        return head.substr(vs, ve - vs);
    }

    // Serves N sequential SSE connections. The first one sends its events then
    // closes; a reconnect must arrive with Last-Event-ID set.
    class SseDroppingServer {
    public:
        struct Reply {
            std::string status_line{"HTTP/1.1 200 OK"};
            std::string body;
            bool close_after{true};
            std::vector<std::string> extra_headers;
        };

        ~SseDroppingServer() { stop(); }

        bool start(std::vector<Reply> replies) {
            replies_ = std::move(replies);
            ls_ = ::socket(AF_INET, SOCK_STREAM, 0);
            if (ls_ == kBadSock) return false;
            int one = 1;
            setsockopt(ls_, SOL_SOCKET, SO_REUSEADDR,
                       reinterpret_cast<const char*>(&one), sizeof one);
            sockaddr_in a{};
            a.sin_family = AF_INET;
            a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
            a.sin_port = 0;
            if (::bind(ls_, reinterpret_cast<sockaddr*>(&a), sizeof a) != 0) {
                sock_close(ls_); ls_ = kBadSock; return false;
            }
            if (::listen(ls_, 8) != 0) { sock_close(ls_); ls_ = kBadSock; return false; }
            socklen_t al = sizeof a;
            getsockname(ls_, reinterpret_cast<sockaddr*>(&a), &al);
            port_ = ntohs(a.sin_port);
            running_ = true;
            th_ = std::thread([this] { serve(); });
            std::this_thread::sleep_for(50ms);
            return true;
        }

        void stop() {
            running_ = false;
            if (ls_ != kBadSock) {
#if !defined(_WIN32)
                ::shutdown(ls_, SHUT_RDWR);
#endif
                sock_close(ls_);
            }
            if (th_.joinable()) th_.join();
            ls_ = kBadSock;
        }

        uint16_t port() const { return port_; }
        size_t connections() const { return connections_; }
        std::vector<std::string> request_heads() const {
            std::lock_guard<std::mutex> lock(heads_mutex_);
            return heads_;
        }

    private:
        void serve() {
            size_t idx = 0;
            while (running_) {
                sockaddr_in ca{};
                socklen_t cl = sizeof ca;
                sock_t c = ::accept(ls_, reinterpret_cast<sockaddr*>(&ca), &cl);
                if (c == kBadSock) return;
                ++connections_;

                std::string head;
                char buf[4096];
                while (head.find("\r\n\r\n") == std::string::npos) {
                    int n = static_cast<int>(::recv(c, buf, sizeof buf, 0));
                    if (n <= 0) break;
                    head.append(buf, static_cast<size_t>(n));
                }
                if (head.find("\r\n\r\n") == std::string::npos) {
                    sock_close(c);
                    continue;
                }
                {
                    std::lock_guard<std::mutex> lock(heads_mutex_);
                    heads_.push_back(std::move(head));
                }

                const Reply& r = replies_[idx < replies_.size() ? idx : replies_.size() - 1];
                ++idx;

                std::string resp = r.status_line + "\r\n";
                resp += "Content-Type: text/event-stream\r\n";
                for (const auto& h : r.extra_headers) resp += h + "\r\n";
                if (!r.close_after) {
                    resp += "Connection: keep-alive\r\n";
                } else {
                    resp += "Connection: close\r\n";
                }
                resp += "Content-Length: " + std::to_string(r.body.size()) + "\r\n\r\n";
                resp += r.body;
                ::send(c, resp.data(), static_cast<int>(resp.size()), 0);
                sock_close(c);

                if (idx >= replies_.size() && running_) {
                    // Keep the accept loop alive so a late reconnect is recorded
                    // rather than refused (which would look like a network error).
                    std::this_thread::sleep_for(20ms);
                }
            }
        }

        sock_t ls_{kBadSock};
        uint16_t port_{0};
        std::atomic<bool> running_{false};
        std::thread th_;
        std::vector<Reply> replies_;
        std::atomic<size_t> connections_{0};
        mutable std::mutex heads_mutex_;
        std::vector<std::string> heads_;
    };

} // namespace

TEST_CASE("sse session manages requests and backoff work", "[sse][session][lifecycle]") {
    struct TestTimer : Timer {
        bool stopped{false};
        void cancel() override { stopped = true; }
        bool is_cancelled() const noexcept override { return stopped; }
    };
    struct Loop : Executor {
        std::vector<std::function<void()>> jobs;
        std::shared_ptr<TestTimer> timer;
        std::function<void()> fire;
        void post(std::function<void()> fn) override { jobs.push_back(std::move(fn)); }
        void drain() {
            while (!jobs.empty()) {
                auto batch = std::move(jobs);
                jobs.clear();
                for (auto& fn : batch) fn();
            }
        }
        bool is_in_loop_thread() const noexcept override { return true; }
        TimePoint now() const noexcept override { return Clock::now(); }
        std::shared_ptr<Timer> schedule_after(megohttp::Duration, std::function<void()> fn) override {
            fire = std::move(fn);
            return timer = std::make_shared<TestTimer>();
        }
    };
    auto loop = std::make_shared<Loop>();
    Request req(Method::Get, "http://events.test/");
    SseReconnectPolicy policy;
    policy.auto_reconnect = true;
    SECTION("in flight") {
        struct Parked : Resolver {
            std::shared_ptr<CancelState> state;
            const char* name() const noexcept override { return "parked"; }
            CancelHandle resolve(string, uint16_t, Callback) override {
                state = std::make_shared<CancelState>();
                return CancelHandle(state);
            }
        };
        auto dns = std::make_shared<Parked>();
        ClientOptions opts;
        opts.executor = loop;
        opts.resolver = dns;
        opts.dns_timeout = opts.connect_timeout = 0ms;
        Client client(opts);
        auto session = client.request_sse(req, policy);
        session->start();
        loop->drain();
        REQUIRE(dns->state);
        REQUIRE_FALSE(dns->state->is_cancelled());
        session->cancel();
        loop->drain();
        CHECK(dns->state->is_cancelled());
        client.shutdown();
        loop->drain();
    }
    SECTION("absent id preserves the resume header, empty id clears it") {
        req.headers().set("Last-Event-ID", "seed");
        std::vector<Request> sent;
        SseSession::RequestSubmitter submit = [&](Request r, auto done) {
            sent.push_back(r);
            SseEvent event;
            if (sent.size() == 1) event.id = string("42");
            if (sent.size() == 3) event.id = string{};
            (*r.sse_callback())(event);
            done(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive, string("drop")});
        };
        auto session = std::make_shared<SseSession>(loop, submit, req, policy);
        session->start();
        for (int i = 0; i < 3; ++i) {
            auto fire = std::move(loop->fire);
            REQUIRE(fire);
            fire();
        }
        REQUIRE(sent.size() == 4);
        CHECK(sent[0].headers().get("Last-Event-ID").value_or("") == "seed");
        CHECK(sent[1].headers().get("Last-Event-ID").value_or("") == "42");
        CHECK(sent[2].headers().get("Last-Event-ID").value_or("") == "42");
        CHECK_FALSE(sent[3].headers().get("Last-Event-ID"));
        CHECK_FALSE(session->last_event_id());
        session->cancel();
    }
    SECTION("stack-owned session accepts callbacks and ignores late delivery") {
        std::vector<Request> sent;
        std::function<void(Result<Response>)> finish;
        int events = 0, completed = 0;
        {
            SseSession session(loop, [&](Request r, auto done) {
                sent.push_back(std::move(r));
                finish = std::move(done);
            }, req, policy);
            session.on_event([&](const SseEvent&) { ++events; });
            session.on_complete([&] { ++completed; });
            session.start();
            REQUIRE(sent.size() == 1);
            (*sent[0].sse_callback())(SseEvent{});
            CHECK(events == 1);
            finish(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive, string("drop")});
            REQUIRE(loop->fire);
            auto reconnect = std::move(loop->fire);
            reconnect();
            REQUIRE(sent.size() == 2);
            finish(Error{ErrorCode::Cancelled, ErrorPhase::None, string("stop")});
            CHECK_FALSE(session.is_active());
            CHECK(completed == 1);
        }
        (*sent.back().sse_callback())(SseEvent{});
        finish(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive, string("late")});
        CHECK(events == 1);
        CHECK(completed == 1);
    }
    SECTION("SSE suppresses the client total deadline but ordinary requests keep it") {
        struct Parked : Resolver {
            const char* name() const noexcept override { return "parked"; }
            CancelHandle resolve(string, uint16_t, Callback) override { return {}; }
        };
        ClientOptions opts;
        opts.executor = loop;
        opts.resolver = std::make_shared<Parked>();
        opts.dns_timeout = opts.connect_timeout = 0ms;
        opts.total_timeout = 120ms;
        Client client(opts);
        auto session = client.request_sse(req, policy);
        session->start();
        loop->drain();
        CHECK_FALSE(loop->timer);
        session->cancel();
        loop->drain();
        bool timed_out = false;
        client.request(req, [&](auto r) { timed_out = !r && r.error().code() == ErrorCode::TimeoutTotal; });
        loop->drain();
        REQUIRE(loop->fire);
        loop->fire();
        CHECK(timed_out);
        client.shutdown();
        loop->drain();
    }
    SECTION("pending reconnect with the public void submitter") {
        int calls = 0;
        SseSession::RequestSubmitter submit = [&](Request, auto done) {
            ++calls;
            done(Error{ErrorCode::ConnectionReset, ErrorPhase::Receive, string("drop")});
        };
        auto session = std::make_shared<SseSession>(loop, submit, req, policy);
        session->start();
        REQUIRE(loop->timer);
        session->cancel();
        session->cancel();
        CHECK(loop->timer->is_cancelled());
        std::weak_ptr<SseSession> weak = session;
        session.reset();
        CHECK(weak.expired());
        loop->fire(); // A queued timer handler can still run after cancel.
        CHECK(calls == 1);
    }
}

TEST_CASE("sse session delivers events from one connection", "[sse][session]") {
    sock_init();
    SseDroppingServer srv;
    SseDroppingServer::Reply r;
    r.status_line = "HTTP/1.1 200 OK";
    r.body = "id: 1\ndata: first\n\nid: 2\ndata: second\n\n";
    REQUIRE(srv.start({r}));

    Client client;
    Request req(Method::Get, string("http://127.0.0.1"));
    // Port is only known after start(), so rebuild the URL.
    {
        string_builder b;
        detail::sb_append(b, "http://127.0.0.1:");
        detail::sb_append(b, to_view(format("{}", srv.port())));
        detail::sb_append(b, "/events");
        req.set_url(to_view(b.release()));
    }

    SseReconnectPolicy policy;
    policy.auto_reconnect = false;   // one shot

    auto session = client.request_sse(req, policy);

    std::vector<std::string> events;
    std::atomic<int> completed{0};
    Error err;
    std::mutex m;

    session->on_event([&](const SseEvent& e) {
        std::lock_guard<std::mutex> lk(m);
        events.emplace_back(e.data.data(), e.data.size());
    });
    session->on_error([&](const Error& e) { std::lock_guard<std::mutex> lk(m); err = e; });
    session->on_complete([&] { completed.fetch_add(1); });

    session->start();

    CHECK(wait_until([&] { return completed.load() > 0; }));
    {
        std::lock_guard<std::mutex> lk(m);
        REQUIRE(events.size() == 2);
        CHECK(events[0] == "first");
        CHECK(events[1] == "second");
    }
    // The session ended by EOF without a reconnect policy, so no error.
    CHECK(srv.connections() == 1);

    session->cancel();
    client.shutdown();
    srv.stop();
}

TEST_CASE("sse session reconnects and sends Last-Event-ID", "[sse][session]") {
    sock_init();
    SseDroppingServer srv;

    SseDroppingServer::Reply first;
    first.body = "id: 7\ndata: one\n\nid: 9\ndata: two\n\n";

    SseDroppingServer::Reply second;
    second.body = "id: 10\ndata: three\n\n";

    REQUIRE(srv.start({first, second}));

    Client client;
    Request req(Method::Get, string("http://127.0.0.1"));
    {
        string_builder b;
        detail::sb_append(b, "http://127.0.0.1:");
        detail::sb_append(b, to_view(format("{}", srv.port())));
        detail::sb_append(b, "/events");
        req.set_url(to_view(b.release()));
    }

    SseReconnectPolicy policy;
    policy.auto_reconnect = true;
    policy.backoff.initial_delay = std::chrono::milliseconds(20);
    policy.backoff.max_delay = std::chrono::milliseconds(50);
    policy.backoff.max_attempts = 3;
    policy.backoff.jitter_ratio = 0.0;

    auto session = client.request_sse(req, policy);

    std::atomic<size_t> count{0};
    std::atomic<int> completed{0};
    session->on_event([&](const SseEvent&) { count.fetch_add(1); });
    session->on_complete([&] { completed.fetch_add(1); });

    session->start();

    // Two connections must happen, and the second must carry Last-Event-ID: 9.
    // accept() precedes reading the request. Wait for the actual headers.
    REQUIRE(wait_until([&] { return srv.request_heads().size() >= 2; }, 5000));
    CHECK(srv.connections() >= 2);

    const auto heads = srv.request_heads();
    REQUIRE(heads.size() >= 2);
    // First connection has no Last-Event-ID.
    CHECK(header_value(heads[0], "Last-Event-ID").empty());
    // Second reconnects from the last seen id.
    CHECK(header_value(heads[1], "Last-Event-ID") == "9");

    session->cancel();
    client.shutdown();
    srv.stop();
}

TEST_CASE("sse session stops on 204", "[sse][session]") {
    sock_init();
    SseDroppingServer srv;
    SseDroppingServer::Reply r;
    r.status_line = "HTTP/1.1 204 No Content";
    REQUIRE(srv.start({r}));

    Client client;
    Request req(Method::Get, string("http://127.0.0.1"));
    {
        string_builder b;
        detail::sb_append(b, "http://127.0.0.1:");
        detail::sb_append(b, to_view(format("{}", srv.port())));
        req.set_url(to_view(b.release()));
    }

    SseReconnectPolicy policy;
    policy.auto_reconnect = true;   // must NOT reconnect after 204

    auto session = client.request_sse(req, policy);
    std::atomic<int> completed{0};
    session->on_complete([&] { completed.fetch_add(1); });
    session->start();

    CHECK(wait_until([&] { return completed.load() > 0; }));
    // Give a reconnect a chance to happen if it were going to.
    std::this_thread::sleep_for(150ms);
    CHECK(srv.connections() == 1);

    session->cancel();
    client.shutdown();
    srv.stop();
}

TEST_CASE("sse session pause_receive stops delivery until resume",
          "[sse][session][backpressure]") {
    sock_init();
    SseDroppingServer srv;
    SseDroppingServer::Reply r;
    r.status_line = "HTTP/1.1 200 OK";
    r.body = "data: first\n\ndata: second\n\n";
    REQUIRE(srv.start({r}));

    Client client;
    Request req(Method::Get, string("http://127.0.0.1"));
    {
        string_builder b;
        detail::sb_append(b, "http://127.0.0.1:");
        detail::sb_append(b, to_view(format("{}", srv.port())));
        detail::sb_append(b, "/events");
        req.set_url(to_view(b.release()));
    }

    SseReconnectPolicy policy;
    policy.auto_reconnect = false;

    auto session = client.request_sse(req, policy);

    std::atomic<int> events{0};
    std::atomic<int> completed{0};
    session->on_event([&](const SseEvent& e) {
        (void)e;
        ++events;
        if (events.load() == 1) {
            session->pause_receive();
        }
    });
    session->on_complete([&] { completed.fetch_add(1); });

    session->start();

    REQUIRE(wait_until([&] { return events.load() == 1; }));
    CHECK(session->is_receive_paused());
    std::this_thread::sleep_for(50ms);
    CHECK(events.load() == 1);
    CHECK(completed.load() == 0);

    session->resume_receive();
    CHECK(wait_until([&] { return completed.load() > 0; }));
    CHECK(events.load() == 2);
    CHECK(srv.connections() == 1);

    session->cancel();
    client.shutdown();
    srv.stop();
}
