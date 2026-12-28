// Phase 5: connection pool tests.
//
// The pool is a data-structure + slot accounting with no network. We use a
// tiny AsyncByteStream that always reports "open" so tests focus on the pool
// logic, not the transport.
#include <megohttp/config.hpp>

#include <catch2/catch_test_macros.hpp>
#include <megohttp/connection_pool.hpp>
#include <megohttp/client.hpp>

#include <atomic>
#include <chrono>
#include <functional>
#include <memory>
#include <string>
#include <utility>
#include <vector>

using namespace megohttp;

namespace {

struct DummyStream : AsyncByteStream {
    void start(ReadyCallback cb) override { if (cb) cb(VoidResult{}); }
    void async_read_some(ReadCallback cb) override {
        if (cb) cb(Result<string_view>{string_view{}});
    }
    void async_write(const uint8_t*, size_t, WriteCallback cb) override {
        if (cb) cb(Result<size_t>{0});
    }
    void async_close(CloseCallback cb) override { open_ = false; if (cb) cb(); }
    bool is_open() const noexcept override { ++checks; return open_; }
    mutable size_t checks{0};
    bool open_{true};
};

struct AcquireResult {
    bool called{false};
    bool ok{false};
    ErrorCode code{ErrorCode::Success};
    uint64_t generation{0};
    std::shared_ptr<AsyncByteStream> stream;
};

AcquireResult acquire_sync(ConnectionPool& pool, const PoolKey& k) {
    // A queued callback can outlive this function even without copy elision.
    auto result = std::make_shared<AcquireResult>();
    pool.acquire(k, [result](Result<PooledConnection> r) {
        auto& out = *result;
        out.called = true;
        out.ok = static_cast<bool>(r);
        if (!r) out.code = r.error().code();
        else { out.generation = r.value().generation; out.stream = r.value().stream; }
    });
    return *result;
}

PoolKey key_for(const char* host, uint16_t port) {
    PoolKey k;
    k.scheme = string("http");
    k.host = string(host);
    k.port = port;
    return k;
}

class NullExecutor : public Executor {
public:
    void post(std::function<void()>) override {}
    std::shared_ptr<Timer> schedule_after(megohttp::Duration, std::function<void()>) override { return {}; }
    bool is_in_loop_thread() const noexcept override { return true; }
    TimePoint now() const noexcept override { return TimePoint::clock::now(); }
};

struct ManualExecutor : NullExecutor {
    TimePoint clock{};
    TimePoint now() const noexcept override { return clock; }
};

// Exercise the actual Client return path. A direct, fully drained TCP stream
// has no background I/O, so these stand-ins stay open until explicitly closed.
void return_direct(const std::shared_ptr<ConnectionPool>& pool, const PoolKey& key,
                   std::shared_ptr<AsyncByteStream> stream) {
    detail::RequestState request;
    request.pool = pool;
    request.pool_key = key;
    request.stream = std::move(stream);
    request.pool_reserved = request.pooled_clean = true;
    request.release_attempt(true);
}

} // namespace

TEST_CASE("direct HTTP reuse only probes the requested live origin",
          "[connection_pool][pool-scan]") {
    auto ex = std::make_shared<ManualExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 64;
    auto pool = std::make_shared<ConnectionPool>(ex, opts);
    std::vector<std::shared_ptr<DummyStream>> streams;
    for (uint16_t port = 1; port <= 64; ++port) {
        auto k = key_for("example.com", port);
        REQUIRE(acquire_sync(*pool, k).code == ErrorCode::NotFound);
        streams.push_back(std::make_shared<DummyStream>());
        return_direct(pool, k, streams.back());
    }
    for (auto& stream : streams) stream->checks = 0;
    auto hit = acquire_sync(*pool, key_for("example.com", 64));
    REQUIRE(hit.stream == streams.back());
    CHECK(streams.back()->checks == 1);
    size_t unrelated = 0;
    for (size_t i = 0; i < 63; ++i) unrelated += streams[i]->checks;
    CHECK(unrelated == 0);
    CHECK(pool->idle_count() == 63);
    CHECK(pool->busy_count() == 1);
}

TEST_CASE("a late timer frees an expired origin for the oldest waiter before a hit",
          "[connection_pool][pool-scan]") {
    auto ex = std::make_shared<ManualExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 2;
    opts.idle_timeout = std::chrono::seconds(10);
    auto pool = std::make_shared<ConnectionPool>(ex, opts);
    auto a = key_for("a", 80), b = key_for("b", 80), c = key_for("c", 80);
    auto first = std::make_shared<DummyStream>(), last = std::make_shared<DummyStream>();
    REQUIRE(acquire_sync(*pool, a).code == ErrorCode::NotFound);
    return_direct(pool, a, first);
    ex->clock += std::chrono::seconds(4);
    REQUIRE(acquire_sync(*pool, b).code == ErrorCode::NotFound);
    return_direct(pool, b, last);
    bool served = false;
    pool->acquire(c, [&](Result<PooledConnection> result) {
        REQUIRE_FALSE(result);
        CHECK(result.error().code() == ErrorCode::NotFound);
        CHECK_FALSE(first->open_);
        CHECK(pool->waiting_count() == 0);
        CHECK(pool->idle_count() == 1);
        CHECK(pool->busy_count() == 1);
        served = true;
    });
    REQUIRE_FALSE(served);
    ex->clock += std::chrono::seconds(6);
    CHECK(acquire_sync(*pool, b).stream == last);
    CHECK(served);
    CHECK(pool->busy_count() == 2);
    CHECK(pool->idle_count() == 0);
}

TEST_CASE("an opaque stream closing silently still frees capacity on an unrelated hit",
          "[connection_pool][pool-scan]") {
    auto ex = std::make_shared<ManualExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 2;
    opts.idle_timeout = megohttp::Duration::zero();
    auto pool = std::make_shared<ConnectionPool>(ex, opts);
    auto a = key_for("a", 80), b = key_for("b", 80), c = key_for("c", 80);
    auto external = std::make_shared<DummyStream>(), direct = std::make_shared<DummyStream>();
    REQUIRE(acquire_sync(*pool, b).code == ErrorCode::NotFound);
    return_direct(pool, b, direct);
    REQUIRE(acquire_sync(*pool, a).code == ErrorCode::NotFound);
    pool->put(PooledConnection{external, a}, true);
    int owner = 0;
    pool->acquire_for(c, &owner, [](Result<PooledConnection>) { FAIL("cancelled"); });
    bool granted = false;
    pool->acquire(c, [&](Result<PooledConnection> result) {
        REQUIRE_FALSE(result);
        granted = result.error().code() == ErrorCode::NotFound;
    });
    pool->cancel_wait(&owner);
    REQUIRE(pool->waiting_count() == 1);
    external->open_ = false;
    CHECK(acquire_sync(*pool, b).stream == direct);
    CHECK(granted);
    CHECK(pool->idle_count() == 0);
    CHECK(pool->busy_count() == 2);
    CHECK(pool->waiting_count() == 0);
}

TEST_CASE("possibly active client streams are rechecked before reserving another origin",
          "[connection_pool][pool-scan]") {
    auto ex = std::make_shared<ManualExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 1;
    opts.idle_timeout = megohttp::Duration::zero();
    auto pool = std::make_shared<ConnectionPool>(ex, opts);
    detail::RequestState request;
    request.pool = pool;
    request.pool_key = key_for("a", 80);
    SECTION("TLS") { request.pool_key.scheme = string("https"); }
    SECTION("proxy") { request.pool_key.proxy_type = string("http"); }
    SECTION("Expect") { request.expect_continue_sent = true; }
    SECTION("earlier attempt") { request.attempt_generation = 1; }
    SECTION("pending I/O") { request.pool_io_pending = true; }
    auto stream = std::make_shared<DummyStream>();
    REQUIRE(acquire_sync(*pool, request.pool_key).code == ErrorCode::NotFound);
    request.pool_reserved = request.pooled_clean = true;
    request.stream = stream;
    request.release_attempt(true);
    REQUIRE(pool->idle_count() == 1);
    stream->open_ = false;
    CHECK(acquire_sync(*pool, key_for("b", 80)).code == ErrorCode::NotFound);
    CHECK(pool->idle_count() == 0);
    CHECK(pool->busy_count() == 1);
    CHECK(pool->waiting_count() == 0);
}

TEST_CASE("synchronous waiter handoff publishes counts before a reentrant return",
          "[connection_pool][pool-scan]") {
    auto ex = std::make_shared<ManualExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 1;
    auto pool = std::make_shared<ConnectionPool>(ex, opts);
    auto k = key_for("a", 80);
    auto stream = std::make_shared<DummyStream>();
    REQUIRE(acquire_sync(*pool, k).code == ErrorCode::NotFound);
    pool->acquire(k, [&](Result<PooledConnection> result) {
        REQUIRE(result);
        CHECK(pool->idle_count() == 0);
        CHECK(pool->busy_count() == 1);
        CHECK(pool->waiting_count() == 1);
        return_direct(pool, k, result.value().stream);
    });
    bool granted = false;
    pool->acquire(key_for("b", 80), [&](Result<PooledConnection> result) {
        REQUIRE_FALSE(result);
        CHECK(result.error().code() == ErrorCode::NotFound);
        CHECK(pool->idle_count() == 0);
        CHECK(pool->busy_count() == 1);
        CHECK(pool->waiting_count() == 0);
        granted = true;
    });
    return_direct(pool, k, stream);
    CHECK_FALSE(granted);
    CHECK(pool->idle_count() == 1);
    CHECK(pool->busy_count() == 0);
    CHECK(pool->waiting_count() == 1);
    pool->clear_idle();
    CHECK(granted);
    CHECK_FALSE(stream->open_);
}

// ---- Basic acquire: capacity exists, no idle connection -> NotFound --------

TEST_CASE("acquire with no idle connection and capacity returns NotFound",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 4;
    po.max_connections_per_origin = 2;
    ConnectionPool pool(ex, po);

    auto r = acquire_sync(pool, key_for("example.com", 80));
    REQUIRE(r.called);
    REQUIRE(!r.ok);
    CHECK(r.code == ErrorCode::NotFound);
    // The slot was reserved for the caller to open a new connection.
    CHECK(pool.busy_count() == 1);
}

// ---- Put and re-acquire: a cleanly returned connection is handed out again -

TEST_CASE("returned connection is handed back on next acquire",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 4;
    po.max_connections_per_origin = 2;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto stream = std::make_shared<DummyStream>();
    PooledConnection pc;
    pc.stream = stream;
    pc.key = k;

    pool.put(std::move(pc), true);
    CHECK(pool.idle_count() == 1);
    // The connection occupies a slot but is not "busy" (no exchange owns it).
    CHECK(pool.busy_count() == 0);

    auto r = acquire_sync(pool, k);
    REQUIRE(r.called);
    REQUIRE(r.ok);
    CHECK(r.generation == 1);
    CHECK(r.stream.get() == stream.get());
    CHECK(pool.idle_count() == 0);
    // The idle connection was handed out: it is now busy.
    CHECK(pool.busy_count() == 1);
}

// ---- S2.1-03: a dirty connection must not be pooled ------------------------

TEST_CASE("put with finished_cleanly=false closes the connection",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 4;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto stream = std::make_shared<DummyStream>();
    PooledConnection pc;
    pc.stream = stream;
    pc.key = k;

    pool.put(std::move(pc), false);
    CHECK(pool.idle_count() == 0);
    CHECK(!stream->is_open());
}

// ---- Per-origin limit -------------------------------------------------------

TEST_CASE("per-origin limit prevents extra connections to the same host",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_connections_per_origin = 1;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);

    // First acquire takes the slot.
    auto r1 = acquire_sync(pool, k);
    REQUIRE(r1.called);
    REQUIRE(!r1.ok);
    CHECK(r1.code == ErrorCode::NotFound);
    CHECK(pool.busy_count() == 1);

    // Second acquire to the same key cannot take a slot -> queues.
    AcquireResult r2;
    pool.acquire(k, [&r2](Result<PooledConnection> r) {
        r2.called = true;
        r2.ok = static_cast<bool>(r);
        if (r) r2.stream = r.value().stream;
    });
    CHECK(!r2.called);
    CHECK(pool.waiting_count() == 1);

    // Simulate the caller returning the connection they just opened.
    PooledConnection pc;
    pc.key = k;
    pc.stream = std::make_shared<DummyStream>();
    pool.put(std::move(pc), true);

    // serve_waiters runs synchronously inside put(): the waiter is served.
    CHECK(pool.waiting_count() == 0);
    CHECK(r2.called);
    CHECK(r2.ok);
    CHECK(r2.stream);
    CHECK(pool.busy_count() == 1);
}

// ---- Total limit ------------------------------------------------------------

TEST_CASE("total limit prevents new connections when max_total_connections is hit",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 2;
    po.max_connections_per_origin = 10;
    ConnectionPool pool(ex, po);

    auto k1 = key_for("a.com", 80);
    auto k2 = key_for("b.com", 80);
    auto k3 = key_for("c.com", 80);

    auto r1 = acquire_sync(pool, k1);
    auto r2 = acquire_sync(pool, k2);
    auto r3 = acquire_sync(pool, k3);

    REQUIRE(r1.called); CHECK(!r1.ok);
    REQUIRE(r2.called); CHECK(!r2.ok);
    // Third acquire: total limit hit (2/2) -> queues.
    CHECK(!r3.called);
    CHECK(pool.waiting_count() == 1);
    CHECK(pool.busy_count() == 2);

    // Return k1's connection to the pool. It becomes IDLE -- it still owns a
    // socket and therefore still counts against max_total_connections. Both
    // slots are now idle (k1) plus busy (k2), so no room exists for k3, whose
    // origin shares nothing with either.
    PooledConnection pc;
    pc.key = k1;
    pc.stream = std::make_shared<DummyStream>();
    pool.put(std::move(pc), true);

    CHECK(pool.idle_count() == 1);          // k1 came back
    CHECK(pool.busy_count() == 1);          // k2 is still out
    CHECK(pool.waiting_count() == 1);       // k3 still cannot be served
}

// ---- Idle connections occupy slots too ---------------------------------------

TEST_CASE("idle connections count against max_total_connections",
          "[connection_pool][limit]") {
    // An idle connection still holds a socket and a slot. Registering only the
    // "handed out" count against the total limit let a pool sit at the limit in
    // idle connections and still open more, so the real ceiling was
    // max_total_connections + idle. (2026-11-13 code review, defect #7.)
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 2;
    po.max_connections_per_origin = 10;
    ConnectionPool pool(ex, po);

    auto k1 = key_for("a.com", 80);
    auto k2 = key_for("b.com", 80);
    auto k3 = key_for("c.com", 80);

    // Two live connections, both returned to the pool as idle.
    // A fresh slot comes back as ErrorCode::NotFound (a control signal meaning
    // "connect yourself"), not as a usable connection -- see the acquire() docs.
    for (const auto& k : {k1, k2}) {
        auto r = acquire_sync(pool, k);
        REQUIRE(r.called);
        REQUIRE(!r.ok);
        CHECK(r.code == ErrorCode::NotFound);
        PooledConnection pc;
        pc.key = k;
        pc.stream = std::make_shared<DummyStream>();
        pool.put(std::move(pc), true);
    }
    CHECK(pool.idle_count() == 2);
    CHECK(pool.busy_count() == 0);

    // The pool is at its limit: two idle connections already hold both slots.
    // A third origin must NOT be given a fresh slot.
    auto r3 = acquire_sync(pool, k3);
    CHECK(!r3.called);
    CHECK(pool.waiting_count() == 1);
}

// ---- Wait queue is bounded --------------------------------------------------

TEST_CASE("wait queue is bounded by max_waiting", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 1;
    po.max_waiting = 2;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto r1 = acquire_sync(pool, k);
    REQUIRE(r1.called);
    CHECK(pool.busy_count() == 1);

    // Second and third acquire queue.
    AcquireResult r2, r3, r4;
    pool.acquire(k, [&r2](Result<PooledConnection> r) {
        r2.called = true; r2.ok = static_cast<bool>(r);
        if (!r) r2.code = r.error().code();
    });
    pool.acquire(k, [&r3](Result<PooledConnection> r) {
        r3.called = true; r3.ok = static_cast<bool>(r);
        if (!r) r3.code = r.error().code();
    });
    // Fourth acquire: queue full -> fail immediately.
    pool.acquire(k, [&r4](Result<PooledConnection> r) {
        r4.called = true; r4.ok = static_cast<bool>(r);
        if (!r) r4.code = r.error().code();
    });

    CHECK(!r2.called);
    CHECK(!r3.called);
    REQUIRE(r4.called);
    REQUIRE(!r4.ok);
    CHECK(r4.code == ErrorCode::PoolExhausted);
    CHECK(pool.waiting_count() == 2);
}

// ---- Idle sweep -------------------------------------------------------------

TEST_CASE("idle connections are swept when they exceed idle_timeout",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.idle_timeout = std::chrono::seconds(10);
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto stream = std::make_shared<DummyStream>();
    PooledConnection pc;
    pc.stream = stream;
    pc.key = k;
    pool.put(std::move(pc), true);
    CHECK(pool.idle_count() == 1);

    const auto now = ex->now();
    CHECK(pool.sweep_idle(now + std::chrono::seconds(9)) == 0);
    CHECK(pool.sweep_idle(now + po.idle_timeout) == 1);
    CHECK_FALSE(stream->is_open());
    CHECK(pool.idle_count() == 0);
}

TEST_CASE("expiring idle connections preserves busy leases and wakes waiters", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions opts;
    opts.max_total_connections = 2;
    opts.max_connections_per_origin = 2;
    opts.max_waiting = 1;
    opts.idle_timeout = std::chrono::seconds(10);
    ConnectionPool pool(ex, opts);
    auto a = key_for("a.test", 80);
    auto b = key_for("b.test", 80);
    auto busy = a;
    SECTION("same key") {}
    SECTION("different key") { busy = b; }
    pool.acquire(busy, [](auto) {});
    pool.acquire(a, [](auto) {});
    PooledConnection pc;
    pc.key = a;
    pc.stream = std::make_shared<DummyStream>();
    pool.put(std::move(pc), true);
    bool woke = false;
    pool.acquire(b, [&](auto r) { woke = !r && r.error().code() == ErrorCode::NotFound; });
    REQUIRE_FALSE(woke);
    CHECK(pool.sweep_idle(ex->now() + opts.idle_timeout) == 1);
    CHECK(woke);
    CHECK(pool.busy_count() == 2);
}

// ---- Dead idle connections removed on acquire -------------------------------

TEST_CASE("dead idle connections are removed on acquire", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 4;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto stream = std::make_shared<DummyStream>();
    PooledConnection pc;
    pc.stream = stream;
    pc.key = k;
    pool.put(std::move(pc), true);

    stream->async_close(nullptr);
    CHECK(pool.idle_count() == 1);

    auto r = acquire_sync(pool, k);
    REQUIRE(r.called);
    REQUIRE(!r.ok);
    CHECK(r.code == ErrorCode::NotFound);
    CHECK(pool.idle_count() == 0);
}

// ---- clear_idle -------------------------------------------------------------

TEST_CASE("clear_idle closes everything", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    ConnectionPool pool(ex, po);

    std::vector<std::shared_ptr<DummyStream>> streams;
    for (int i = 0; i < 3; ++i) {
        auto k = key_for("example.com", 80 + i);
        auto s = std::make_shared<DummyStream>();
        streams.push_back(s);
        PooledConnection pc;
        pc.stream = s;
        pc.key = k;
        pool.put(std::move(pc), true);
    }
    CHECK(pool.idle_count() == 3);

    pool.clear_idle();
    CHECK(pool.idle_count() == 0);
    for (auto& s : streams) CHECK(!s->is_open());
}

// ---- Key isolation ----------------------------------------------------------

TEST_CASE("different keys are isolated from each other", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 10;
    ConnectionPool pool(ex, po);

    auto k1 = key_for("a.com", 80);
    auto k2 = key_for("b.com", 443);

    auto s1 = std::make_shared<DummyStream>();
    PooledConnection pc1;
    pc1.stream = s1;
    pc1.key = k1;
    pool.put(std::move(pc1), true);

    auto r = acquire_sync(pool, k2);
    REQUIRE(r.called);
    // k2 must NOT get k1's connection.
    REQUIRE(!r.ok);
    CHECK(r.code == ErrorCode::NotFound);
    CHECK(pool.idle_count() == 1);
}

TEST_CASE("pool key distinguishes http vs https", "[connection_pool]") {
    PoolKey k1 = key_for("example.com", 80);
    k1.scheme = string("http");
    PoolKey k2 = key_for("example.com", 443);
    k2.scheme = string("https");
    CHECK(k1 != k2);
    CHECK(k1.describe() != k2.describe());
}

TEST_CASE("pool key distinguishes different proxy TLS tokens", "[connection_pool][s51-05]") {
    PoolKey k1 = key_for("example.com", 443);
    k1.scheme = string("https");
    k1.proxy_type = string("https");
    k1.proxy_host = string("proxy.example.com");
    k1.proxy_port = 3128;
    k1.proxy_tls_token = string("ca=good");
    k1.tls_ca_token = string("ca=target");

    PoolKey k2 = k1;
    k2.proxy_tls_token = string("ca=bad");

    CHECK(k1 != k2);
    CHECK(k1.proxy_tls_token != k2.proxy_tls_token);
}

TEST_CASE("proxy identity fields are distinct in the key", "[connection_pool][s51-05]") {
    PoolKey k1 = key_for("example.com", 443);
    k1.scheme = string("https");
    k1.proxy_type = string("https");
    k1.proxy_host = string("proxy.example.com");
    k1.proxy_port = 3128;
    k1.proxy_auth_token = string("u:alice|p:secret1");

    PoolKey k2 = k1;
    k2.proxy_auth_token = string("u:alice|p:secret2");

    CHECK(k1 != k2);
}

// ---- fail_waiters -----------------------------------------------------------

TEST_CASE("fail_waiters retires every queued request", "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 1;
    po.max_waiting = 10;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto r1 = acquire_sync(pool, k);
    REQUIRE(r1.called);

    std::vector<AcquireResult> results(5);
    for (int i = 0; i < 5; ++i) {
        auto* p = &results[i];
        pool.acquire(k, [p](Result<PooledConnection> r) {
            p->called = true;
            p->ok = static_cast<bool>(r);
            if (!r) p->code = r.error().code();
        });
    }
    for (int i = 0; i < 5; ++i) CHECK(!results[i].called);

    pool.fail_waiters(ErrorCode::Cancelled, "shutting down");

    for (int i = 0; i < 5; ++i) {
        CHECK(results[i].called);
        REQUIRE(!results[i].ok);
        CHECK(results[i].code == ErrorCode::Cancelled);
    }
    CHECK(pool.waiting_count() == 0);
}

// ---- Serving waiters on put -------------------------------------------------

TEST_CASE("putting a connection back serves the next waiter",
          "[connection_pool]") {
    auto ex = std::make_shared<NullExecutor>();
    PoolOptions po;
    po.max_total_connections = 1;
    po.max_waiting = 10;
    ConnectionPool pool(ex, po);

    auto k = key_for("example.com", 80);
    auto r1 = acquire_sync(pool, k);
    REQUIRE(r1.called);

    // Second acquire queues.
    AcquireResult r2;
    pool.acquire(k, [&r2](Result<PooledConnection> r) {
        r2.called = true;
        r2.ok = static_cast<bool>(r);
        if (!r) r2.code = r.error().code();
        else { r2.generation = r.value().generation; r2.stream = r.value().stream; }
    });
    CHECK(!r2.called);
    CHECK(pool.waiting_count() == 1);

    // Return a connection.
    PooledConnection pc;
    pc.key = k;
    pc.stream = std::make_shared<DummyStream>();
    pool.put(std::move(pc), true);

    // The waiter was served synchronously inside put(). It gets the idle
    // connection we just put back, with the generation bumped from 0 to 1.
    CHECK(r2.called);
    REQUIRE(r2.ok);
    CHECK(r2.generation == 1);
    CHECK(pool.waiting_count() == 0);
}
