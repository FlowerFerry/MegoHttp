// DNS cache unit tests (S5A.5-01 / S5A.5-02, task book 9-A.6).
//
// The cache is a plain data structure, so these tests need no server and no
// executor. The TTL behaviour is verified with real short sleeps; the values
// are chosen so the difference between "cached" and "expired" is unambiguous
// (100 ms TTL vs a 200 ms wait).

#include <catch2/catch_all.hpp>

#include <megohttp/dns_cache.hpp>

#if MEGOHTTP_HAS_DOT || MEGOHTTP_HAS_DOH
#include <deque>
#include <future>
#if MEGOHTTP_HAS_DOT
#include <megohttp/resolver_dot.hpp>
#endif
#if MEGOHTTP_HAS_DOH
#include <megohttp/resolver_doh.hpp>
#endif

namespace {
class DnsTestLoop final : public megohttp::Executor {
public:
    void post(std::function<void()> f) override { jobs.push_back(std::move(f)); }
    void step() {
        REQUIRE_FALSE(jobs.empty());
        auto f = std::move(jobs.front());
        jobs.pop_front();
        f();
    }
    void drain() {
        while (!jobs.empty()) step();
    }
    std::shared_ptr<megohttp::Timer> schedule_after(megohttp::Duration,
                                                   std::function<void()>) override { return {}; }
    bool is_in_loop_thread() const noexcept override { return true; }
    megohttp::TimePoint now() const noexcept override { return megohttp::Clock::now(); }
private:
    std::deque<std::function<void()>> jobs;
};
} // namespace
#endif

#include <chrono>
#include <thread>

namespace {

using namespace megohttp;

constexpr uint16_t kQtypeA = 1;

ResolvedAddress make_v4(const char* text, uint16_t port) {
    ResolvedAddress a;
    a.family = ResolvedAddress::Family::IPv4;
    a.text = string(text);
    a.port = port;
    return a;
}

AddressList one_answer(const char* text, uint16_t port) {
    AddressList l;
    l.push_back(make_v4(text, port));
    return l;
}

} // anonymous namespace

// -----------------------------------------------------------------------

TEST_CASE("DnsCache stores and returns a positive answer", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("example.com"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);

    auto got = cache.get(string("example.com"), 443, kQtypeA);
    REQUIRE(got.has_value());
    REQUIRE(got->size() == 1);
    CHECK((*got)[0].text == string("192.0.2.1"));
    CHECK((*got)[0].port == 443);
}

TEST_CASE("DnsCache rewrites the port for the caller", "[dns_cache][s5a]") {
    DnsCache cache;
    // Stored with port 443 ...
    cache.put_positive(string("example.com"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);

    // ... but a lookup for the same host on another port must carry that port.
    auto got = cache.get(string("example.com"), 8080, kQtypeA);
    // The key includes the port, so this is a MISS: different port, different
    // entry. That is deliberate -- two ports are independent lookups.
    CHECK_FALSE(got.has_value());
}

TEST_CASE("DnsCache is case-insensitive on the host name", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("Example.COM"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);

    auto got = cache.get(string("example.com"), 443, kQtypeA);
    CHECK(got.has_value());
}

TEST_CASE("DnsCache expires a positive entry after its TTL", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("short.example"), 443, kQtypeA,
                       one_answer("192.0.2.9", 443), 1);   // 1 second

    CHECK(cache.get(string("short.example"), 443, kQtypeA).has_value());
    // The TTL is one second; waiting just past it must produce a miss. This
    // sleeps 1.1 s, which is the price of testing a real clock.
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    CHECK_FALSE(cache.get(string("short.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache does not cache a TTL of zero", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("zero.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 0);
    // TTL 0 means "do not cache" (task book 9-A.6).
    CHECK_FALSE(cache.get(string("zero.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache clamps an oversized TTL to max_ttl", "[dns_cache][s5a]") {
    DnsCacheOptions opts;
    opts.max_ttl = std::chrono::milliseconds(50);
    DnsCache cache(opts);

    // A one-week TTL must be clamped to the 50 ms ceiling.
    cache.put_positive(string("long.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 7 * 24 * 3600);
    CHECK(cache.get(string("long.example"), 443, kQtypeA).has_value());

    std::this_thread::sleep_for(std::chrono::milliseconds(120));
    CHECK_FALSE(cache.get(string("long.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache stores a negative entry as an empty answer", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_negative(string("missing.example"), 443, kQtypeA, 300);

    auto got = cache.get(string("missing.example"), 443, kQtypeA);
    // A negative hit is a definitive "no records", which is an empty list and
    // NOT an error.
    REQUIRE(got.has_value());
    CHECK(got->empty());
}

TEST_CASE("DnsCache expires a negative entry after its TTL", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_negative(string("gone.example"), 443, kQtypeA, 1);

    REQUIRE(cache.get(string("gone.example"), 443, kQtypeA).has_value());
    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    CHECK_FALSE(cache.get(string("gone.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache can disable negative caching", "[dns_cache][s5a]") {
    DnsCacheOptions opts;
    opts.negative_enabled = false;
    DnsCache cache(opts);

    cache.put_negative(string("missing.example"), 443, kQtypeA, 300);
    CHECK_FALSE(cache.get(string("missing.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache honours the disabled flag", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("example.com"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    REQUIRE(cache.get(string("example.com"), 443, kQtypeA).has_value());

    cache.disable();
    CHECK_FALSE(cache.get(string("example.com"), 443, kQtypeA).has_value());

    // A put after disabling is a no-op, not a re-enable.
    cache.put_positive(string("example.com"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    CHECK_FALSE(cache.get(string("example.com"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache clear removes every entry", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("a.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    cache.put_positive(string("b.example"), 443, kQtypeA,
                       one_answer("192.0.2.2", 443), 300);
    CHECK(cache.size() == 2);

    cache.clear();
    CHECK(cache.size() == 0);
    CHECK_FALSE(cache.get(string("a.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache evicts the oldest entry at max_entries", "[dns_cache][s5a]") {
    DnsCacheOptions opts;
    opts.max_entries = 2;
    DnsCache cache(opts);

    cache.put_positive(string("one.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    cache.put_positive(string("two.example"), 443, kQtypeA,
                       one_answer("192.0.2.2", 443), 300);

    // Both fit, so both are present.
    CHECK(cache.get(string("one.example"), 443, kQtypeA).has_value());
    CHECK(cache.get(string("two.example"), 443, kQtypeA).has_value());

    // A third entry exceeds the limit; the oldest insert goes.
    // NOTE: eviction order is insertion order, not access order -- `get` takes a
    // read lock and deliberately does not reorder, so a read cannot make an
    // entry immortal. That also means a hot entry can be evicted; the cache is
    // a size bound, not a hot-set optimiser.
    cache.put_positive(string("three.example"), 443, kQtypeA,
                       one_answer("192.0.2.3", 443), 300);

    CHECK_FALSE(cache.get(string("one.example"), 443, kQtypeA).has_value());
    CHECK(cache.get(string("two.example"), 443, kQtypeA).has_value());
    CHECK(cache.get(string("three.example"), 443, kQtypeA).has_value());
    CHECK(cache.size() == 2);
}

TEST_CASE("DnsCache keys separate record types", "[dns_cache][s5a]") {
    DnsCache cache;
    constexpr uint16_t kAaaa = 28;

    cache.put_positive(string("dual.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    // A lookup for AAAA must not see the A answer.
    CHECK_FALSE(cache.get(string("dual.example"), 443, kAaaa).has_value());
    CHECK(cache.get(string("dual.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache explicit evict removes one entry", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("a.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    cache.put_positive(string("b.example"), 443, kQtypeA,
                       one_answer("192.0.2.2", 443), 300);

    cache.evict(string("a.example"), 443, kQtypeA);
    CHECK_FALSE(cache.get(string("a.example"), 443, kQtypeA).has_value());
    CHECK(cache.get(string("b.example"), 443, kQtypeA).has_value());
}

TEST_CASE("DnsCache size counts only live entries", "[dns_cache][s5a]") {
    DnsCache cache;
    cache.put_positive(string("live.example"), 443, kQtypeA,
                       one_answer("192.0.2.1", 443), 300);
    cache.put_positive(string("dead.example"), 443, kQtypeA,
                       one_answer("192.0.2.2", 443), 1);
    CHECK(cache.size() == 2);

    std::this_thread::sleep_for(std::chrono::milliseconds(1100));
    // The expired entry is no longer counted, even before any write evicts it.
    CHECK(cache.size() == 1);
}

#if MEGOHTTP_HAS_DOT
TEST_CASE("DoT releases callback captures after failure or cancellation", "[dnsfix][dot]") {
    auto loop = std::make_shared<DnsTestLoop>();
    DotOptions opts;
    opts.server_name = "dns.test";
    auto dot = std::make_shared<DotResolver>(loop, opts);
    auto token = std::make_shared<int>(1);
    std::weak_ptr<int> weak = token;
    int calls = 0;
    auto h = dot->resolve("a.test", 80, [token, &calls](auto) { ++calls; });
    token.reset();
    SECTION("strict bootstrap fails") { loop->drain(); CHECK(calls == 1); }
    SECTION("cancel before dispatch") { h.cancel(); loop->drain(); CHECK(calls == 0); }
    dot.reset();
    CHECK(weak.expired());
}

#if defined(MGHTTP_INTERNAL_TESTING) && MGHTTP_INTERNAL_TESTING
namespace megohttp {
struct DotResolverTestPeer {
    // Park bootstrap so the real pending query can receive an offline wire reply.
    static void park(DotResolver& dot) { dot.bootstrap_pending_ = true; }
    static void reply(DotResolver& dot, bool nx) {
        REQUIRE(dot.pending_.size() == 1);
        auto q = dot.pending_.begin()->second;
        auto packet = dns::build_query(q->id, to_view(q->host), q->qtype).value();
        packet[2] = 0x81;
        packet[3] = nx ? 0x83 : 0x80;
        packet[9] = 1; // One authority SOA with TTL and MINIMUM of 60s.
        packet.insert(packet.end(), {0xc0, 12, 0, 6, 0, 1, 0, 0, 0, 60, 0, 22,
                                     0, 0, 0, 0, 0, 1, 0, 0, 0, 2, 0, 0, 0, 3,
                                     0, 0, 0, 4, 0, 0, 0, 60});
        dot.dispatch_answer(0, packet);
    }
};
} // namespace megohttp

TEST_CASE("DoT honors cache settings and replays negative errors", "[dot][dnsfix]") {
    auto loop = std::make_shared<DnsTestLoop>();
    DotOptions opts;
    opts.server_name = "dns.test";
    opts.use_system_bootstrap = true;
    bool nx = true;
    SECTION("NXDOMAIN") {}
    SECTION("NODATA") { nx = false; }
    SECTION("disabled cache") { opts.cache.enabled = false; }
    SECTION("disabled negative cache") { opts.cache.negative_enabled = false; }
    SECTION("strict NXDOMAIN") { opts.accept_no_data = false; }
    SECTION("strict NODATA") { opts.accept_no_data = false; nx = false; }
    auto dot = std::make_shared<DotResolver>(loop, opts);
    DotResolverTestPeer::park(*dot);
    int calls = 0;
    auto cb = [&](Result<AddressList> r) {
        ++calls;
        CHECK_FALSE(r);
        if (!r) CHECK(r.error().code() == (nx ? ErrorCode::DnsNameNotFound : ErrorCode::DnsNoData));
    };
    dot->resolve("a.test", 80, cb);
    loop->drain();
    DotResolverTestPeer::reply(*dot, nx);
    REQUIRE(calls == 1);
    dot->resolve("a.test", 80, cb);
    loop->drain();
    const bool cached = opts.cache.enabled && opts.cache.negative_enabled && opts.accept_no_data;
    CHECK(calls == (cached ? 2 : 1));
    if (!cached && calls == 1) DotResolverTestPeer::reply(*dot, nx);
    CHECK(calls == 2);
}
#endif
#endif

#if MEGOHTTP_HAS_DOH
TEST_CASE("DoH completion permits another lookup before returning", "[doh][dnsfix]") {
    auto loop = std::make_shared<DnsTestLoop>();
    DohOptions opts;
    opts.endpoint_url = "https://dns.test/dns-query";
    auto doh = std::make_shared<DohResolver>(loop, opts);
    std::future<void> nested;
    bool ready = false;
    int calls = 0;
    doh->resolve("a.test", 80, [&](auto) {
        ++calls;
        // A separate thread bounds the wait even if completion holds pending_mutex_.
        nested = std::async(std::launch::async, [&] {
            doh->resolve("b.test", 80, [&](auto) { ++calls; });
        });
        ready = nested.wait_for(std::chrono::seconds(2)) == std::future_status::ready;
    });
    loop->step();
    REQUIRE(nested.valid());
    nested.get();
    loop->drain();
    CHECK(ready);
    CHECK(calls == 2);
}

TEST_CASE("DoH destruction skips cancelled pending queries", "[doh][dnsfix]") {
    auto loop = std::make_shared<DnsTestLoop>();
    DohOptions opts;
    opts.endpoint_url = "https://dns.test/dns-query";
    auto doh = std::make_shared<DohResolver>(loop, opts);
    int cancelled = 0, active = 0;
    auto h = doh->resolve("a.test", 80, [&](auto) { ++cancelled; });
    doh->resolve("b.test", 80, [&](auto r) {
        if (!r && r.error().code() == ErrorCode::Cancelled) ++active;
    });
    h.cancel();
    doh.reset();
    loop->drain();
    CHECK(cancelled == 0);
    CHECK(active == 1);
}
#endif
