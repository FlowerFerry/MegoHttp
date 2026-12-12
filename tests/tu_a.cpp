// Multi-TU link test, part A. Every non-template definition in the header-only
// library must be `inline`; if any were not, linking A+B together would fail with
// a duplicate-symbol error. Compiling alone would never catch that.
//
// Build: g++ -std=c++17 ... tu_a.cpp tu_b.cpp -o test_multi_tu
#include <megohttp/client.hpp>
#include <megohttp/file_source.hpp>
#include <megohttp/multipart.hpp>

// The big translation units must be part of this link too: client.hpp pulls
// tls_stream.hpp / content_decoder.hpp / the feature headers, and any
// out-of-class definition missing `inline` there becomes a duplicate symbol
// only when two TUs include them. The single-header TUs above never caught
// that (tls_trust and ContentDecoderChain used to be non-inline).
#if MEGOHTTP_HAS_SSE
#include <megohttp/sse_session.hpp>
#endif
#if MEGOHTTP_HAS_WEBSOCKET
#include <megohttp/websocket_reconnect.hpp>
#endif
#if MEGOHTTP_HAS_DOT
#include <megohttp/resolver_dot.hpp>
#endif
#if MEGOHTTP_HAS_DOH
#include <megohttp/resolver_doh.hpp>
#endif

megohttp::string tu_a_make();
int tu_b_check(const megohttp::string& s);

// Same headers used here, producing values B also constructs.
int run_tu_a() {
    auto r = megohttp::parse_url("http://tu-a.example.com:8080/p?x=1");
    if (!r) return 1;
    if (r.value().port != 8080) return 2;

    megohttp::Headers h;
    h.add("X-TU", "a");
    h.add("X-TU", "b");
    if (h.get_all("x-tu").size() != 2) return 3;

    megohttp::Error e{megohttp::ErrorCode::HttpChunkError};
    if (e.describe().empty()) return 4;

    // Cross-TU: a value built here is consumed by B, and vice versa.
    if (tu_b_check(tu_a_make()) != 0) return 5;
    return 0;
}

megohttp::string tu_a_make() {
    megohttp::string_builder b;
    megohttp::detail::sb_append(b, "from-a");
    return b.release();
}
