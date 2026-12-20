// Multi-TU link test, second translation unit.
//
// Every non-template definition in the header-only library must be `inline`.
// If any were not, linking this TU with test_multi_tu_main.cpp would fail with a
// duplicate-symbol error; compiling alone would never catch that. The includes
// below are the heavy ones on purpose: client.hpp pulls tls_stream.hpp,
// content_decoder.hpp and the feature headers, where an out-of-class definition
// missing `inline` only becomes visible when two TUs include them (tls_trust
// and ContentDecoderChain were exactly that).
//
// Build: g++ -std=c++17 ... test_multi_tu_main.cpp test_multi_tu_second.cpp -o test_multi_tu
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

megohttp::string make_in_second_tu();
int check_cross_tu_value(const megohttp::string& s);

// Same headers used here, producing values the main TU also constructs.
int run_second_tu() {
    auto r = megohttp::parse_url("http://second-tu.example.com:8080/p?x=1");
    if (!r) return 1;
    if (r.value().port != 8080) return 2;

    megohttp::Headers h;
    h.add("X-TU", "second");
    h.add("X-TU", "main");
    if (h.get_all("x-tu").size() != 2) return 3;

    megohttp::Error e{megohttp::ErrorCode::HttpChunkError};
    if (e.describe().empty()) return 4;

    // Cross-TU: a value built here is consumed by the main TU, and vice versa.
    if (check_cross_tu_value(make_in_second_tu()) != 0) return 5;
    return 0;
}

megohttp::string make_in_second_tu() {
    megohttp::string_builder b;
    megohttp::detail::sb_append(b, "from-second");
    return b.release();
}
