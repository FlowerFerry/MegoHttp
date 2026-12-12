// Multi-TU link test, main translation unit.
//
// The two TUs both include client.hpp and the feature headers; the link fails
// with a duplicate symbol if any definition in those headers is not `inline`.
// See test_multi_tu_second.cpp for the per-header coverage note.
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

#include <cstdio>
#include <cstring>

int run_second_tu();
megohttp::string make_in_second_tu();

// Called from the second TU with a value that TU built.
int check_cross_tu_value(const megohttp::string& s) {
    if (s.size() != 11) return 10;                 // "from-second"
    if (std::memcmp(s.data(), "from-second", 11) != 0) return 11;
    return 0;
}

// Built and checked here; the second TU shares the same inline definitions.
megohttp::string make_in_main_tu() {
    megohttp::string_builder b;
    megohttp::detail::sb_append(b, "from-main");
    return b.release();
}

int main() {
    int rc = run_second_tu();
    if (rc != 0) {
        std::printf("FAIL multi-TU: run_second_tu returned %d\n", rc);
        return 1;
    }

    // The main TU's own use of the same inline definitions.
    auto r = megohttp::parse_url("https://main-tu.example.com/");
    if (!r || r.value().port != 443) {
        std::printf("FAIL multi-TU: main TU url parse\n");
        return 2;
    }

    megohttp::Headers h;
    h.add("Content-Length", "42");
    auto cl = h.get_uint("content-length");
    if (!cl || *cl != 42) {
        std::printf("FAIL multi-TU: main TU headers\n");
        return 3;
    }

    megohttp::string sb = make_in_main_tu();
    if (sb.size() != 9 || std::memcmp(sb.data(), "from-main", 9) != 0) {
        std::printf("FAIL multi-TU: main TU make\n");
        return 4;
    }

    std::printf("[PASS] multi-TU link: two TUs share all inline definitions\n");
    return 0;
}
