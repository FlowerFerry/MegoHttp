// Multi-TU link test, part B. See tu_a.cpp for the rationale.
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

int run_tu_a();
megohttp::string tu_a_make();

// Called from A with a value A built.
int tu_b_check(const megohttp::string& s) {
    if (s.size() != 6) return 10;
    if (std::memcmp(s.data(), "from-a", 6) != 0) return 11;
    return 0;
}

// Called from main; also builds a string A consumes via tu_b_check.
megohttp::string tu_b_make() {
    megohttp::string_builder b;
    megohttp::detail::sb_append(b, "from-b");
    return b.release();
}

int main() {
    int rc = run_tu_a();
    if (rc != 0) {
        std::printf("FAIL multi-TU: run_tu_a returned %d\n", rc);
        return 1;
    }

    // B's own use of the same inline definitions.
    auto r = megohttp::parse_url("https://tu-b.example.com/");
    if (!r || r.value().port != 443) {
        std::printf("FAIL multi-TU: tu_b url parse\n");
        return 2;
    }

    megohttp::Headers h;
    h.add("Content-Length", "42");
    auto cl = h.get_uint("content-length");
    if (!cl || *cl != 42) {
        std::printf("FAIL multi-TU: tu_b headers\n");
        return 3;
    }

    megohttp::string sb = tu_b_make();
    if (sb.size() != 6 || std::memcmp(sb.data(), "from-b", 6) != 0) {
        std::printf("FAIL multi-TU: tu_b make\n");
        return 4;
    }

    std::printf("[PASS] multi-TU link: two TUs share all inline definitions\n");
    return 0;
}
