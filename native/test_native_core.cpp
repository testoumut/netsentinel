#include "netsentinel_core.hpp"

#include <cmath>
#include <cstdint>
#include <cstdio>
#include <cstdlib>
#include <limits>
#include <vector>

namespace {

int g_failures = 0;

void expect_true(bool cond, const char* msg) {
    if (!cond) {
        std::fprintf(stderr, "[FAIL] %s\n", msg);
        ++g_failures;
    }
}

void expect_near(double a, double b, double tol, const char* msg) {
    if (!std::isfinite(a) || !std::isfinite(b) || std::fabs(a - b) > tol) {
        std::fprintf(stderr, "[FAIL] %s (got %.12f, expected %.12f)\n", msg, a, b);
        ++g_failures;
    }
}

void test_abi_and_null_guards() {
    expect_true(ns_abi_version() == NS_CORE_ABI_VERSION, "ABI version matches");
    expect_true(sizeof(ns_event_t) == 32u, "ns_event_t is 32 bytes");
    expect_true(sizeof(ns_flow_features_t) == 64u, "ns_flow_features_t is 64 bytes");

    ns_event_t ev{};
    uint32_t flags = 0;
    ns_engine_stats_t st{};
    expect_true(ns_ingest_event(nullptr, &ev, &flags) == -1, "null engine rejected");
    expect_true(ns_engine_get_stats(nullptr, &st) == -1, "null stats engine rejected");
    expect_true(ns_ingest_batch(nullptr, &ev, 1, &flags, nullptr) == -1, "null batch engine rejected");

    ns_engine_t* eng = ns_engine_create(nullptr);
    expect_true(eng != nullptr, "default engine created");
    expect_true(ns_ingest_event(eng, nullptr, &flags) == -1, "null event rejected");
    expect_true(ns_ingest_batch(eng, nullptr, 5, &flags, nullptr) == -1, "null batch events rejected");
    expect_true(ns_ingest_batch(eng, nullptr, 0, nullptr, nullptr) == 0, "zero-count batch succeeds");
    expect_true(ns_engine_get_stats(eng, nullptr) == -1, "null out_stats rejected");

    /* NaN and Inf timestamps rejected safely */
    ev.timestamp = std::numeric_limits<double>::quiet_NaN();
    expect_true(ns_ingest_event(eng, &ev, &flags) == -2, "NaN timestamp rejected");
    ev.timestamp = std::numeric_limits<double>::infinity();
    expect_true(ns_ingest_event(eng, &ev, &flags) == -2, "Inf timestamp rejected");

    ns_engine_destroy(eng);
    ns_engine_destroy(nullptr);
}

void test_entropy_and_tls_prefilter() {
    expect_near(ns_shannon_entropy(nullptr, 10), 0.0, 1e-12, "null entropy is 0");
    const uint8_t single[16] = {0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41,0x41};
    expect_near(ns_shannon_entropy(single, 0), 0.0, 1e-12, "zero-len entropy is 0");
    expect_near(ns_shannon_entropy(single, 16), 0.0, 1e-12, "constant buffer entropy is 0");

    const uint8_t binary[8] = {'a', 'b', 'a', 'b', 'a', 'b', 'a', 'b'};
    expect_near(ns_shannon_entropy(binary, 8), 1.0, 1e-12, "balanced 2-symbol entropy is 1.0");

    uint8_t all256[256];
    for (size_t i = 0; i < 256; ++i) {
        all256[i] = static_cast<uint8_t>(i);
    }
    expect_near(ns_shannon_entropy(all256, 256), 8.0, 1e-12, "uniform 256-byte entropy is 8.0");

    const uint8_t* ptrs[2] = {binary, all256};
    const size_t lens[2] = {8u, 256u};
    double ents[2] = {0.0, 0.0};
    expect_true(ns_shannon_entropy_batch(ptrs, lens, 2, ents) == 0, "batch entropy succeeds");
    expect_near(ents[0], 1.0, 1e-12, "batch entropy[0]");
    expect_near(ents[1], 8.0, 1e-12, "batch entropy[1]");

    uint8_t tls_ok[64] = {0};
    tls_ok[0] = 0x16; tls_ok[1] = 0x03; tls_ok[2] = 0x01; tls_ok[5] = 0x01;
    expect_true(ns_is_tls_client_hello(tls_ok, sizeof(tls_ok)) == 1, "valid TLS ClientHello accepted");
    expect_true(ns_is_tls_client_hello(tls_ok, 43) == 0, "truncated <44B TLS rejected");
    expect_true(ns_is_tls_client_hello(nullptr, 64) == 0, "null TLS rejected");
    tls_ok[5] = 0x02; /* ServerHello */
    expect_true(ns_is_tls_client_hello(tls_ok, sizeof(tls_ok)) == 0, "ServerHello rejected");
    tls_ok[5] = 0x01; tls_ok[2] = 0x09; /* Invalid minor version */
    expect_true(ns_is_tls_client_hello(tls_ok, sizeof(tls_ok)) == 0, "invalid TLS minor version rejected");
}

void test_welford_and_detectors() {
    ns_config_t cfg = ns_default_config();
    cfg.port_sweep_threshold = 15;
    cfg.syn_flood_threshold = 100;
    cfg.dist_min_sources = 3;
    cfg.dist_min_unique_ports = 20;
    cfg.alert_cooldown_sec = 30.0;

    ns_engine_t* eng = ns_engine_create(&cfg);
    expect_true(eng != nullptr, "engine created");

    /* Welford IAT verification: timestamps 100, 101, 103, 106, 110 -> dt = [1, 2, 3, 4], mean=2.5, pop_std=sqrt(1.25) */
    const double ts_seq[5] = {100.0, 101.0, 103.0, 106.0, 110.0};
    double feat[NS_NUM_FEATURES] = {0};
    uint32_t flags = 0;
    for (int i = 0; i < 5; ++i) {
        ns_event_t ev{};
        ev.timestamp = ts_seq[i];
        ev.src_ip = 0x0A000001u;
        ev.dst_ip = 0x0A000002u + static_cast<uint32_t>(i % 2);
        ev.src_port = 50000u;
        ev.dst_port = static_cast<uint16_t>(80 + i);
        ev.pkt_len = 100u + static_cast<uint32_t>(i * 10);
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = (i == 0) ? NS_TCP_SYN : NS_TCP_ACK;
        expect_true(ns_ingest_event_ex(eng, &ev, &flags, feat) == 0, "welford event ok");
        expect_true(flags == NS_FLAG_NONE, "benign welford traffic has no alert");
    }
    /* Note: ts=110.0 - 100.0 == 10.0 >= window_sec (10.0) resets on i=4; verify with window_sec=20 in fresh run */
    ns_engine_destroy(eng);

    cfg.window_sec = 20.0;
    eng = ns_engine_create(&cfg);
    for (int i = 0; i < 5; ++i) {
        ns_event_t ev{};
        ev.timestamp = ts_seq[i];
        ev.src_ip = 0x0A000001u;
        ev.dst_ip = 0x0A000002u + static_cast<uint32_t>(i % 2);
        ev.src_port = 50000u;
        ev.dst_port = static_cast<uint16_t>(80 + i);
        ev.pkt_len = 100u;
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = (i == 0) ? NS_TCP_SYN : NS_TCP_ACK;
        expect_true(ns_ingest_event_ex(eng, &ev, &flags, feat) == 0, "welford2 event ok");
    }
    expect_near(feat[0], 0.5, 1e-9, "pkt_rate = 5 / 10s = 0.5");
    expect_near(feat[1], 50.0, 1e-9, "byte_rate = 500 / 10s = 50");
    expect_near(feat[2], 0.2, 1e-9, "syn_ratio = 1 / 5 = 0.2");
    expect_near(feat[3], 5.0, 1e-9, "unique_dst_ports = 5");
    expect_near(feat[4], 2.0, 1e-9, "unique_dst_ips = 2");
    expect_near(feat[5], 100.0, 1e-9, "mean_pkt_size = 100");
    expect_near(feat[6], 2.5, 1e-9, "welford iat_mean = 2.5");
    expect_near(feat[7], std::sqrt(1.25), 1e-9, "welford iat_std = sqrt(1.25)");

    /* Port sweep trigger (T1046) + cooldown */
    int sweep_hits = 0;
    for (uint16_t p = 1000; p < 1020; ++p) {
        ns_event_t ev{};
        ev.timestamp = 200.0 + static_cast<double>(p - 1000) * 0.05;
        ev.src_ip = 0xC0A80164u;
        ev.dst_ip = 0xC0A80101u;
        ev.src_port = 40000u;
        ev.dst_port = p;
        ev.pkt_len = 60u;
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = NS_TCP_SYN;
        expect_true(ns_ingest_event(eng, &ev, &flags) == 0, "sweep event ok");
        if (flags & NS_FLAG_PORT_SWEEP) {
            ++sweep_hits;
        }
    }
    expect_true(sweep_hits == 1, "port sweep fires exactly once within cooldown");

    /* SYN flood trigger (T1498) */
    int syn_hits = 0;
    for (int i = 0; i < 120; ++i) {
        ns_event_t ev{};
        ev.timestamp = 300.0 + static_cast<double>(i) * 0.01;
        ev.src_ip = 0xC0A80165u;
        ev.dst_ip = 0xC0A80101u;
        ev.src_port = static_cast<uint16_t>(30000 + i);
        ev.dst_port = 80u;
        ev.pkt_len = 60u;
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = NS_TCP_SYN;
        expect_true(ns_ingest_event(eng, &ev, &flags) == 0, "syn flood event ok");
        if (flags & NS_FLAG_SYN_FLOOD) {
            ++syn_hits;
        }
    }
    expect_true(syn_hits == 1, "SYN flood fires once within cooldown");

    /* Benign multi-client guard: 50 clients hitting only ports 80/443/22 must NOT fire dist slow scan */
    int benign_dist_hits = 0;
    const uint16_t web_ports[3] = {80, 443, 22};
    for (uint32_t s = 0; s < 50; ++s) {
        for (int j = 0; j < 3; ++j) {
            ns_event_t ev{};
            ev.timestamp = 400.0 + static_cast<double>(s) * 0.5;
            ev.src_ip = 0x0A010000u + s;
            ev.dst_ip = 0x0A01FF01u;
            ev.src_port = 45000u;
            ev.dst_port = web_ports[j];
            ev.pkt_len = 64u;
            ev.proto = NS_PROTO_TCP;
            ev.tcp_flags = NS_TCP_SYN;
            expect_true(ns_ingest_event(eng, &ev, &flags) == 0, "benign multi-client ok");
            if (flags & NS_FLAG_DIST_SLOW_SCAN) {
                ++benign_dist_hits;
            }
        }
    }
    expect_true(benign_dist_hits == 0, "benign multi-client traffic produces 0 dist slow-scan FPs");

    /* Distributed low-and-slow scan: 4 sources probing 24 unique ports over 90s -> triggers T1595.001 */
    int dist_hits = 0;
    for (int i = 0; i < 24; ++i) {
        ns_event_t ev{};
        ev.timestamp = 600.0 + static_cast<double>(i) * 3.5;
        ev.src_ip = 0xAC100001u + static_cast<uint32_t>(i % 4);
        ev.dst_ip = 0xAC1000FEu;
        ev.src_port = 51000u;
        ev.dst_port = static_cast<uint16_t>(2000 + i);
        ev.pkt_len = 60u;
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = NS_TCP_SYN;
        expect_true(ns_ingest_event(eng, &ev, &flags) == 0, "dist scan event ok");
        if (flags & NS_FLAG_DIST_SLOW_SCAN) {
            ++dist_hits;
        }
    }
    expect_true(dist_hits >= 1, "distributed low-and-slow scan detected");

    ns_engine_destroy(eng);
}

void test_batch_parity_and_100k_eviction_storm() {
    ns_config_t cfg = ns_default_config();
    cfg.max_sources = 512u;
    cfg.max_targets = 128u;
    cfg.max_ports_per_src = 64u;
    cfg.max_dst_ips_per_src = 64u;

    /* Batch vs single-event exact parity on 200 mixed events */
    std::vector<ns_event_t> batch(200);
    for (size_t i = 0; i < batch.size(); ++i) {
        ns_event_t& ev = batch[i];
        ev.timestamp = 1000.0 + static_cast<double>(i) * 0.05;
        ev.src_ip = 0x0A000100u + static_cast<uint32_t>(i % 5);
        ev.dst_ip = 0x0A000200u + static_cast<uint32_t>(i % 3);
        ev.src_port = static_cast<uint16_t>(40000 + i);
        ev.dst_port = static_cast<uint16_t>(1000 + (i % 25));
        ev.pkt_len = 60u + static_cast<uint32_t>(i % 40);
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = NS_TCP_SYN;
    }

    ns_engine_t* e_single = ns_engine_create(&cfg);
    ns_engine_t* e_batch = ns_engine_create(&cfg);
    std::vector<uint32_t> f_single(batch.size(), 0), f_batch(batch.size(), 0);
    std::vector<double> x_single(batch.size() * NS_NUM_FEATURES, 0.0);
    std::vector<double> x_batch(batch.size() * NS_NUM_FEATURES, 0.0);

    for (size_t i = 0; i < batch.size(); ++i) {
        expect_true(
            ns_ingest_event_ex(e_single, &batch[i], &f_single[i], &x_single[i * NS_NUM_FEATURES]) == 0,
            "single ingest ok"
        );
    }
    expect_true(
        ns_ingest_batch(e_batch, batch.data(), batch.size(), f_batch.data(), x_batch.data()) == 0,
        "batch ingest ok"
    );
    for (size_t i = 0; i < batch.size(); ++i) {
        expect_true(f_single[i] == f_batch[i], "single vs batch flag parity");
        for (size_t j = 0; j < NS_NUM_FEATURES; ++j) {
            expect_near(x_single[i * NS_NUM_FEATURES + j], x_batch[i * NS_NUM_FEATURES + j], 1e-12, "single vs batch feature parity");
        }
    }
    ns_engine_destroy(e_single);

    /* 100,000-unique-IP flood storm verifying bounded memory eviction under ASan + UBSan */
    ns_engine_reset(e_batch);
    constexpr size_t kStorm = 100000u;
    std::vector<ns_event_t> storm(kStorm);
    for (size_t i = 0; i < kStorm; ++i) {
        ns_event_t& ev = storm[i];
        ev.timestamp = 2000.0 + static_cast<double>(i) * 0.0001;
        ev.src_ip = 0x0B000000u + static_cast<uint32_t>(i);
        ev.dst_ip = 0x0C000000u + static_cast<uint32_t>(i % 2000u);
        ev.src_port = static_cast<uint16_t>(1024u + (i % 60000u));
        ev.dst_port = static_cast<uint16_t>(80u + (i % 100u));
        ev.pkt_len = 60u;
        ev.proto = NS_PROTO_TCP;
        ev.tcp_flags = NS_TCP_SYN;
    }
    expect_true(ns_ingest_batch(e_batch, storm.data(), storm.size(), nullptr, nullptr) == 0, "100k storm batch ok");

    ns_engine_stats_t st{};
    expect_true(ns_engine_get_stats(e_batch, &st) == 0, "stats retrieval ok");
    expect_true(st.events_processed == kStorm, "exact 100k events processed");
    expect_true(st.active_sources <= cfg.max_sources, "active_sources strictly bounded");
    expect_true(st.active_targets <= cfg.max_targets, "active_targets strictly bounded");
    expect_true(st.source_evictions == (kStorm - cfg.max_sources), "exact source eviction count");
    expect_true(st.target_evictions > 0u, "target evictions recorded");

    std::printf(
        "[PASS] 100k-unique-IP storm: processed=%llu active_sources=%u/%u source_evictions=%llu active_targets=%u/%u target_evictions=%llu\n",
        static_cast<unsigned long long>(st.events_processed),
        st.active_sources,
        st.max_sources_cap,
        static_cast<unsigned long long>(st.source_evictions),
        st.active_targets,
        st.max_targets_cap,
        static_cast<unsigned long long>(st.target_evictions)
    );
    ns_engine_destroy(e_batch);
}

} // namespace

int main() {
    test_abi_and_null_guards();
    test_entropy_and_tls_prefilter();
    test_welford_and_detectors();
    test_batch_parity_and_100k_eviction_storm();

    if (g_failures != 0) {
        std::fprintf(stderr, "NATIVE C++20 TEST SUITE FAILED (%d failures)\n", g_failures);
        return 1;
    }
    std::printf("ALL NATIVE C++20 CORE TESTS PASSED (0 failures)\n");
    return 0;
}
