#include "tailrtc_internal.h"

#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#if defined(_WIN32)
#include <mswsock.h>
#ifndef SIO_UDP_CONNRESET
#define SIO_UDP_CONNRESET _WSAIOW(IOC_VENDOR, 12)
#endif
#else
#include <fcntl.h>
#include <poll.h>
#include <sys/time.h>
#endif

#include <mbedtls/entropy.h>
#include <mbedtls/platform_util.h>

#if defined(__APPLE__)
#include <pthread/qos.h>
#endif

#define TAILRTC_STUN_TX_RING 32u
#define TAILRTC_HISTORY_SLOTS 1024u
#define TAILRTC_HISTORY_MASK  (TAILRTC_HISTORY_SLOTS - 1u)
#define TAILRTC_AUDIO_RING_SLOTS 64u
#define TAILRTC_AUDIO_RING_MASK  (TAILRTC_AUDIO_RING_SLOTS - 1u)
#define TAILRTC_AUDIO_SLOT_MAX   512u

typedef struct tailrtc_audio_slot_s {
    _Alignas(4) uint8_t data[TAILRTC_AUDIO_SLOT_MAX];
    uint16_t len;
    uint32_t rtp_ts;
} tailrtc_audio_slot_t;

typedef struct tailrtc_rtp_hist_entry_s {
    uint16_t seq;
    uint16_t hdr_len;
    uint16_t payload_len;
    uint8_t valid;
    uint8_t twcc_offset;
    uint64_t send_ms;
    uint64_t last_rtx_ms;
    uint8_t data[TAILRTC_SLAB_SLOT_SIZE];
} tailrtc_rtp_hist_entry_t;

struct tailrtc_s {
    tailrtc_config_t config;

    tailrtc_sock_t sock;
    int is_dual_stack;
    uint16_t local_port;
#if defined(_WIN32)
    tailrtc_sock_t wake_sock;
#else
    int wake_pipe[2];
#endif
    _Atomic int tailscale_only;

    char local_ufrag[16];
    char local_pwd[32];
    char preferred_codec[16];
    uint64_t ice_tie_breaker;
    uint32_t video_ssrc;
    uint32_t rtx_ssrc;
    uint32_t audio_ssrc;
    uint32_t sdp_version;

    tailrtc_stun_tx_t stun_txs[TAILRTC_STUN_TX_RING];
    size_t stun_tx_count;
    size_t stun_tx_next;

    tailrtc_sdp_offer_t offer;
    int has_offer;
    int local_is_dtls_server;

    struct sockaddr_storage remote_candidates[TAILRTC_MAX_CANDIDATES];
    socklen_t remote_candidate_lens[TAILRTC_MAX_CANDIDATES];
    size_t remote_candidate_count;
    struct sockaddr_storage remote_addr;
    socklen_t remote_addr_len;
    int has_remote_addr;
    int remote_nominated;
    struct sockaddr_storage pending_remote_addr;
    socklen_t pending_remote_addr_len;
    int has_pending_remote_addr;
    uint64_t last_consent_ms;

    tailrtc_dtls_t *dtls;
    tailrtc_sctp_t *sctp;
    _Atomic uint32_t peer_max_dc_msg_size;
    _Atomic(tailrtc_srtp_t *) srtp;

    tailrtc_rtp_sender_t rtp_sender;
    tailrtc_rtp_sender_t audio_rtp_sender;
    tailrtc_rtcp_fir_state_t fir_state;
    tailrtc_mutex_t send_lock;
    tailrtc_slab_t tx_slab;

    /* Priority audio ring (zero malloc, bypasses video pacer) */
    tailrtc_mutex_t audio_lock;
    tailrtc_audio_slot_t audio_ring[TAILRTC_AUDIO_RING_SLOTS];
    _Atomic uint32_t audio_head;
    _Atomic uint32_t audio_tail;
    _Atomic int video_enabled;
    _Atomic int audio_enabled;
    _Atomic uint8_t audio_pt;
    _Atomic int audio_stereo;

    /* I/O-thread-only TX/RTX/BWE/Pacer state (zero lock contention on hot path) */
    uint16_t rtx_seq;
    uint16_t twcc_seq;
    int has_protected_slot;
    uint32_t protected_slot_idx;
    uint16_t protected_slot_twcc_seq;
    int protected_slot_has_twcc;
    double pacer_tokens_bytes;
    uint64_t pacer_last_us;
    uint64_t socket_stall_since_ms;
    tailrtc_bwe_t bwe;
    tailrtc_rtp_hist_entry_t rtp_history[TAILRTC_HISTORY_SLOTS];

    /* Atomic bitrate limit updates from API thread -> I/O thread */
    _Atomic uint32_t desired_min_bps;
    _Atomic uint32_t desired_max_bps;
    _Atomic int limits_dirty;

#if defined(_WIN32)
    HANDLE io_thread;
    DWORD io_thread_id;
#else
    pthread_t io_thread;
#endif
    int io_thread_started;
    _Atomic int stop_flag;
    _Atomic int destroy_deferred;

    _Atomic int connected;
    _Atomic int ice_connected;
    _Atomic int dtls_connected;
    _Atomic int dtls_failed;
    _Atomic int disconnected_notified;
    _Atomic uint64_t last_kf_req_ms;

    tailrtc_mutex_t stats_lock;
    uint64_t packets_sent;
    uint64_t bytes_sent;
    uint64_t frames_sent;
    uint64_t keyframes_sent;
    uint64_t pli_count;
    uint64_t fir_count;
    uint64_t nack_count;
    uint64_t retransmitted_packets_sent;
    uint64_t retransmitted_bytes_sent;
    uint64_t rtcp_sr_sent;
    uint64_t rtcp_rr_received;
    uint64_t audio_packets_sent;
    uint64_t audio_bytes_sent;
    double rtt_ms;
    uint32_t available_outgoing_bitrate_bps;
    uint32_t target_bitrate_bps;
    tailrtc_video_codec_t negotiated_codec;
    uint8_t negotiated_h264_pt;
    uint8_t negotiated_video_pt;
    uint8_t negotiated_rtx_pt;
    uint8_t negotiated_twcc_ext_id;
    char negotiated_profile_level_id[16];
    char negotiated_fmtp[128];
};

#if defined(_WIN32)
static tailrtc_once_t g_wsa_once = TAILRTC_ONCE_INIT;
static int g_wsa_status = -1;
static void wsa_init_once(void)
{
    WSADATA wsa;
    g_wsa_status = (WSAStartup(MAKEWORD(2, 2), &wsa) == 0) ? 0 : -1;
}
static int ensure_wsa_init(void)
{
    tailrtc_once(&g_wsa_once, wsa_init_once);
    return g_wsa_status;
}

static uint64_t qpc_freq_hz(void)
{
    static _Atomic uint64_t freq = 0;
    uint64_t f = atomic_load_explicit(&freq, memory_order_relaxed);
    if (f == 0) {
        LARGE_INTEGER li;
        QueryPerformanceFrequency(&li);
        f = (li.QuadPart > 0) ? (uint64_t)li.QuadPart : 10000000ULL;
        atomic_store_explicit(&freq, f, memory_order_relaxed);
    }
    return f;
}

uint64_t tailrtc_now_ms(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t f = qpc_freq_hz();
    uint64_t c = (uint64_t)now.QuadPart;
    return (c / f) * 1000ULL + ((c % f) * 1000ULL) / f;
}

uint64_t tailrtc_now_us(void)
{
    LARGE_INTEGER now;
    QueryPerformanceCounter(&now);
    uint64_t f = qpc_freq_hz();
    uint64_t c = (uint64_t)now.QuadPart;
    return (c / f) * 1000000ULL + ((c % f) * 1000000ULL) / f;
}

uint64_t tailrtc_now_unix_us(void)
{
    FILETIME ft;
    GetSystemTimePreciseAsFileTime(&ft);
    ULARGE_INTEGER uli;
    uli.LowPart = ft.dwLowDateTime;
    uli.HighPart = ft.dwHighDateTime;
    uint64_t us1601 = uli.QuadPart / 10ULL;
    const uint64_t k_epoch_diff_us = 11644473600000000ULL;
    return (us1601 > k_epoch_diff_us) ? (us1601 - k_epoch_diff_us) : 0ULL;
}
#else
uint64_t tailrtc_now_ms(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000ULL + (uint64_t)(ts.tv_nsec / 1000000L);
}

uint64_t tailrtc_now_us(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000ULL + (uint64_t)(ts.tv_nsec / 1000L);
}

uint64_t tailrtc_now_unix_us(void)
{
    struct timeval tv;
    gettimeofday(&tv, NULL);
    return (uint64_t)tv.tv_sec * 1000000ULL + (uint64_t)tv.tv_usec;
}
#endif

static int random_bytes(uint8_t *out, size_t len)
{
    mbedtls_entropy_context ent;
    mbedtls_entropy_init(&ent);
    int rc = mbedtls_entropy_func(&ent, out, len);
    mbedtls_entropy_free(&ent);
    return (rc == 0) ? 0 : -1;
}

static int random_alnum(char *out, size_t count)
{
    static const char k_chars[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
    uint8_t raw[64];
    size_t n = count < sizeof(raw) ? count : sizeof(raw);
    if (random_bytes(raw, n) != 0) {
        out[0] = '\0';
        return -1;
    }
    for (size_t i = 0; i < n; i++) {
        out[i] = k_chars[raw[i] % (sizeof(k_chars) - 1u)];
    }
    out[n] = '\0';
    return 0;
}

static int is_tailscale_ipv4_be(uint32_t addr_be)
{
    uint32_t ip_host = ntohl(addr_be);
    /* Tailscale CGNAT range: 100.64.0.0/10 */
    return (ip_host & 0xFFC00000u) == 0x64400000u;
}

static int is_tailscale_sockaddr(const struct sockaddr_storage *ss)
{
    if (!ss) {
        return 0;
    }
    if (ss->ss_family == AF_INET) {
        const struct sockaddr_in *sin = (const struct sockaddr_in *)ss;
        return is_tailscale_ipv4_be(sin->sin_addr.s_addr);
    }
    if (ss->ss_family == AF_INET6) {
        const struct sockaddr_in6 *sin6 = (const struct sockaddr_in6 *)ss;
        const uint8_t *b = sin6->sin6_addr.s6_addr;
        /* IPv4-mapped IPv6 ::ffff:100.64.0.0/106 */
        if (IN6_IS_ADDR_V4MAPPED(&sin6->sin6_addr)) {
            uint32_t addr_be = 0;
            memcpy(&addr_be, b + 12, 4);
            return is_tailscale_ipv4_be(addr_be);
        }
        /* Tailscale IPv6 ULA range: fd7a:115c:a1e0::/48 */
        return (b[0] == 0xfdu && b[1] == 0x7au &&
                b[2] == 0x11u && b[3] == 0x5cu &&
                b[4] == 0xa1u && b[5] == 0xe0u);
    }
    return 0;
}

static int normalize_peer_addr(const tailrtc_t *rtc,
                               const struct sockaddr_storage *in,
                               struct sockaddr_storage *out,
                               socklen_t *out_len)
{
    if (!rtc || !in || !out || !out_len) {
        return -1;
    }
    memset(out, 0, sizeof(*out));
    if (rtc->is_dual_stack) {
        if (in->ss_family == AF_INET) {
            const struct sockaddr_in *sa4 = (const struct sockaddr_in *)in;
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)out;
            sa6->sin6_family = AF_INET6;
            sa6->sin6_port = sa4->sin_port;
            sa6->sin6_addr.s6_addr[10] = 0xFFu;
            sa6->sin6_addr.s6_addr[11] = 0xFFu;
            memcpy(sa6->sin6_addr.s6_addr + 12, &sa4->sin_addr.s_addr, 4);
            *out_len = (socklen_t)sizeof(struct sockaddr_in6);
            return 0;
        }
        if (in->ss_family == AF_INET6) {
            memcpy(out, in, sizeof(struct sockaddr_in6));
            *out_len = (socklen_t)sizeof(struct sockaddr_in6);
            return 0;
        }
        return -1;
    } else {
        if (in->ss_family == AF_INET) {
            memcpy(out, in, sizeof(struct sockaddr_in));
            *out_len = (socklen_t)sizeof(struct sockaddr_in);
            return 0;
        }
        if (in->ss_family == AF_INET6) {
            const struct sockaddr_in6 *sa6 = (const struct sockaddr_in6 *)in;
            if (IN6_IS_ADDR_V4MAPPED(&sa6->sin6_addr)) {
                struct sockaddr_in *sa4 = (struct sockaddr_in *)out;
                sa4->sin_family = AF_INET;
                sa4->sin_port = sa6->sin6_port;
                memcpy(&sa4->sin_addr.s_addr, sa6->sin6_addr.s6_addr + 12, 4);
                *out_len = (socklen_t)sizeof(struct sockaddr_in);
                return 0;
            }
        }
        return -1;
    }
}

static int sockaddr_eq_storage(const struct sockaddr_storage *a, const struct sockaddr_storage *b)
{
    return tailrtc_sockaddr_eq((const struct sockaddr *)a, (const struct sockaddr *)b);
}

static int set_active_peer(tailrtc_t *rtc, const struct sockaddr_storage *peer, socklen_t peer_len)
{
    if (!rtc || !peer || peer_len == 0) {
        return -1;
    }
    if (atomic_load_explicit(&rtc->tailscale_only, memory_order_acquire) &&
        !is_tailscale_sockaddr(peer)) {
        return -1;
    }
    int peer_changed = (!rtc->has_remote_addr || !sockaddr_eq_storage(&rtc->remote_addr, peer));
    rtc->remote_addr = *peer;
    rtc->remote_addr_len = peer_len;
    rtc->has_remote_addr = 1;
    if (peer_changed && !atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire)) {
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->rtt_ms = 0.0;
        tailrtc_mutex_unlock(&rtc->stats_lock);
    }
    return 0;
}

static int set_pending_peer(tailrtc_t *rtc, const struct sockaddr_storage *peer, socklen_t peer_len)
{
    if (!rtc || !peer || peer_len == 0) {
        return -1;
    }
    if (atomic_load_explicit(&rtc->tailscale_only, memory_order_acquire) &&
        !is_tailscale_sockaddr(peer)) {
        return -1;
    }
    rtc->pending_remote_addr = *peer;
    rtc->pending_remote_addr_len = peer_len;
    rtc->has_pending_remote_addr = 1;
    return 0;
}

static volatile uint16_t g_port_min = 0, g_port_max = 0;

void tailrtc_set_port_range(uint16_t port_min, uint16_t port_max)
{
    g_port_min = port_min;
    g_port_max = port_max;
}

/* Bind to the first free port in the configured range, else an ephemeral one. */
static int bind_port_range(tailrtc_sock_t fd, struct sockaddr *sa, socklen_t len, uint16_t *port_be)
{
    uint16_t lo = g_port_min, hi = g_port_max;
    if (lo == 0 || hi < lo) {
        *port_be = 0;
        return bind(fd, sa, len);
    }
    for (uint32_t p = lo; p <= hi; p++) {
        *port_be = htons((uint16_t)p);
        if (bind(fd, sa, len) == 0) return 0;
    }
    return -1;
}

static void set_nonblocking(tailrtc_sock_t fd)
{
#if defined(_WIN32)
    u_long one = 1;
    (void)ioctlsocket(fd, FIONBIO, &one);
#else
    int flags = fcntl(fd, F_GETFL, 0);
    if (flags >= 0) {
        (void)fcntl(fd, F_SETFL, flags | O_NONBLOCK);
    }
#endif
}

static void disable_udp_connreset(tailrtc_sock_t fd)
{
#if defined(_WIN32)
    BOOL new_behavior = FALSE;
    DWORD bytes = 0;
    (void)WSAIoctl(fd, SIO_UDP_CONNRESET, &new_behavior, sizeof(new_behavior),
                   NULL, 0, &bytes, NULL, NULL);
#else
    (void)fd;
#endif
}

static void wake_io_thread(tailrtc_t *rtc)
{
#if defined(_WIN32)
    if (tailrtc_sock_is_valid(rtc->wake_sock)) {
        char b = 1;
        (void)send(rtc->wake_sock, &b, 1, 0);
    }
#else
    if (rtc->wake_pipe[1] >= 0) {
        uint8_t b = 1;
        ssize_t ignored = write(rtc->wake_pipe[1], &b, 1);
        (void)ignored;
    }
#endif
}

static int dtls_udp_send_cb(void *ctx, const uint8_t *buf, size_t len)
{
    tailrtc_t *rtc = (tailrtc_t *)ctx;
    if (!rtc || !rtc->has_remote_addr || !tailrtc_sock_is_valid(rtc->sock)) {
        return -1;
    }
    ssize_t n = tailrtc_sendto(rtc->sock, buf, len, 0,
                               (const struct sockaddr *)&rtc->remote_addr,
                               rtc->remote_addr_len);
    return (n < 0) ? -1 : (int)n;
}

static int sctp_dtls_send_cb(void *ctx, const uint8_t *buf, size_t len)
{
    tailrtc_t *rtc = (tailrtc_t *)ctx;
    if (!rtc || !rtc->dtls || !atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire)) {
        return -1;
    }
    return tailrtc_dtls_write_app_data(rtc->dtls, buf, len);
}

static void sctp_dc_open_cb(void *ctx, uint16_t stream_id, const char *label)
{
    (void)stream_id;
    tailrtc_t *rtc = (tailrtc_t *)ctx;
    if (!rtc || !rtc->config.on_datachannel_open ||
        atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return;
    }
    rtc->config.on_datachannel_open(rtc->config.user_data, label ? label : "");
}

static void sctp_dc_msg_cb(void *ctx, uint16_t stream_id, uint32_t ppid,
                           const uint8_t *data, size_t len)
{
    (void)stream_id;
    (void)ppid;
    tailrtc_t *rtc = (tailrtc_t *)ctx;
    if (!rtc || !rtc->config.on_datachannel_message ||
        atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return;
    }
    rtc->config.on_datachannel_message(rtc->config.user_data, data, len);
}

static void fire_cb_void(tailrtc_t *rtc, void (*cb)(void *))
{
    if (!cb || atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return;
    }
    cb(rtc->config.user_data);
}

/* CRITICAL deadlock rule: ONLY ever call from io_thread_main (never from tailrtc_send_video_frame*). */
static void fire_target_bitrate(tailrtc_t *rtc, uint32_t bitrate_bps)
{
    if (!rtc->config.on_target_bitrate ||
        atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return;
    }
    rtc->config.on_target_bitrate(rtc->config.user_data, bitrate_bps);
}

static void fire_request_keyframe(tailrtc_t *rtc)
{
    if (!rtc->config.on_request_keyframe ||
        atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return;
    }
    uint64_t now = tailrtc_now_ms();
    uint64_t prev = atomic_load_explicit(&rtc->last_kf_req_ms, memory_order_relaxed);
    while (prev == 0 || (now >= prev && (now - prev) >= 300ULL)) {
        uint64_t next = now == 0 ? 1ULL : now;
        if (atomic_compare_exchange_weak_explicit(
                &rtc->last_kf_req_ms, &prev, next,
                memory_order_acq_rel, memory_order_relaxed)) {
            fire_cb_void(rtc, rtc->config.on_request_keyframe);
            return;
        }
    }
}

static void notify_disconnected_once(tailrtc_t *rtc)
{
    atomic_store_explicit(&rtc->connected, 0, memory_order_release);
    atomic_store_explicit(&rtc->dtls_connected, 0, memory_order_release);
    atomic_store_explicit(&rtc->dtls_failed, 1, memory_order_release);
    int expected = 0;
    if (atomic_compare_exchange_strong_explicit(
            &rtc->disconnected_notified, &expected, 1,
            memory_order_acq_rel, memory_order_relaxed)) {
        fire_cb_void(rtc, rtc->config.on_disconnected);
    }
}

static int offer_video_send_enabled(const tailrtc_sdp_offer_t *offer)
{
    if (!offer || !offer->has_video ||
        offer->video_mline_idx < 0 ||
        (size_t)offer->video_mline_idx >= offer->msection_count) {
        return 0;
    }
    tailrtc_sdp_dir_t vdir = offer->msections[offer->video_mline_idx].direction;
    return (vdir == TAILRTC_DIR_RECVONLY || vdir == TAILRTC_DIR_SENDRECV) ? 1 : 0;
}

static void drain_dtls_rx(tailrtc_t *rtc)
{
    uint8_t sctp_buf[1600];
    for (;;) {
        int slen = tailrtc_dtls_read_app_data(rtc->dtls, sctp_buf, sizeof(sctp_buf));
        if (slen > 0) {
            if (rtc->sctp) {
                (void)tailrtc_sctp_feed_packet(rtc->sctp, sctp_buf, (size_t)slen, tailrtc_now_ms());
            }
            continue;
        }
        if (slen < 0) {
            notify_disconnected_once(rtc);
        }
        break;
    }
}

static void maybe_apply_initial_rtt_bwe(tailrtc_t *rtc, double rtt_ms)
{
    uint32_t new_bps = 0;
    if (tailrtc_bwe_on_initial_rtt(&rtc->bwe, rtt_ms, &new_bps) > 0) {
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->available_outgoing_bitrate_bps = rtc->bwe.target_bps;
        rtc->target_bitrate_bps = rtc->bwe.target_bps;
        tailrtc_mutex_unlock(&rtc->stats_lock);
        fire_target_bitrate(rtc, new_bps);
    }
}

static void on_dtls_completed(tailrtc_t *rtc, tailrtc_srtp_keys_t *keys)
{
    tailrtc_srtp_t *srtp = tailrtc_srtp_create(keys);
    mbedtls_platform_zeroize(keys, sizeof(*keys));
    if (!srtp) {
        notify_disconnected_once(rtc);
        return;
    }

    if (rtc->last_consent_ms == 0) {
        rtc->last_consent_ms = tailrtc_now_ms();
    }
    atomic_store_explicit(&rtc->srtp, srtp, memory_order_release);
    atomic_store_explicit(&rtc->dtls_connected, 1, memory_order_release);
    atomic_store_explicit(&rtc->connected, 1, memory_order_release);

    if (rtc->sctp) {
        tailrtc_sctp_start(rtc->sctp, tailrtc_now_ms());
    }

    tailrtc_mutex_lock(&rtc->stats_lock);
    double init_rtt = rtc->rtt_ms;
    tailrtc_mutex_unlock(&rtc->stats_lock);
    maybe_apply_initial_rtt_bwe(rtc, init_rtt);

    fire_cb_void(rtc, rtc->config.on_connected);
}

static void send_stun_check_to(tailrtc_t *rtc, const struct sockaddr_storage *dest, socklen_t dest_len)
{
    if (atomic_load_explicit(&rtc->tailscale_only, memory_order_acquire) &&
        !is_tailscale_sockaddr(dest)) {
        return;
    }
    uint8_t req[640];
    uint8_t tx_id[12];
    if (random_bytes(tx_id, sizeof(tx_id)) != 0) {
        return;
    }
    uint8_t acc = 0;
    for (size_t i = 0; i < sizeof(tx_id); i++) {
        acc |= tx_id[i];
    }
    if (acc == 0) {
        tx_id[0] = 1;
    }

    int req_len = tailrtc_stun_build_binding_request(
        rtc->offer.remote_ufrag,
        rtc->local_ufrag,
        rtc->offer.remote_pwd,
        rtc->ice_tie_breaker,
        tx_id,
        req,
        sizeof(req));
    if (req_len <= 0) {
        return;
    }

    memcpy(rtc->stun_txs[rtc->stun_tx_next].id, tx_id, 12);
    rtc->stun_txs[rtc->stun_tx_next].dest = *dest;
    rtc->stun_txs[rtc->stun_tx_next].sent_us = tailrtc_now_us();
    rtc->stun_tx_next = (rtc->stun_tx_next + 1u) % TAILRTC_STUN_TX_RING;
    if (rtc->stun_tx_count < TAILRTC_STUN_TX_RING) {
        rtc->stun_tx_count++;
    }

    (void)tailrtc_sendto(rtc->sock, req, (size_t)req_len, 0,
                 (const struct sockaddr *)dest,
                 dest_len);
}

static void send_outbound_stun_checks(tailrtc_t *rtc)
{
    if (atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed) && rtc->has_remote_addr) {
        send_stun_check_to(rtc, &rtc->remote_addr, rtc->remote_addr_len);
        if (rtc->has_pending_remote_addr) {
            send_stun_check_to(rtc, &rtc->pending_remote_addr, rtc->pending_remote_addr_len);
        }
        return;
    }

    for (size_t i = 0; i < rtc->remote_candidate_count; i++) {
        send_stun_check_to(rtc, &rtc->remote_candidates[i], rtc->remote_candidate_lens[i]);
    }
}

static void maybe_send_rtcp_sr(tailrtc_t *rtc)
{
    if (!atomic_load_explicit(&rtc->connected, memory_order_acquire) || !rtc->has_remote_addr) {
        return;
    }

    tailrtc_srtp_t *srtp = atomic_load_explicit(&rtc->srtp, memory_order_acquire);
    if (!srtp) {
        return;
    }

    _Alignas(4) uint8_t sr_buf[128];
    int sr_len = 0;

    tailrtc_mutex_lock(&rtc->send_lock);
    if (rtc->rtp_sender.packets_sent > 0) {
        sr_len = tailrtc_rtcp_build_sr(&rtc->rtp_sender,
                                       tailrtc_now_unix_us(),
                                       tailrtc_now_ms(),
                                       sr_buf,
                                       sizeof(sr_buf));
    }
    tailrtc_mutex_unlock(&rtc->send_lock);

    if (sr_len > 0) {
        int rc = tailrtc_srtp_protect_rtcp(srtp, sr_buf, &sr_len, (int)sizeof(sr_buf));
        if (rc == 0) {
            (void)tailrtc_sendto(rtc->sock, sr_buf, (size_t)sr_len, 0,
                         (const struct sockaddr *)&rtc->remote_addr,
                         rtc->remote_addr_len);
            tailrtc_mutex_lock(&rtc->stats_lock);
            rtc->rtcp_sr_sent++;
            tailrtc_mutex_unlock(&rtc->stats_lock);
        }
    }

    /* Emit audio RTCP SR (48 kHz clock) independently when audio is active */
    if (rtc->audio_rtp_sender.packets_sent > 0) {
        _Alignas(4) uint8_t asr_buf[128];
        int asr_len = tailrtc_rtcp_build_sr_clock(&rtc->audio_rtp_sender,
                                                  48000u,
                                                  tailrtc_now_unix_us(),
                                                  tailrtc_now_ms(),
                                                  asr_buf,
                                                  sizeof(asr_buf));
        if (asr_len > 0 &&
            tailrtc_srtp_protect_rtcp(srtp, asr_buf, &asr_len, (int)sizeof(asr_buf)) == 0) {
            (void)tailrtc_sendto(rtc->sock, asr_buf, (size_t)asr_len, 0,
                         (const struct sockaddr *)&rtc->remote_addr,
                         rtc->remote_addr_len);
            tailrtc_mutex_lock(&rtc->stats_lock);
            rtc->rtcp_sr_sent++;
            tailrtc_mutex_unlock(&rtc->stats_lock);
        }
    }
}

static void compute_pacer_params(const tailrtc_t *rtc,
                                 double *out_pacing_bps,
                                 double *out_max_burst_bytes)
{
    double target_bps = (double)(rtc->bwe.target_bps > 0 ? rtc->bwe.target_bps : 4000000u);
    double pacing_bps = target_bps * 2.5;
    if (pacing_bps < 2500000.0) {
        pacing_bps = 2500000.0;
    }
    int in_overuse = (rtc->bwe.bw_state == TAILRTC_BW_OVERUSE || rtc->bwe.rate_state == 2);
    double max_burst_bytes;
    if (in_overuse) {
        double floor_bytes = (target_bps / 8.0) * 0.060;
        if (floor_bytes > 24576.0) floor_bytes = 24576.0;
        if (floor_bytes < 8192.0) floor_bytes = 8192.0;
        max_burst_bytes = (pacing_bps / 8.0) * 0.015;
        if (max_burst_bytes < floor_bytes) {
            max_burst_bytes = floor_bytes;
        }
    } else if (!rtc->bwe.had_overuse) {
        max_burst_bytes = (pacing_bps / 8.0) * 0.040;
        if (max_burst_bytes < 65536.0) {
            max_burst_bytes = 65536.0;
        }
    } else {
        /* After congestion has been observed, scale burst floor with target_bps so
         * low-bitrate bottlenecks (e.g. 2 Mbps) aren't flooded by 64 KB spikes. */
        double floor_bytes = (target_bps / 8.0) * 0.060;
        if (floor_bytes > 65536.0) floor_bytes = 65536.0;
        if (floor_bytes < 12288.0) floor_bytes = 12288.0;
        max_burst_bytes = (pacing_bps / 8.0) * 0.040;
        if (max_burst_bytes < floor_bytes) {
            max_burst_bytes = floor_bytes;
        }
    }
    if (out_pacing_bps) {
        *out_pacing_bps = pacing_bps;
    }
    if (out_max_burst_bytes) {
        *out_max_burst_bytes = max_burst_bytes;
    }
}

static void handle_nack_retransmissions(tailrtc_t *rtc,
                                        const uint16_t *seqs,
                                        size_t seq_count)
{
    if (rtc->offer.rtx_pt == 0 || !rtc->has_remote_addr ||
        !atomic_load_explicit(&rtc->connected, memory_order_acquire)) {
        return;
    }
    tailrtc_srtp_t *srtp = atomic_load_explicit(&rtc->srtp, memory_order_acquire);
    if (!srtp) {
        return;
    }

    double max_burst_bytes = 65536.0;
    compute_pacer_params(rtc, NULL, &max_burst_bytes);

    uint64_t now_ms = tailrtc_now_ms();
    uint64_t rtx_pkts = 0;
    uint64_t rtx_bytes = 0;
    _Alignas(4) uint8_t rtx_buf[TAILRTC_SLAB_SLOT_SIZE];

    for (size_t i = 0; i < seq_count; i++) {
        uint16_t orig_seq = seqs[i];
        tailrtc_rtp_hist_entry_t *entry = &rtc->rtp_history[orig_seq & TAILRTC_HISTORY_MASK];
        if (!entry->valid || entry->seq != orig_seq) {
            continue;
        }
        /* Ignore stale packets (> 600 ms old) or recently retransmitted (< 20 ms) */
        if (now_ms < entry->send_ms || (now_ms - entry->send_ms) > 600ULL) {
            continue;
        }
        if (entry->last_rtx_ms > 0 && now_ms >= entry->last_rtx_ms &&
            (now_ms - entry->last_rtx_ms) < 20ULL) {
            continue;
        }

        int has_twcc = (entry->twcc_offset >= 16u &&
                        (size_t)entry->twcc_offset + 2u <= entry->hdr_len);
        uint16_t cand_twcc_seq = rtc->twcc_seq;
        uint16_t cand_rtx_seq = rtc->rtx_seq;

        int pkt_len = tailrtc_rtp_build_rtx_packet(
            entry->data,
            entry->hdr_len,
            entry->payload_len,
            rtc->offer.rtx_pt,
            rtc->rtx_ssrc,
            cand_rtx_seq,
            entry->twcc_offset,
            has_twcc ? cand_twcc_seq : 0u,
            rtx_buf,
            TAILRTC_SLAB_SLOT_SIZE - 32u);

        if (pkt_len <= 0) {
            continue;
        }

        if (tailrtc_srtp_protect_rtp(srtp, rtx_buf, &pkt_len, (int)sizeof(rtx_buf)) != 0 ||
            pkt_len <= 0) {
            continue;
        }
        /* Advance rtx_seq immediately once tailrtc_srtp_protect_rtp records (rtx_ssrc, cand_rtx_seq)
         * so a transient sendto() failure cannot permanently wedge RTX with replay_fail. */
        rtc->rtx_seq = (uint16_t)(cand_rtx_seq + 1u);

        ssize_t sent = tailrtc_sendto(rtc->sock, rtx_buf, (size_t)pkt_len, 0,
                              (const struct sockaddr *)&rtc->remote_addr,
                              rtc->remote_addr_len);
        if (sent > 0) {
            if (has_twcc) {
                rtc->twcc_seq = (uint16_t)(cand_twcc_seq + 1u);
                tailrtc_bwe_on_packet_sent(&rtc->bwe, cand_twcc_seq, (int64_t)tailrtc_now_us(), (uint16_t)sent, 1);
            }
            rtc->pacer_tokens_bytes -= (double)sent;
            if (rtc->pacer_tokens_bytes < -max_burst_bytes) {
                rtc->pacer_tokens_bytes = -max_burst_bytes;
            }
            entry->last_rtx_ms = now_ms;
            rtx_pkts++;
            rtx_bytes += (uint64_t)sent;
            if (rtx_pkts >= 24u) {
                break;
            }
        }
    }

    if (rtx_pkts > 0) {
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->retransmitted_packets_sent += rtx_pkts;
        rtc->retransmitted_bytes_sent += rtx_bytes;
        rtc->packets_sent += rtx_pkts;
        rtc->bytes_sent += rtx_bytes;
        tailrtc_mutex_unlock(&rtc->stats_lock);
    }
}

static void tailrtc_free_resources(tailrtc_t *rtc)
{
    tailrtc_srtp_t *srtp = atomic_exchange_explicit(&rtc->srtp, NULL, memory_order_acq_rel);
    if (srtp) {
        tailrtc_srtp_destroy(srtp);
    }
    if (rtc->sctp) {
        tailrtc_sctp_destroy(rtc->sctp);
        rtc->sctp = NULL;
    }
    if (rtc->dtls) {
        tailrtc_dtls_destroy(rtc->dtls);
        rtc->dtls = NULL;
    }
    if (tailrtc_sock_is_valid(rtc->sock)) {
        tailrtc_sock_close(rtc->sock);
        rtc->sock = TAILRTC_INVALID_SOCK;
    }
#if defined(_WIN32)
    if (tailrtc_sock_is_valid(rtc->wake_sock)) {
        tailrtc_sock_close(rtc->wake_sock);
        rtc->wake_sock = TAILRTC_INVALID_SOCK;
    }
#else
    if (rtc->wake_pipe[0] >= 0) {
        close(rtc->wake_pipe[0]);
        rtc->wake_pipe[0] = -1;
    }
    if (rtc->wake_pipe[1] >= 0) {
        close(rtc->wake_pipe[1]);
        rtc->wake_pipe[1] = -1;
    }
#endif

    tailrtc_mutex_destroy(&rtc->send_lock);
    tailrtc_mutex_destroy(&rtc->audio_lock);
    tailrtc_mutex_destroy(&rtc->stats_lock);
    free(rtc);
}

/* Priority audio drain: runs on io_thread BEFORE video pacer so 20 ms Opus packets
 * are never delayed behind video bursts. Zero malloc. */
static void drain_audio_ring(tailrtc_t *rtc)
{
    uint32_t tail = atomic_load_explicit(&rtc->audio_tail, memory_order_relaxed);
    uint32_t head = atomic_load_explicit(&rtc->audio_head, memory_order_acquire);
    if (tail == head) {
        return;
    }

    if (!rtc->has_remote_addr || !atomic_load_explicit(&rtc->connected, memory_order_acquire)) {
        atomic_store_explicit(&rtc->audio_tail, head, memory_order_release);
        return;
    }

    tailrtc_srtp_t *srtp = atomic_load_explicit(&rtc->srtp, memory_order_acquire);
    if (!srtp) {
        return;
    }

    uint8_t apt = atomic_load_explicit(&rtc->audio_pt, memory_order_acquire);
    if (apt == 0u) {
        atomic_store_explicit(&rtc->audio_tail, head, memory_order_release);
        return;
    }
    rtc->audio_rtp_sender.pt = apt;

    _Alignas(4) uint8_t pkt[TAILRTC_AUDIO_SLOT_MAX + 32u];
    uint64_t sent_pkts = 0;
    uint64_t sent_bytes = 0;
    uint64_t now_ms = tailrtc_now_ms();

    while (tail != head) {
        const tailrtc_audio_slot_t *slot = &rtc->audio_ring[tail & TAILRTC_AUDIO_RING_MASK];
        uint16_t pay_len = slot->len;
        uint32_t rtp_ts = slot->rtp_ts;
        if (pay_len > 0 && pay_len <= TAILRTC_AUDIO_SLOT_MAX - 32u) {
            int marker = (rtc->audio_rtp_sender.packets_sent == 0u) ? 1 : 0;
            uint16_t seq = rtc->audio_rtp_sender.seq++;
            pkt[0] = 0x80u; /* V=2, P=0, X=0, CC=0 */
            pkt[1] = (uint8_t)((marker ? 0x80u : 0x00u) | (apt & 0x7Fu));
            pkt[2] = (uint8_t)((seq >> 8) & 0xFFu);
            pkt[3] = (uint8_t)(seq & 0xFFu);
            pkt[4] = (uint8_t)((rtp_ts >> 24) & 0xFFu);
            pkt[5] = (uint8_t)((rtp_ts >> 16) & 0xFFu);
            pkt[6] = (uint8_t)((rtp_ts >> 8) & 0xFFu);
            pkt[7] = (uint8_t)(rtp_ts & 0xFFu);
            pkt[8] = (uint8_t)((rtc->audio_ssrc >> 24) & 0xFFu);
            pkt[9] = (uint8_t)((rtc->audio_ssrc >> 16) & 0xFFu);
            pkt[10] = (uint8_t)((rtc->audio_ssrc >> 8) & 0xFFu);
            pkt[11] = (uint8_t)(rtc->audio_ssrc & 0xFFu);
            memcpy(pkt + 12u, slot->data, pay_len);

            int pkt_len = (int)(12u + pay_len);
            if (tailrtc_srtp_protect_rtp(srtp, pkt, &pkt_len, (int)sizeof(pkt)) == 0 && pkt_len > 0) {
                ssize_t sent = tailrtc_sendto(rtc->sock, pkt, (size_t)pkt_len, 0,
                                      (const struct sockaddr *)&rtc->remote_addr,
                                      rtc->remote_addr_len);
                if (sent > 0) {
                    rtc->audio_rtp_sender.packets_sent++;
                    rtc->audio_rtp_sender.octets_sent += (uint32_t)pay_len;
                    rtc->audio_rtp_sender.last_rtp_ts = rtp_ts;
                    rtc->audio_rtp_sender.last_rtp_mono_ms = now_ms;
                    sent_pkts++;
                    sent_bytes += (uint64_t)sent;
                }
            }
        }
        tail++;
        atomic_store_explicit(&rtc->audio_tail, tail, memory_order_release);
    }

    if (sent_pkts > 0) {
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->audio_packets_sent += sent_pkts;
        rtc->audio_bytes_sent += sent_bytes;
        tailrtc_mutex_unlock(&rtc->stats_lock);
    }
}

/* Returns:
 *   0 if slab is drained (or not connected)
 *   1 if backpressured with EAGAIN/EWOULDBLOCK (caller should enable POLLOUT)
 *   2 if backpressured with ENOBUFS (caller should use short poll backoff)
 *   3 if paced by token bucket (caller should use short poll backoff)
 */
static int drain_tx_slab(tailrtc_t *rtc)
{
    uint32_t idx = 0;
    tailrtc_slab_slot_t *slot = NULL;

    if (atomic_exchange_explicit(&rtc->limits_dirty, 0, memory_order_acq_rel)) {
        uint32_t min_bps = atomic_load_explicit(&rtc->desired_min_bps, memory_order_acquire);
        uint32_t max_bps = atomic_load_explicit(&rtc->desired_max_bps, memory_order_acquire);
        uint32_t prev_target = rtc->bwe.target_bps;
        tailrtc_bwe_set_limits(&rtc->bwe, min_bps, max_bps);
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->available_outgoing_bitrate_bps = rtc->bwe.target_bps;
        rtc->target_bitrate_bps = rtc->bwe.target_bps;
        tailrtc_mutex_unlock(&rtc->stats_lock);
        if (rtc->bwe.target_bps != prev_target) {
            rtc->bwe.last_notified_bps = rtc->bwe.target_bps;
            rtc->bwe.last_notify_us = (int64_t)tailrtc_now_us();
            fire_target_bitrate(rtc, rtc->bwe.target_bps);
        }
    }

    if (!rtc->has_remote_addr || !atomic_load_explicit(&rtc->connected, memory_order_acquire)) {
        while (tailrtc_slab_peek_slot(&rtc->tx_slab, &idx) != NULL) {
            tailrtc_slab_release_read(&rtc->tx_slab, idx);
        }
        rtc->has_protected_slot = 0;
        return 0;
    }

    tailrtc_srtp_t *srtp = atomic_load_explicit(&rtc->srtp, memory_order_acquire);
    if (!srtp) {
        return 0;
    }

    /* Token-bucket pacer refill: pace regular video at max(2.5 * target_bps, 2.5 Mbps) */
    double pacing_bps = 2500000.0;
    double max_burst_bytes = 65536.0;
    compute_pacer_params(rtc, &pacing_bps, &max_burst_bytes);

    uint64_t now_us = tailrtc_now_us();
    if (rtc->pacer_last_us == 0) {
        rtc->pacer_last_us = now_us;
        rtc->pacer_tokens_bytes = max_burst_bytes;
    }
    uint64_t dt_us = (now_us > rtc->pacer_last_us) ? (now_us - rtc->pacer_last_us) : 0ULL;
    if (dt_us > 50000ULL) {
        dt_us = 50000ULL;
    }
    rtc->pacer_last_us = now_us;

    rtc->pacer_tokens_bytes += (pacing_bps / 8.0) * ((double)dt_us / 1e6);
    if (rtc->pacer_tokens_bytes > max_burst_bytes) {
        rtc->pacer_tokens_bytes = max_burst_bytes;
    }

    int backpressure = 0;
    int request_keyframe = 0;
    uint64_t sent_pkts = 0;
    uint64_t sent_bytes = 0;

    while ((slot = tailrtc_slab_peek_slot(&rtc->tx_slab, &idx)) != NULL) {
        if (rtc->pacer_tokens_bytes < 0.0) {
            uint64_t now_ms = tailrtc_now_ms();
            const uint64_t stale_ms = 1000ULL;
            if (now_ms > slot->enqueue_ms && (now_ms - slot->enqueue_ms) > stale_ms) {
                /* Pacer backlog grew truly stale (>1s): flush stale slots & request IDR */
                uint64_t dropped = 0;
                do {
                    tailrtc_slab_release_read(&rtc->tx_slab, idx);
                    rtc->has_protected_slot = 0;
                    dropped++;
                } while ((slot = tailrtc_slab_peek_slot(&rtc->tx_slab, &idx)) != NULL &&
                         now_ms > slot->enqueue_ms && (now_ms - slot->enqueue_ms) > stale_ms);
                atomic_fetch_add_explicit(&rtc->tx_slab.drops, dropped, memory_order_relaxed);
                request_keyframe = 1;
                continue;
            }
            backpressure = 3;
            break;
        }

        if (!rtc->has_protected_slot || rtc->protected_slot_idx != idx) {
            uint16_t raw_len = slot->len;
            uint8_t hdr_len = slot->hdr_len;
            uint8_t twcc_off = slot->twcc_offset;

            if (raw_len < 12u || raw_len > TAILRTC_SLAB_SLOT_SIZE - 32u) {
                atomic_fetch_add_explicit(&rtc->tx_slab.drops, 1u, memory_order_relaxed);
                tailrtc_slab_release_read(&rtc->tx_slab, idx);
                continue;
            }

            /* Save unencrypted RTP packet in history ring for NACK/RTX */
            uint16_t seq = (uint16_t)(((uint16_t)slot->data[2] << 8) | slot->data[3]);
            tailrtc_rtp_hist_entry_t *hist = &rtc->rtp_history[seq & TAILRTC_HISTORY_MASK];
            hist->seq = seq;
            hist->hdr_len = hdr_len >= 12u ? hdr_len : 12u;
            hist->payload_len = raw_len >= hist->hdr_len ? (uint16_t)(raw_len - hist->hdr_len) : 0u;
            hist->twcc_offset = twcc_off;
            hist->send_ms = tailrtc_now_ms();
            hist->last_rtx_ms = 0;
            memcpy(hist->data, slot->data, raw_len);
            hist->valid = 1u;

            /* Stamp candidate wire-order TWCC sequence number before SRTP protect */
            int has_twcc = (twcc_off >= 16u && (size_t)twcc_off + 2u <= raw_len);
            uint16_t cand_twcc_seq = rtc->twcc_seq;
            if (has_twcc) {
                slot->data[twcc_off] = (uint8_t)((cand_twcc_seq >> 8) & 0xFFu);
                slot->data[twcc_off + 1u] = (uint8_t)(cand_twcc_seq & 0xFFu);
            }

            int len_io = (int)raw_len;
            int prc = tailrtc_srtp_protect_rtp(srtp, slot->data, &len_io, (int)TAILRTC_SLAB_SLOT_SIZE);
            if (prc != 0 || len_io <= 0 || len_io > (int)TAILRTC_SLAB_SLOT_SIZE) {
                atomic_fetch_add_explicit(&rtc->tx_slab.drops, 1u, memory_order_relaxed);
                tailrtc_slab_release_read(&rtc->tx_slab, idx);
                continue;
            }
            if (has_twcc) {
                rtc->twcc_seq = (uint16_t)(cand_twcc_seq + 1u);
                rtc->protected_slot_has_twcc = 1;
                rtc->protected_slot_twcc_seq = cand_twcc_seq;
            } else {
                rtc->protected_slot_has_twcc = 0;
            }
            slot->len = (uint16_t)len_io;
            rtc->has_protected_slot = 1;
            rtc->protected_slot_idx = idx;
        }

        ssize_t sent = tailrtc_sendto(rtc->sock, slot->data, (size_t)slot->len, 0,
                                      (const struct sockaddr *)&rtc->remote_addr,
                                      rtc->remote_addr_len);
        if (sent < 0) {
#if defined(_WIN32)
            int err = WSAGetLastError();
            if (err == WSAEINTR) {
                continue;
            }
            if (err == WSAEWOULDBLOCK || err == WSAENOBUFS) {
                int is_nobufs = (err == WSAENOBUFS);
#else
            int err = errno;
            if (err == EINTR) {
                continue;
            }
            if (err == EAGAIN || err == EWOULDBLOCK || err == ENOBUFS) {
                int is_nobufs = (err == ENOBUFS);
#endif
                uint64_t now_ms = tailrtc_now_ms();
                if (rtc->socket_stall_since_ms == 0) {
                    rtc->socket_stall_since_ms = now_ms;
                }
                if (now_ms > rtc->socket_stall_since_ms && (now_ms - rtc->socket_stall_since_ms) > 150ULL) {
                    uint64_t dropped = 0;
                    do {
                        tailrtc_slab_release_read(&rtc->tx_slab, idx);
                        rtc->has_protected_slot = 0;
                        dropped++;
                    } while ((slot = tailrtc_slab_peek_slot(&rtc->tx_slab, &idx)) != NULL &&
                             now_ms > slot->enqueue_ms && (now_ms - slot->enqueue_ms) > 150ULL);
                    rtc->socket_stall_since_ms = 0;
                    atomic_fetch_add_explicit(&rtc->tx_slab.drops, dropped, memory_order_relaxed);
                    request_keyframe = 1;
                    continue;
                }
                backpressure = is_nobufs ? 2 : 1;
                break;
            }
            atomic_fetch_add_explicit(&rtc->tx_slab.drops, 1u, memory_order_relaxed);
            rtc->has_protected_slot = 0;
            tailrtc_slab_release_read(&rtc->tx_slab, idx);
            continue;
        }
        rtc->socket_stall_since_ms = 0;

        if (rtc->protected_slot_has_twcc) {
            tailrtc_bwe_on_packet_sent(&rtc->bwe,
                                       rtc->protected_slot_twcc_seq,
                                       (int64_t)tailrtc_now_us(),
                                       (uint16_t)sent,
                                       0);
        }
        rtc->pacer_tokens_bytes -= (double)sent;
        rtc->has_protected_slot = 0;
        sent_pkts++;
        sent_bytes += (uint64_t)sent;
        tailrtc_slab_release_read(&rtc->tx_slab, idx);
    }

    if (sent_pkts > 0) {
        tailrtc_mutex_lock(&rtc->stats_lock);
        rtc->packets_sent += sent_pkts;
        rtc->bytes_sent += sent_bytes;
        tailrtc_mutex_unlock(&rtc->stats_lock);
    }

    if (request_keyframe) {
        fire_request_keyframe(rtc);
    }

    return backpressure;
}

static void *io_thread_main(void *arg)
{
    tailrtc_t *rtc = (tailrtc_t *)arg;
#if defined(__APPLE__)
    (void)pthread_set_qos_class_self_np(QOS_CLASS_USER_INTERACTIVE, 0);
#endif
    tailrtc_mutex_lock(&rtc->send_lock);
    tailrtc_mutex_unlock(&rtc->send_lock);

    uint8_t rx_buf[2048];
    uint8_t stun_resp[128];

    uint64_t last_stun_ms = 0;
    uint64_t last_dtls_tick_ms = 0;
    uint64_t last_sr_ms = tailrtc_now_ms();
    int tx_backpressure = 0;

    while (!atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
#if defined(_WIN32)
        WSAPOLLFD fds[2];
        fds[0].fd = rtc->sock;
        fds[0].events = (SHORT)(POLLRDNORM | (tx_backpressure == 1 ? POLLWRNORM : 0));
        fds[0].revents = 0;
        fds[1].fd = rtc->wake_sock;
        fds[1].events = POLLRDNORM;
        fds[1].revents = 0;

        int poll_timeout_ms = (tx_backpressure == 3) ? 1 : ((tx_backpressure == 2) ? 2 : 15);
        int pr = WSAPoll(fds, 2, poll_timeout_ms);
        if (pr == SOCKET_ERROR && WSAGetLastError() != WSAEINTR) {
            break;
        }

        if (fds[1].revents & POLLRDNORM) {
            char drain[64];
            while (recv(rtc->wake_sock, drain, sizeof(drain), 0) > 0) {
            }
        }

        if (fds[0].revents & POLLRDNORM) {
#else
        struct pollfd fds[2];
        fds[0].fd = rtc->sock;
        fds[0].events = (short)(POLLIN | (tx_backpressure == 1 ? POLLOUT : 0));
        fds[0].revents = 0;
        fds[1].fd = rtc->wake_pipe[0];
        fds[1].events = POLLIN;
        fds[1].revents = 0;

        int poll_timeout_ms = (tx_backpressure == 3) ? 1 : ((tx_backpressure == 2) ? 2 : 15);
        int pr = poll(fds, 2, poll_timeout_ms);
        if (pr < 0 && errno != EINTR) {
            break;
        }

        if (fds[1].revents & POLLIN) {
            uint8_t drain[64];
            while (read(rtc->wake_pipe[0], drain, sizeof(drain)) > 0) {
            }
        }

        if (fds[0].revents & POLLIN) {
#endif
            for (;;) {
                if (atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
                    break;
                }
                struct sockaddr_storage raw_from;
                socklen_t raw_from_len = sizeof(raw_from);
                ssize_t n = tailrtc_recvfrom(rtc->sock, rx_buf, sizeof(rx_buf), 0,
                                             (struct sockaddr *)&raw_from, &raw_from_len);
                if (n <= 0) {
#if defined(_WIN32)
                    if (n < 0 && WSAGetLastError() == WSAEMSGSIZE) {
                        continue;
                    }
#endif
                    break;
                }

                if (atomic_load_explicit(&rtc->tailscale_only, memory_order_acquire) &&
                    !is_tailscale_sockaddr(&raw_from)) {
                    continue;
                }

                struct sockaddr_storage from;
                socklen_t from_len = 0;
                if (normalize_peer_addr(rtc, &raw_from, &from, &from_len) != 0) {
                    continue;
                }

                tailrtc_pkt_kind_t kind = tailrtc_demux_packet(rx_buf, (size_t)n);
                if (kind == TAILRTC_PKT_STUN) {
                    int is_req = 0, use_cand = 0, is_resp = 0, matched_tx_idx = -1, stun_err = 0;
                    int rlen = tailrtc_stun_handle_packet(
                        rx_buf, (size_t)n, (const struct sockaddr *)&from,
                        rtc->local_ufrag, rtc->local_pwd,
                        rtc->offer.remote_ufrag, rtc->offer.remote_pwd,
                        rtc->stun_txs, rtc->stun_tx_count,
                        stun_resp, sizeof(stun_resp),
                        &is_req, &use_cand, &is_resp, &matched_tx_idx, &stun_err);
                    if (rlen > 0) {
                        (void)tailrtc_sendto(rtc->sock, stun_resp, (size_t)rlen, 0,
                                     (const struct sockaddr *)&from, from_len);
                    }
                    if (rlen >= 0) {
                        uint64_t matched_sent_us = 0;
                        if (matched_tx_idx >= 0 && (size_t)matched_tx_idx < TAILRTC_STUN_TX_RING) {
                            matched_sent_us = rtc->stun_txs[matched_tx_idx].sent_us;
                            memset(&rtc->stun_txs[matched_tx_idx], 0, sizeof(rtc->stun_txs[matched_tx_idx]));
                        }
                        if (stun_err == 403) {
                            if (rtc->has_remote_addr && sockaddr_eq_storage(&from, &rtc->remote_addr)) {
                                notify_disconnected_once(rtc);
                                (void)drain_tx_slab(rtc);
                                if (atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
                                    break;
                                }
                            } else if (rtc->has_pending_remote_addr && sockaddr_eq_storage(&from, &rtc->pending_remote_addr)) {
                                rtc->has_pending_remote_addr = 0;
                            }
                        } else if (is_req) {
                            if (!rtc->has_remote_addr) {
                                if (set_active_peer(rtc, &from, from_len) == 0) {
                                    rtc->remote_nominated = use_cand ? 1 : 0;
                                    rtc->has_pending_remote_addr = 0;
                                    if (!atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed)) {
                                        rtc->last_consent_ms = tailrtc_now_ms();
                                        atomic_store_explicit(&rtc->ice_connected, 1, memory_order_release);
                                    }
                                }
                            } else if (use_cand) {
                                if (sockaddr_eq_storage(&from, &rtc->remote_addr)) {
                                    rtc->remote_nominated = 1;
                                    rtc->has_pending_remote_addr = 0;
                                    if (!atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed)) {
                                        rtc->last_consent_ms = tailrtc_now_ms();
                                        atomic_store_explicit(&rtc->ice_connected, 1, memory_order_release);
                                    }
                                } else if (!atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed) ||
                                           (!rtc->remote_nominated &&
                                            !atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire))) {
                                    if (set_active_peer(rtc, &from, from_len) == 0) {
                                        rtc->remote_nominated = 1;
                                        rtc->has_pending_remote_addr = 0;
                                        rtc->last_consent_ms = tailrtc_now_ms();
                                        atomic_store_explicit(&rtc->ice_connected, 1, memory_order_release);
                                    }
                                } else {
                                    if (set_pending_peer(rtc, &from, from_len) == 0) {
                                        send_stun_check_to(rtc, &from, from_len);
                                    }
                                }
                            }
                        } else if (is_resp) {
                            if (!rtc->has_remote_addr) {
                                if (set_active_peer(rtc, &from, from_len) == 0) {
                                    rtc->has_pending_remote_addr = 0;
                                    rtc->last_consent_ms = tailrtc_now_ms();
                                    atomic_store_explicit(&rtc->ice_connected, 1, memory_order_release);
                                }
                            } else if (rtc->has_pending_remote_addr &&
                                       sockaddr_eq_storage(&from, &rtc->pending_remote_addr)) {
                                if (set_active_peer(rtc, &from, from_len) == 0) {
                                    rtc->has_pending_remote_addr = 0;
                                    rtc->last_consent_ms = tailrtc_now_ms();
                                }
                            } else if (sockaddr_eq_storage(&from, &rtc->remote_addr)) {
                                rtc->last_consent_ms = tailrtc_now_ms();
                                if (!atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed)) {
                                    atomic_store_explicit(&rtc->ice_connected, 1, memory_order_release);
                                }
                            }
                            if (matched_sent_us > 0 && rtc->has_remote_addr &&
                                sockaddr_eq_storage(&from, &rtc->remote_addr)) {
                                uint64_t now_us = tailrtc_now_us();
                                if (now_us >= matched_sent_us) {
                                    double stun_rtt_ms = (now_us > matched_sent_us)
                                        ? (double)(now_us - matched_sent_us) / 1000.0 : 0.001;
                                    tailrtc_mutex_lock(&rtc->stats_lock);
                                    if (rtc->rtt_ms <= 0.0) {
                                        rtc->rtt_ms = stun_rtt_ms;
                                    }
                                    tailrtc_mutex_unlock(&rtc->stats_lock);
                                    if (atomic_load_explicit(&rtc->connected, memory_order_acquire)) {
                                        maybe_apply_initial_rtt_bwe(rtc, stun_rtt_ms);
                                    }
                                }
                            }
                        }
                    }
                } else if (kind == TAILRTC_PKT_DTLS) {
                    if (!atomic_load_explicit(&rtc->dtls_failed, memory_order_relaxed) &&
                        atomic_load_explicit(&rtc->ice_connected, memory_order_acquire) &&
                        rtc->has_remote_addr &&
                        sockaddr_eq_storage(&from, &rtc->remote_addr)) {
                        tailrtc_srtp_keys_t keys;
                        int drc = tailrtc_dtls_feed_packet(rtc->dtls, rx_buf, (size_t)n, &keys);
                        if (drc == 1) {
                            on_dtls_completed(rtc, &keys);
                        } else if (drc == 2) {
                            drain_dtls_rx(rtc);
                        } else if (drc < 0) {
                            notify_disconnected_once(rtc);
                        }
                    }
                } else if (kind == TAILRTC_PKT_RTCP) {
                    int rtcp_len = (int)n;
                    tailrtc_srtp_t *srtp = atomic_load_explicit(&rtc->srtp, memory_order_acquire);
                    int urc = srtp ? tailrtc_srtp_unprotect_rtcp(srtp, rx_buf, &rtcp_len) : -1;
                    if (urc == 0) {
                        tailrtc_rtcp_events_t ev;
                        tailrtc_rtcp_parse_compound(rx_buf, (size_t)rtcp_len,
                                                    rtc->video_ssrc, tailrtc_now_unix_us(),
                                                    &rtc->fir_state, &ev);
                        if (ev.got_rr || ev.got_pli || ev.got_fir || ev.got_nack) {
                            tailrtc_mutex_lock(&rtc->stats_lock);
                            if (ev.got_rr) {
                                rtc->rtcp_rr_received++;
                                if (ev.rtt_ms > 0.0) {
                                    rtc->rtt_ms = ev.rtt_ms;
                                }
                            }
                            if (ev.got_pli) rtc->pli_count++;
                            if (ev.got_fir) rtc->fir_count++;
                            if (ev.got_nack) rtc->nack_count++;
                            tailrtc_mutex_unlock(&rtc->stats_lock);
                        }
                        if (ev.got_nack && ev.nack_seq_count > 0) {
                            handle_nack_retransmissions(rtc, ev.nack_seqs, ev.nack_seq_count);
                        }
                        if (ev.got_twcc && ev.twcc_pkt && ev.twcc_len >= 20u) {
                            uint32_t new_bps = 0;
                            int notify = tailrtc_bwe_on_twcc_feedback(
                                &rtc->bwe, ev.twcc_pkt, ev.twcc_len,
                                (int64_t)tailrtc_now_us(), &new_bps);
                            if (notify >= 0) {
                                tailrtc_mutex_lock(&rtc->stats_lock);
                                rtc->available_outgoing_bitrate_bps = rtc->bwe.target_bps;
                                rtc->target_bitrate_bps = rtc->bwe.target_bps;
                                tailrtc_mutex_unlock(&rtc->stats_lock);
                            }
                            if (notify > 0) {
                                fire_target_bitrate(rtc, new_bps);
                            }
                        }
                        if (ev.got_pli || ev.got_fir) {
                            fire_request_keyframe(rtc);
                        }
                    }
                }
            }
        }

        if (atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
            break;
        }

        uint64_t now = tailrtc_now_ms();

        /* RFC 7675 §5.1: 30-second STUN consent freshness — enforce BEFORE draining TX slab */
        if (atomic_load_explicit(&rtc->connected, memory_order_relaxed) &&
            rtc->last_consent_ms > 0 &&
            now > rtc->last_consent_ms &&
            (now - rtc->last_consent_ms) > 30000ULL) {
            notify_disconnected_once(rtc);
            if (atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
                break;
            }
        }

        drain_audio_ring(rtc);
        if (rtc->sctp && atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire)) {
            if (rtc->dtls) {
                int frc = tailrtc_dtls_flush_tx(rtc->dtls);
                if (frc < 0) {
                    notify_disconnected_once(rtc);
                } else if (frc > 0 && tailrtc_dtls_has_pending_rx(rtc->dtls)) {
                    drain_dtls_rx(rtc);
                }
            }
            if (atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire)) {
                tailrtc_sctp_tick(rtc->sctp, now);
            }
        }

        tx_backpressure = drain_tx_slab(rtc);

        uint64_t stun_interval = (atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed) &&
                                  !rtc->has_pending_remote_addr) ? 5000ULL : 50ULL;
        if (now - last_stun_ms >= stun_interval) {
            send_outbound_stun_checks(rtc);
            last_stun_ms = now;
        }

        if (atomic_load_explicit(&rtc->ice_connected, memory_order_relaxed) &&
            rtc->has_remote_addr &&
            !atomic_load_explicit(&rtc->dtls_connected, memory_order_relaxed) &&
            !atomic_load_explicit(&rtc->dtls_failed, memory_order_relaxed)) {
            if (now - last_dtls_tick_ms >= 25ULL) {
                tailrtc_srtp_keys_t keys;
                int drc = tailrtc_dtls_tick(rtc->dtls, &keys);
                if (drc == 1) {
                    on_dtls_completed(rtc, &keys);
                } else if (drc < 0) {
                    notify_disconnected_once(rtc);
                }
                last_dtls_tick_ms = now;
            }
        }

        if (atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
            break;
        }

        if (now - last_sr_ms >= 500ULL) {
            maybe_send_rtcp_sr(rtc);
            last_sr_ms = now;
        }
    }

    if (atomic_load_explicit(&rtc->destroy_deferred, memory_order_acquire)) {
        tailrtc_free_resources(rtc);
    }

    return NULL;
}

#if defined(_WIN32)
static DWORD WINAPI io_thread_win32(LPVOID arg)
{
    (void)io_thread_main(arg);
    return 0;
}
#endif

tailrtc_t *tailrtc_create(const tailrtc_config_t *config)
{
#if defined(_WIN32)
    if (ensure_wsa_init() != 0) {
        return NULL;
    }
#endif
    if (tailrtc_srtp_global_init() != 0) {
        return NULL;
    }

    tailrtc_t *rtc = (tailrtc_t *)calloc(1, sizeof(*rtc));
    if (!rtc) {
        return NULL;
    }
    rtc->sock = TAILRTC_INVALID_SOCK;
#if defined(_WIN32)
    rtc->wake_sock = TAILRTC_INVALID_SOCK;
#else
    rtc->wake_pipe[0] = -1;
    rtc->wake_pipe[1] = -1;
#endif
    rtc->rtx_seq = 1u;
    rtc->twcc_seq = 1u;

    if (config) {
        rtc->config = *config;
    }
    if (rtc->config.mtu == 0) {
        rtc->config.mtu = 1200u;
    }
    if (rtc->config.max_bitrate_bps == 0) {
        rtc->config.max_bitrate_bps = 25000000u;
    }
    if (rtc->config.min_bitrate_bps == 0) {
        rtc->config.min_bitrate_bps = 300000u;
    }

    tailrtc_mutex_init(&rtc->send_lock);
    tailrtc_mutex_init(&rtc->audio_lock);
    tailrtc_mutex_init(&rtc->stats_lock);
    tailrtc_slab_init(&rtc->tx_slab);

    atomic_init(&rtc->tailscale_only, rtc->config.tailscale_only ? 1 : 0);
    atomic_init(&rtc->srtp, NULL);
    atomic_init(&rtc->peer_max_dc_msg_size, 65536u);
    atomic_init(&rtc->audio_head, 0);
    atomic_init(&rtc->audio_tail, 0);
    atomic_init(&rtc->video_enabled, 0);
    atomic_init(&rtc->audio_enabled, 0);
    atomic_init(&rtc->audio_pt, 0);
    atomic_init(&rtc->audio_stereo, 0);
    rtc->sdp_version = 2u;
    atomic_init(&rtc->stop_flag, 0);
    atomic_init(&rtc->destroy_deferred, 0);
    atomic_init(&rtc->connected, 0);
    atomic_init(&rtc->ice_connected, 0);
    atomic_init(&rtc->dtls_connected, 0);
    atomic_init(&rtc->dtls_failed, 0);
    atomic_init(&rtc->disconnected_notified, 0);
    atomic_init(&rtc->desired_min_bps, rtc->config.min_bitrate_bps);
    atomic_init(&rtc->desired_max_bps, rtc->config.max_bitrate_bps);
    atomic_init(&rtc->limits_dirty, 0);

    tailrtc_bwe_init(&rtc->bwe, rtc->config.min_bitrate_bps, rtc->config.max_bitrate_bps);

    rtc->dtls = tailrtc_dtls_create();
    if (!rtc->dtls) {
        tailrtc_destroy(rtc);
        return NULL;
    }

    int dual_stack = 0;
    rtc->sock = socket(AF_INET6, SOCK_DGRAM, 0);
    if (tailrtc_sock_is_valid(rtc->sock)) {
        int v6only = 0;
        if (tailrtc_setsockopt(rtc->sock, IPPROTO_IPV6, IPV6_V6ONLY, &v6only, sizeof(v6only)) == 0) {
            struct sockaddr_in6 bind6;
            memset(&bind6, 0, sizeof(bind6));
            bind6.sin6_family = AF_INET6;
            bind6.sin6_addr = in6addr_any;
            if (bind_port_range(rtc->sock, (struct sockaddr *)&bind6, sizeof(bind6), &bind6.sin6_port) == 0) {
                socklen_t alen6 = sizeof(bind6);
                if (getsockname(rtc->sock, (struct sockaddr *)&bind6, &alen6) == 0) {
                    rtc->local_port = ntohs(bind6.sin6_port);
                    dual_stack = 1;
                }
            }
        }
        if (!dual_stack) {
            tailrtc_sock_close(rtc->sock);
            rtc->sock = TAILRTC_INVALID_SOCK;
        }
    }
    if (!dual_stack) {
        rtc->sock = socket(AF_INET, SOCK_DGRAM, 0);
        if (!tailrtc_sock_is_valid(rtc->sock)) {
            tailrtc_destroy(rtc);
            return NULL;
        }
        struct sockaddr_in bind4;
        memset(&bind4, 0, sizeof(bind4));
        bind4.sin_family = AF_INET;
        bind4.sin_addr.s_addr = htonl(INADDR_ANY);
        if (bind_port_range(rtc->sock, (struct sockaddr *)&bind4, sizeof(bind4), &bind4.sin_port) != 0) {
            tailrtc_destroy(rtc);
            return NULL;
        }
        socklen_t alen4 = sizeof(bind4);
        if (getsockname(rtc->sock, (struct sockaddr *)&bind4, &alen4) != 0) {
            tailrtc_destroy(rtc);
            return NULL;
        }
        rtc->local_port = ntohs(bind4.sin_port);
    }
    rtc->is_dual_stack = dual_stack;
    set_nonblocking(rtc->sock);
    disable_udp_connreset(rtc->sock);
    int buf_sz = 1024 * 1024;
    (void)tailrtc_setsockopt(rtc->sock, SOL_SOCKET, SO_SNDBUF, &buf_sz, sizeof(buf_sz));
    (void)tailrtc_setsockopt(rtc->sock, SOL_SOCKET, SO_RCVBUF, &buf_sz, sizeof(buf_sz));

#if defined(_WIN32)
    rtc->wake_sock = socket(AF_INET, SOCK_DGRAM, 0);
    if (!tailrtc_sock_is_valid(rtc->wake_sock)) {
        tailrtc_destroy(rtc);
        return NULL;
    }
    struct sockaddr_in wake_addr;
    memset(&wake_addr, 0, sizeof(wake_addr));
    wake_addr.sin_family = AF_INET;
    wake_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    wake_addr.sin_port = 0;
    socklen_t wake_len = sizeof(wake_addr);
    if (bind(rtc->wake_sock, (struct sockaddr *)&wake_addr, sizeof(wake_addr)) != 0 ||
        getsockname(rtc->wake_sock, (struct sockaddr *)&wake_addr, &wake_len) != 0 ||
        connect(rtc->wake_sock, (struct sockaddr *)&wake_addr, wake_len) != 0) {
        tailrtc_destroy(rtc);
        return NULL;
    }
    set_nonblocking(rtc->wake_sock);
    disable_udp_connreset(rtc->wake_sock);
#else
    if (pipe(rtc->wake_pipe) != 0) {
        tailrtc_destroy(rtc);
        return NULL;
    }
    set_nonblocking(rtc->wake_pipe[0]);
    set_nonblocking(rtc->wake_pipe[1]);
#endif

    if (random_alnum(rtc->local_ufrag, 8) != 0 ||
        random_alnum(rtc->local_pwd, 24) != 0 ||
        random_bytes((uint8_t *)&rtc->ice_tie_breaker, sizeof(rtc->ice_tie_breaker)) != 0 ||
        random_bytes((uint8_t *)&rtc->video_ssrc, sizeof(rtc->video_ssrc)) != 0 ||
        random_bytes((uint8_t *)&rtc->rtx_ssrc, sizeof(rtc->rtx_ssrc)) != 0 ||
        random_bytes((uint8_t *)&rtc->audio_ssrc, sizeof(rtc->audio_ssrc)) != 0) {
        tailrtc_destroy(rtc);
        return NULL;
    }
    if (rtc->video_ssrc == 0) {
        rtc->video_ssrc = 0x5441494Cu;
    }
    if (rtc->rtx_ssrc == 0 || rtc->rtx_ssrc == rtc->video_ssrc) {
        rtc->rtx_ssrc = rtc->video_ssrc ^ 0xA5A55A5Au;
        if (rtc->rtx_ssrc == 0) {
            rtc->rtx_ssrc = 0x52545801u;
        }
    }
    if (rtc->audio_ssrc == 0 || rtc->audio_ssrc == rtc->video_ssrc || rtc->audio_ssrc == rtc->rtx_ssrc) {
        rtc->audio_ssrc = rtc->video_ssrc ^ 0x41554449u;
        if (rtc->audio_ssrc == 0 || rtc->audio_ssrc == rtc->video_ssrc || rtc->audio_ssrc == rtc->rtx_ssrc) {
            rtc->audio_ssrc = 0x41554401u;
        }
    }

    return rtc;
}

void tailrtc_destroy(tailrtc_t *rtc)
{
    if (!rtc) {
        return;
    }

    atomic_store_explicit(&rtc->stop_flag, 1, memory_order_release);
    wake_io_thread(rtc);

    if (rtc->io_thread_started) {
#if defined(_WIN32)
        if (GetCurrentThreadId() == rtc->io_thread_id) {
            atomic_store_explicit(&rtc->destroy_deferred, 1, memory_order_release);
            rtc->io_thread_started = 0;
            CloseHandle(rtc->io_thread);
            rtc->io_thread = NULL;
            return;
        }
        WaitForSingleObject(rtc->io_thread, INFINITE);
        CloseHandle(rtc->io_thread);
        rtc->io_thread = NULL;
        rtc->io_thread_started = 0;
#else
        if (pthread_equal(pthread_self(), rtc->io_thread)) {
            atomic_store_explicit(&rtc->destroy_deferred, 1, memory_order_release);
            rtc->io_thread_started = 0;
            (void)pthread_detach(rtc->io_thread);
            return;
        }
        pthread_join(rtc->io_thread, NULL);
        rtc->io_thread_started = 0;
#endif
    }

    tailrtc_free_resources(rtc);
}

void tailrtc_set_preferred_codec(tailrtc_t *rtc, const char *codec)
{
    if (!rtc) {
        return;
    }
    if (!codec || codec[0] == '\0') {
        rtc->preferred_codec[0] = '\0';
        return;
    }
    size_t n = strlen(codec);
    if (n >= sizeof(rtc->preferred_codec)) {
        n = sizeof(rtc->preferred_codec) - 1u;
    }
    memcpy(rtc->preferred_codec, codec, n);
    rtc->preferred_codec[n] = '\0';
}

void tailrtc_set_tailscale_only(tailrtc_t *rtc, int enabled)
{
    if (!rtc) {
        return;
    }
    int v = enabled ? 1 : 0;
    rtc->config.tailscale_only = v;
    atomic_store_explicit(&rtc->tailscale_only, v, memory_order_release);
}

void tailrtc_set_bitrate_limits(tailrtc_t *rtc, uint32_t min_bps, uint32_t max_bps)
{
    if (!rtc) {
        return;
    }
    if (min_bps > 0) {
        atomic_store_explicit(&rtc->desired_min_bps, min_bps, memory_order_release);
    }
    if (max_bps > 0) {
        atomic_store_explicit(&rtc->desired_max_bps, max_bps, memory_order_release);
    }
    atomic_store_explicit(&rtc->limits_dirty, 1, memory_order_release);
    wake_io_thread(rtc);
}

int tailrtc_handle_offer(tailrtc_t *rtc,
                         const char *offer_sdp,
                         const char *const *host_ips,
                         size_t host_ip_count,
                         char *answer_buf,
                         size_t answer_cap)
{
    if (!rtc || !offer_sdp || !host_ips || host_ip_count == 0 || !answer_buf || answer_cap < 256) {
        return -1;
    }
    if (rtc->has_offer) {
        return -2;
    }

    const char *pref = rtc->preferred_codec[0] ? rtc->preferred_codec : NULL;
    if (tailrtc_sdp_parse_offer_ex(offer_sdp, pref, &rtc->offer) != 0) {
        return -3;
    }

    rtc->local_is_dtls_server = (rtc->offer.remote_setup == TAILRTC_SETUP_PASSIVE) ? 0 : 1;

    int tailscale_only = atomic_load_explicit(&rtc->tailscale_only, memory_order_acquire);
    rtc->remote_candidate_count = 0;
    for (size_t i = 0; i < rtc->offer.candidate_count && rtc->remote_candidate_count < TAILRTC_MAX_CANDIDATES; i++) {
        struct sockaddr_storage raw;
        memset(&raw, 0, sizeof(raw));
        struct in_addr a4;
        struct in6_addr a6;
        if (inet_pton(AF_INET, rtc->offer.candidates[i].ip, &a4) == 1) {
            struct sockaddr_in *sa4 = (struct sockaddr_in *)&raw;
            sa4->sin_family = AF_INET;
            sa4->sin_port = htons(rtc->offer.candidates[i].port);
            sa4->sin_addr = a4;
        } else if (inet_pton(AF_INET6, rtc->offer.candidates[i].ip, &a6) == 1) {
            struct sockaddr_in6 *sa6 = (struct sockaddr_in6 *)&raw;
            sa6->sin6_family = AF_INET6;
            sa6->sin6_port = htons(rtc->offer.candidates[i].port);
            sa6->sin6_addr = a6;
        } else {
            continue;
        }
        if (tailscale_only && !is_tailscale_sockaddr(&raw)) {
            continue;
        }
        struct sockaddr_storage norm;
        socklen_t norm_len = 0;
        if (normalize_peer_addr(rtc, &raw, &norm, &norm_len) == 0) {
            rtc->remote_candidates[rtc->remote_candidate_count] = norm;
            rtc->remote_candidate_lens[rtc->remote_candidate_count] = norm_len;
            rtc->remote_candidate_count++;
        }
    }

    uint16_t max_payload = rtc->config.mtu > 40 ? (uint16_t)(rtc->config.mtu - 20u) : 1180u;
    if (max_payload > 1180u) {
        max_payload = 1180u;
    }
    tailrtc_rtp_sender_init(&rtc->rtp_sender, rtc->video_ssrc, rtc->offer.video_pt, max_payload);
    tailrtc_rtp_sender_set_playout_delay(&rtc->rtp_sender, rtc->offer.playout_delay_ext_id);
    tailrtc_rtp_sender_set_twcc(&rtc->rtp_sender, rtc->offer.twcc_ext_id);
    tailrtc_rtp_sender_init(&rtc->audio_rtp_sender, rtc->audio_ssrc, rtc->offer.audio_pt, 1200u);

    atomic_store_explicit(&rtc->video_enabled, offer_video_send_enabled(&rtc->offer), memory_order_release);

    if (rtc->offer.has_audio && rtc->offer.audio_pt > 0) {
        atomic_store_explicit(&rtc->audio_pt, rtc->offer.audio_pt, memory_order_release);
        atomic_store_explicit(&rtc->audio_stereo, rtc->offer.audio_stereo, memory_order_release);
        atomic_store_explicit(&rtc->audio_enabled, 1, memory_order_release);
    }

    if (rtc->offer.has_application) {
        uint32_t max_dc = rtc->offer.max_message_size ? rtc->offer.max_message_size : 65536u;
        if (max_dc > TAILRTC_SCTP_MAX_MSG_SIZE) {
            max_dc = TAILRTC_SCTP_MAX_MSG_SIZE;
        }
        atomic_store_explicit(&rtc->peer_max_dc_msg_size, max_dc, memory_order_release);

        tailrtc_sctp_config_t scfg;
        memset(&scfg, 0, sizeof(scfg));
        scfg.local_port = rtc->offer.sctp_port ? rtc->offer.sctp_port : 5000u;
        scfg.remote_port = rtc->offer.sctp_port ? rtc->offer.sctp_port : 5000u;
        scfg.is_client = rtc->local_is_dtls_server ? 0 : 1;
        scfg.cb_ctx = rtc;
        scfg.send_cb = sctp_dtls_send_cb;
        scfg.on_dc_open = sctp_dc_open_cb;
        scfg.on_dc_message = sctp_dc_msg_cb;
        rtc->sctp = tailrtc_sctp_create(&scfg);
        if (!rtc->sctp) {
            return -4;
        }
    }

    /* Apply any pre-negotiation bitrate limits before I/O thread starts */
    uint32_t init_min = atomic_load_explicit(&rtc->desired_min_bps, memory_order_acquire);
    uint32_t init_max = atomic_load_explicit(&rtc->desired_max_bps, memory_order_acquire);
    tailrtc_bwe_init(&rtc->bwe, init_min, init_max);
    atomic_store_explicit(&rtc->limits_dirty, 0, memory_order_release);

    if (tailrtc_dtls_start(rtc->dtls,
                           rtc->local_is_dtls_server,
                           rtc->offer.remote_fingerprint,
                           dtls_udp_send_cb,
                           rtc) != 0) {
        return -4;
    }

    tailrtc_sdp_answer_params_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.offer = &rtc->offer;
    ap.local_ufrag = rtc->local_ufrag;
    ap.local_pwd = rtc->local_pwd;
    ap.local_fingerprint = tailrtc_dtls_fingerprint(rtc->dtls);
    ap.local_is_dtls_server = rtc->local_is_dtls_server;
    ap.video_ssrc = rtc->video_ssrc;
    ap.rtx_ssrc = rtc->rtx_ssrc;
    ap.audio_ssrc = rtc->audio_ssrc;
    ap.accept_audio = rtc->offer.has_audio ? 1 : 0;
    ap.accept_application = rtc->offer.has_application ? 1 : 0;
    ap.sdp_version = rtc->sdp_version;
    ap.local_port = rtc->local_port;
    ap.host_ips = host_ips;
    ap.host_ip_count = host_ip_count;

    if (tailrtc_sdp_generate_answer(&ap, answer_buf, answer_cap) != 0) {
        return -5;
    }

    tailrtc_mutex_lock(&rtc->stats_lock);
    rtc->negotiated_codec = rtc->offer.video_codec;
    rtc->negotiated_video_pt = rtc->offer.video_pt;
    rtc->negotiated_h264_pt = rtc->offer.h264_pt;
    rtc->negotiated_rtx_pt = rtc->offer.rtx_pt;
    rtc->negotiated_twcc_ext_id = rtc->offer.twcc_ext_id;
    rtc->available_outgoing_bitrate_bps = rtc->bwe.target_bps;
    rtc->target_bitrate_bps = rtc->bwe.target_bps;
    memcpy(rtc->negotiated_profile_level_id,
           rtc->offer.h264_profile_level_id,
           sizeof(rtc->negotiated_profile_level_id));
    memcpy(rtc->negotiated_fmtp,
           rtc->offer.video_fmtp,
           sizeof(rtc->negotiated_fmtp));
    tailrtc_mutex_unlock(&rtc->stats_lock);

    rtc->has_offer = 1;

    tailrtc_mutex_lock(&rtc->send_lock);
#if defined(_WIN32)
    rtc->io_thread = CreateThread(NULL, 0, io_thread_win32, rtc, 0, &rtc->io_thread_id);
    if (!rtc->io_thread) {
        tailrtc_mutex_unlock(&rtc->send_lock);
        return -6;
    }
#else
    if (pthread_create(&rtc->io_thread, NULL, io_thread_main, rtc) != 0) {
        tailrtc_mutex_unlock(&rtc->send_lock);
        return -6;
    }
#endif
    rtc->io_thread_started = 1;
    tailrtc_mutex_unlock(&rtc->send_lock);
    return 0;
}

int tailrtc_renegotiate_offer(tailrtc_t *rtc,
                              const char *offer_sdp,
                              const char *const *host_ips,
                              size_t host_ip_count,
                              char *answer_buf,
                              size_t answer_cap)
{
    if (!rtc || !offer_sdp || !host_ips || host_ip_count == 0 || !answer_buf || answer_cap < 256) {
        return -1;
    }
    if (!rtc->has_offer || atomic_load_explicit(&rtc->stop_flag, memory_order_acquire)) {
        return -2;
    }

    const char *pref = rtc->offer.has_video
        ? (rtc->offer.video_codec == TAILRTC_CODEC_H265 ? "H265" : "H264")
        : (rtc->preferred_codec[0] ? rtc->preferred_codec : NULL);
    tailrtc_sdp_offer_t new_offer;
    if (tailrtc_sdp_parse_offer_ex(offer_sdp, pref, &new_offer) != 0) {
        return -3;
    }

    if (new_offer.has_video && rtc->offer.has_video) {
        if (strcmp(new_offer.video_mid, rtc->offer.video_mid) != 0 ||
            new_offer.video_codec != rtc->offer.video_codec ||
            new_offer.video_pt != rtc->offer.video_pt ||
            (rtc->offer.rtx_pt != 0 && new_offer.rtx_pt != rtc->offer.rtx_pt)) {
            return -4;
        }
    }

    /* Keep existing video RTP header extensions/feedback consistent with the live sender */
    new_offer.h264_pt = rtc->offer.h264_pt;
    memcpy(new_offer.h264_profile_level_id, rtc->offer.h264_profile_level_id,
           sizeof(new_offer.h264_profile_level_id));
    memcpy(new_offer.video_fmtp, rtc->offer.video_fmtp, sizeof(new_offer.video_fmtp));
    new_offer.playout_delay_ext_id = rtc->offer.playout_delay_ext_id;
    new_offer.twcc_ext_id = rtc->offer.twcc_ext_id;
    new_offer.fb_nack = rtc->offer.fb_nack;
    new_offer.fb_nack_pli = rtc->offer.fb_nack_pli;
    new_offer.fb_ccm_fir = rtc->offer.fb_ccm_fir;
    new_offer.fb_transport_cc = rtc->offer.fb_transport_cc;

    rtc->sdp_version++;

    tailrtc_sdp_answer_params_t ap;
    memset(&ap, 0, sizeof(ap));
    ap.offer = &new_offer;
    ap.local_ufrag = rtc->local_ufrag;
    ap.local_pwd = rtc->local_pwd;
    ap.local_fingerprint = tailrtc_dtls_fingerprint(rtc->dtls);
    ap.local_is_dtls_server = rtc->local_is_dtls_server;
    ap.video_ssrc = rtc->video_ssrc;
    ap.rtx_ssrc = rtc->rtx_ssrc;
    ap.audio_ssrc = rtc->audio_ssrc;
    ap.accept_audio = new_offer.has_audio ? 1 : 0;
    ap.accept_application = (new_offer.has_application && rtc->sctp != NULL) ? 1 : 0;
    ap.sdp_version = rtc->sdp_version;
    ap.local_port = rtc->local_port;
    ap.host_ips = host_ips;
    ap.host_ip_count = host_ip_count;

    if (tailrtc_sdp_generate_answer(&ap, answer_buf, answer_cap) != 0) {
        return -5;
    }

    if (new_offer.has_application) {
        uint32_t max_dc = new_offer.max_message_size ? new_offer.max_message_size : 65536u;
        if (max_dc > TAILRTC_SCTP_MAX_MSG_SIZE) {
            max_dc = TAILRTC_SCTP_MAX_MSG_SIZE;
        }
        atomic_store_explicit(&rtc->peer_max_dc_msg_size, max_dc, memory_order_release);
    }

    atomic_store_explicit(&rtc->video_enabled, offer_video_send_enabled(&new_offer), memory_order_release);

    if (new_offer.has_audio && new_offer.audio_pt > 0) {
        atomic_store_explicit(&rtc->audio_pt, new_offer.audio_pt, memory_order_release);
        atomic_store_explicit(&rtc->audio_stereo, new_offer.audio_stereo, memory_order_release);
        atomic_store_explicit(&rtc->audio_enabled, 1, memory_order_release);
    } else {
        atomic_store_explicit(&rtc->audio_enabled, 0, memory_order_release);
        atomic_store_explicit(&rtc->audio_pt, 0u, memory_order_release);
        atomic_store_explicit(&rtc->audio_stereo, 0, memory_order_release);
    }

    return 0;
}

int tailrtc_send_datachannel(tailrtc_t *rtc, const char *utf8, size_t len)
{
    if (!rtc || !rtc->sctp || (!utf8 && len > 0)) {
        return -1;
    }
    uint32_t effective_max = atomic_load_explicit(&rtc->peer_max_dc_msg_size, memory_order_acquire);
    if (effective_max == 0u || effective_max > TAILRTC_SCTP_MAX_MSG_SIZE) {
        effective_max = TAILRTC_SCTP_MAX_MSG_SIZE;
    }
    if (len > effective_max) {
        return -1;
    }
    if (!atomic_load_explicit(&rtc->connected, memory_order_acquire)) {
        return -2;
    }
    int rc = tailrtc_sctp_enqueue_text(rtc->sctp, utf8, len);
    if (rc == 0) {
        wake_io_thread(rtc);
    }
    return rc;
}

int tailrtc_send_audio_packet(tailrtc_t *rtc,
                              const uint8_t *opus_data,
                              size_t len,
                              uint32_t rtp_ts_48khz)
{
    if (!rtc || !opus_data || len == 0 || len > TAILRTC_AUDIO_SLOT_MAX - 32u) {
        return -1;
    }
    if (!atomic_load_explicit(&rtc->connected, memory_order_acquire) ||
        !atomic_load_explicit(&rtc->audio_enabled, memory_order_acquire)) {
        return 0;
    }

    tailrtc_mutex_lock(&rtc->audio_lock);
    uint32_t head = atomic_load_explicit(&rtc->audio_head, memory_order_relaxed);
    uint32_t tail = atomic_load_explicit(&rtc->audio_tail, memory_order_acquire);
    if ((head - tail) >= TAILRTC_AUDIO_RING_SLOTS) {
        tailrtc_mutex_unlock(&rtc->audio_lock);
        return -2;
    }
    tailrtc_audio_slot_t *slot = &rtc->audio_ring[head & TAILRTC_AUDIO_RING_MASK];
    memcpy(slot->data, opus_data, len);
    slot->len = (uint16_t)len;
    slot->rtp_ts = rtp_ts_48khz;
    atomic_store_explicit(&rtc->audio_head, head + 1u, memory_order_release);
    tailrtc_mutex_unlock(&rtc->audio_lock);

    wake_io_thread(rtc);
    return 0;
}

typedef struct slab_emit_ctx_s {
    tailrtc_t *rtc;
    uint32_t cur_idx;
    uint8_t hdr_len;
    uint8_t twcc_offset;
    uint64_t enqueue_ms;
    uint64_t pkts_added;
    int emit_failed;
} slab_emit_ctx_t;

static uint8_t *slab_acquire_cb(void *vctx, size_t *out_cap)
{
    slab_emit_ctx_t *ctx = (slab_emit_ctx_t *)vctx;
    uint8_t *buf = tailrtc_slab_acquire_write(&ctx->rtc->tx_slab, &ctx->cur_idx);
    if (!buf) {
        ctx->emit_failed = 1;
        *out_cap = 0;
        return NULL;
    }
    *out_cap = TAILRTC_SLAB_SLOT_SIZE - 32u; /* leave headroom for SRTP auth tag */
    return buf;
}

static int slab_commit_cb(void *vctx, size_t pkt_len)
{
    slab_emit_ctx_t *ctx = (slab_emit_ctx_t *)vctx;
    if (pkt_len == 0 || pkt_len > TAILRTC_SLAB_SLOT_SIZE - 32u) {
        ctx->emit_failed = 1;
        return -1;
    }

    tailrtc_slab_commit_write_ex(
        &ctx->rtc->tx_slab,
        ctx->cur_idx,
        (uint16_t)pkt_len,
        ctx->hdr_len,
        ctx->twcc_offset,
        ctx->enqueue_ms);
    ctx->pkts_added++;
    if (ctx->pkts_added == 1u || (ctx->pkts_added & 31u) == 0u) {
        wake_io_thread(ctx->rtc);
    }
    return 0;
}

int tailrtc_send_video_frame_ex(tailrtc_t *rtc, const tailrtc_video_frame_t *frame)
{
    if (!rtc || !frame || !frame->data || frame->len == 0) {
        return -1;
    }
    if (!atomic_load_explicit(&rtc->connected, memory_order_acquire) ||
        !atomic_load_explicit(&rtc->video_enabled, memory_order_acquire)) {
        return 0;
    }
    if (!atomic_load_explicit(&rtc->srtp, memory_order_acquire)) {
        return 0;
    }

    slab_emit_ctx_t ctx;
    memset(&ctx, 0, sizeof(ctx));
    ctx.rtc = rtc;
    ctx.enqueue_ms = tailrtc_now_ms();

    tailrtc_mutex_lock(&rtc->send_lock);
    ctx.hdr_len = (uint8_t)tailrtc_rtp_sender_header_len(&rtc->rtp_sender);
    ctx.twcc_offset = tailrtc_rtp_sender_twcc_offset(&rtc->rtp_sender);

    int pkts;
    if (frame->codec == TAILRTC_CODEC_H265) {
        pkts = tailrtc_h265_packetize_frame(
            &rtc->rtp_sender,
            frame->data, frame->len,
            frame->is_avcc,
            frame->rtp_timestamp_90khz,
            frame->is_keyframe,
            frame->vps, frame->vps_len,
            frame->sps, frame->sps_len,
            frame->pps, frame->pps_len,
            slab_acquire_cb,
            slab_commit_cb,
            &ctx);
    } else {
        pkts = tailrtc_h264_packetize_frame(
            &rtc->rtp_sender,
            frame->data, frame->len,
            frame->is_avcc,
            frame->rtp_timestamp_90khz,
            frame->is_keyframe,
            frame->sps, frame->sps_len,
            frame->pps, frame->pps_len,
            slab_acquire_cb,
            slab_commit_cb,
            &ctx);
    }
    if (pkts > 0) {
        rtc->rtp_sender.last_rtp_mono_ms = ctx.enqueue_ms;
    }
    tailrtc_mutex_unlock(&rtc->send_lock);

    if (ctx.pkts_added > 0) {
        if (pkts > 0) {
            tailrtc_mutex_lock(&rtc->stats_lock);
            rtc->frames_sent++;
            if (frame->is_keyframe) {
                rtc->keyframes_sent++;
            }
            tailrtc_mutex_unlock(&rtc->stats_lock);
        }
        wake_io_thread(rtc);
    }

    if (pkts < 0 && ctx.emit_failed) {
        fire_request_keyframe(rtc);
    }

    return pkts;
}

int tailrtc_send_video_frame(tailrtc_t *rtc,
                             const uint8_t *frame_data,
                             size_t len,
                             int is_avcc,
                             uint32_t rtp_timestamp_90khz,
                             int is_keyframe,
                             const uint8_t *sps,
                             size_t sps_len,
                             const uint8_t *pps,
                             size_t pps_len)
{
    tailrtc_video_frame_t f;
    memset(&f, 0, sizeof(f));
    f.codec = TAILRTC_CODEC_H264;
    f.data = frame_data;
    f.len = len;
    f.is_avcc = is_avcc;
    f.rtp_timestamp_90khz = rtp_timestamp_90khz;
    f.is_keyframe = is_keyframe;
    f.sps = sps;
    f.sps_len = sps_len;
    f.pps = pps;
    f.pps_len = pps_len;
    return tailrtc_send_video_frame_ex(rtc, &f);
}

void tailrtc_get_stats(tailrtc_t *rtc, tailrtc_stats_t *out)
{
    if (!out) {
        return;
    }
    memset(out, 0, sizeof(*out));
    if (!rtc) {
        return;
    }

    out->connected = atomic_load_explicit(&rtc->connected, memory_order_acquire);
    out->ice_connected = atomic_load_explicit(&rtc->ice_connected, memory_order_acquire);
    out->dtls_connected = atomic_load_explicit(&rtc->dtls_connected, memory_order_acquire);
    out->slab_drops = atomic_load_explicit(&rtc->tx_slab.drops, memory_order_relaxed);
    out->negotiated_audio_pt = atomic_load_explicit(&rtc->audio_pt, memory_order_acquire);
    out->audio_enabled = atomic_load_explicit(&rtc->audio_enabled, memory_order_acquire);
    out->audio_stereo = atomic_load_explicit(&rtc->audio_stereo, memory_order_acquire);
    out->sctp_connected = rtc->sctp ? tailrtc_sctp_is_established(rtc->sctp) : 0;
    out->datachannel_open = rtc->sctp ? tailrtc_sctp_is_dc_open(rtc->sctp) : 0;

    tailrtc_mutex_lock(&rtc->stats_lock);
    out->packets_sent = rtc->packets_sent;
    out->bytes_sent = rtc->bytes_sent;
    out->frames_sent = rtc->frames_sent;
    out->keyframes_sent = rtc->keyframes_sent;
    out->pli_count = rtc->pli_count;
    out->fir_count = rtc->fir_count;
    out->nack_count = rtc->nack_count;
    out->retransmitted_packets_sent = rtc->retransmitted_packets_sent;
    out->retransmitted_bytes_sent = rtc->retransmitted_bytes_sent;
    out->rtcp_sr_sent = rtc->rtcp_sr_sent;
    out->rtcp_rr_received = rtc->rtcp_rr_received;
    out->audio_packets_sent = rtc->audio_packets_sent;
    out->audio_bytes_sent = rtc->audio_bytes_sent;
    out->rtt_ms = rtc->rtt_ms;
    out->available_outgoing_bitrate_bps = rtc->available_outgoing_bitrate_bps;
    out->target_bitrate_bps = rtc->target_bitrate_bps;
    out->negotiated_codec = rtc->negotiated_codec;
    out->negotiated_h264_pt = rtc->negotiated_h264_pt;
    out->negotiated_video_pt = rtc->negotiated_video_pt;
    out->negotiated_rtx_pt = rtc->negotiated_rtx_pt;
    out->negotiated_twcc_ext_id = rtc->negotiated_twcc_ext_id;
    memcpy(out->negotiated_profile_level_id, rtc->negotiated_profile_level_id,
           sizeof(out->negotiated_profile_level_id));
    memcpy(out->negotiated_fmtp, rtc->negotiated_fmtp,
           sizeof(out->negotiated_fmtp));
    tailrtc_mutex_unlock(&rtc->stats_lock);
}

uint16_t tailrtc_local_port(const tailrtc_t *rtc)
{
    return rtc ? rtc->local_port : 0;
}
