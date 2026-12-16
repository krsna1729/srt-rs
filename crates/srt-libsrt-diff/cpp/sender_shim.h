/*
 * C ABI of the libsrt 1.5.7 sender-buffer oracle used by srt-libsrt-diff.
 *
 * One handle owns a real CSndBuffer, CSndLossList and the CUDT sender-buffer
 * state the list tracks (ACK base, flow window, current send sequence). Every
 * entry point takes synthetic microseconds explicitly except the retransmit
 * timestamp CSndBuffer::readData stamps from steady_clock::now(), which this
 * oracle deliberately does not observe. A handle is single-thread-owned.
 */
#ifndef SRT_LIBSRT_DIFF_SENDER_SHIM_H
#define SRT_LIBSRT_DIFF_SENDER_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRT_DIFF_OK 0
#define SRT_DIFF_E_ARG (-1)
#define SRT_DIFF_E_EXCEPTION (-2)
#define SRT_DIFF_E_CAPACITY (-3)
#define SRT_DIFF_E_STATE (-4)

typedef struct SrtDiffSnd SrtDiffSnd;

typedef struct {
    uint32_t initial_seq;
    /* Handshake-negotiated flow window, in packets. */
    uint32_t flow_window;
    uint32_t max_payload;
    uint16_t latency_ms;
    /* Signed CUDT SRTO_SNDDROPDELAY input: -1 disables sender TLPKTDROP. */
    int32_t snd_drop_delay_ms;
    uint8_t tlpktdrop;
    uint8_t reserved[3];
} SrtDiffSndConfig;

/* One extracted packet with its MSGNO header field intact. */
typedef struct {
    uint32_t seq;
    uint32_t msgno_bits;
    /* Absolute synthetic origin time in microseconds. */
    int64_t origin_time_us;
    uint32_t len;
} SrtDiffSndPacket;

typedef struct {
    uint32_t first;
    uint32_t last;
} SrtDiffSndRange;

typedef struct {
    uint32_t packets;
    uint32_t bytes;
    uint32_t first_seq;
    uint32_t last_seq;
} SrtDiffSndDrop;

typedef struct {
    uint32_t next_seq;
    uint32_t base_seq;
    uint32_t packets_in_buffer;
    uint32_t packets_in_loss_list;
    uint32_t remaining_window;
    uint32_t reserved;
    uint64_t total_lost;
    uint64_t total_retransmits;
    uint64_t total_dropped;
    uint64_t total_dropped_bytes;
} SrtDiffSndState;

int32_t srt_diff_snd_create(const SrtDiffSndConfig* config, SrtDiffSnd** out);
void srt_diff_snd_destroy(SrtDiffSnd* snd);

/* Enqueue one application message at synthetic `now_us`, then return the
 * number of blocks it split into and the sequence after it. */
int32_t srt_diff_snd_push(SrtDiffSnd* snd, const uint8_t* data, size_t len, uint8_t inorder,
                          int64_t now_us, uint32_t* out_count, uint32_t* out_next_seq);

/* Extract the next original (first-transmission) block enqueued by push.
 * `present` is 1 when a block was extracted, 0 when the original cursor is
 * empty. */
int32_t srt_diff_snd_take_original(SrtDiffSnd* snd, SrtDiffSndPacket* meta, uint8_t* payload,
                                   size_t capacity, uint8_t* present);

/* Process one cumulative ACK. `has_advertised` distinguishes a Full/Small ACK
 * carrying `advertised_free` from a Light ACK with no window advertisement. */
int32_t srt_diff_snd_ack(SrtDiffSnd* snd, uint32_t ack_seq, uint8_t has_advertised,
                         uint32_t advertised_free);

/* Process one peer LOSSREPORT (NAK) as CUDT::processCtrlLossReport routes it
 * into CSndLossList. Ranges must name already-sent positions. Portions below
 * the sender's dropped/acknowledged base are returned in `drop_ranges` as the
 * DROPREQ ranges libsrt sends. */
int32_t srt_diff_snd_nak(SrtDiffSnd* snd, const SrtDiffSndRange* ranges, size_t count,
                         SrtDiffSndRange* drop_ranges, uint32_t drop_capacity,
                         uint32_t* out_drop_count);

/* Extract one pending retransmission (CSndLossList + CSndBuffer::readData
 * with the retransmission flag set). `present` is 0 when none is pending. */
int32_t srt_diff_snd_retransmit(SrtDiffSnd* snd, SrtDiffSndPacket* meta, uint8_t* payload,
                                size_t capacity, uint8_t* present);

/* One TLPKTDROP expiry scan at `now_us`: retire notified tombstones first
 * (the start of SenderBuffer::drop_expired), then threshold-check and run
 * CSndBuffer::dropLateData. The fake ACK/window credit is deferred until
 * `srt_diff_snd_retire` (or peer ACK/expiry accounting), mirroring the split
 * srt-rs drop-tombstone / submit-DROPREQ / retire phases. */
int32_t srt_diff_snd_expire(SrtDiffSnd* snd, int64_t now_us, SrtDiffSndDrop* out);

/* Mark all retained dropped tombstones' DROPREQ ranges submitted to the wire
 * (SenderBuffer::note_dropreq_submitted); no credit moves until retire. */
int32_t srt_diff_snd_dropreq_submitted(SrtDiffSnd* snd);

/* Retire the notified tombstone prefix and apply the fake ACK's flow-window
 * credit (CSndBuffer already removed the dropped blocks at expiry). */
int32_t srt_diff_snd_retire(SrtDiffSnd* snd);

int32_t srt_diff_snd_state(const SrtDiffSnd* snd, SrtDiffSndState* out);

#ifdef __cplusplus
}
#endif

#endif
