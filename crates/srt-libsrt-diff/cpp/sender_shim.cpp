/*
 * libsrt 1.5.7 sender-buffer oracle for srt-libsrt-diff.
 *
 * CSndBuffer, CSndLossList and the CSeqNo/CUDT flow arithmetic are libsrt's
 * own, compiled from LIBSRT_SRC. The surrounding lines mirror the sender-side
 * CUDT anchors named beside each step; no srt-rs algorithm is copied here.
 * CSndBuffer::readData's retransmission timestamp comes from
 * steady_clock::now() (buffer_snd.cpp:535), so callers observe only the
 * packet fields and not that timestamp. Synthetic times are absolute
 * microseconds since the epoch, used both as source time and service time.
 */
#include "platform_sys.h"

#include <cstring>
#include <exception>
#include <new>

#include "buffer_snd.h"
#include "common.h"
#include "core.h"
#include "list.h"
#include "packet.h"
#include "srt.h"
#include "sync.h"

#include "sender_shim.h"

using srt::CPacket;
using srt::CSeqNo;
using srt::CSndBuffer;
using srt::CSndLossList;
namespace srtsync = srt::sync;

namespace
{

typedef srtsync::steady_clock::time_point time_point;

// Bound anything the shim hands to libsrt's dynamic CSndBuffer. The sender
// differential only models buffers and messages that fit a negotiated SRT
// flow window, and CSndBuffer::increase() allocates a whole flow-window page
// per growth step. Rejecting over these limits before touching libsrt keeps
// a bogus 2 GiB payload from causing a huge or partial allocation.
constexpr size_t MAX_SND_MESSAGE_BYTES = size_t(16) * 1024 * 1024;
constexpr size_t MAX_SND_MESSAGE_BLOCKS = 65536; // max negotiated SRT window
// A maximum SRT window (65,536 packets) of ordinary ~1456-byte payloads
// fits in 128 MiB; anything larger is rejected before the constructor's
// single `(flow_window + 1) * max_payload` allocation.
constexpr size_t MAX_SND_BUFFER_BYTES = size_t(128) * 1024 * 1024;

time_point at(int64_t us)
{
    return time_point() + srtsync::microseconds_from(us);
}

bool valid_time(int64_t us)
{
    const int64_t headroom = 2 * (int64_t(UINT32_MAX) + 1) + int64_t(UINT16_MAX) * 1000;
    const int64_t maximum = srtsync::count_microseconds(srtsync::steady_clock::duration::max());
    return us >= 0 && us <= maximum - headroom;
}

} // namespace

struct SrtDiffSnd
{
    CSndBuffer buffer;
    CSndLossList losses;
    uint32_t next_seq;
    // CUDT sender state where CSndBuffer/CSndLossList do not own it.
    int32_t last_data_ack; // logical oldest (m_iSndLastDataAck before deferred fake ACK)
    int32_t last_ack;      // relative flow-window anchor (m_iSndLastAck)
    int32_t curr_seq_no;   // m_iSndCurrSeqNo: newest original sequence sent
    int32_t flow_window;   // m_iFlowWindowSize
    int32_t congestion_window;
    uint32_t pending_dropped;  // unretired TLPKTDROP tombstones at the front
    uint32_t notified_dropped; // prefix of pending_dropped whose DROPREQ is out
    uint16_t latency_ms;
    int32_t snd_drop_delay_ms;
    bool tlpktdrop;
    uint64_t total_lost;
    uint64_t total_retransmits;
    uint64_t total_dropped;
    uint64_t total_dropped_bytes;

    explicit SrtDiffSnd(const SrtDiffSndConfig& c)
        : buffer(AF_INET, int(c.flow_window + 1), int(c.max_payload), 0)
        , losses(int(c.flow_window * 2))
        , next_seq(c.initial_seq)
        , last_data_ack(int32_t(c.initial_seq))
        , last_ack(int32_t(c.initial_seq))
        , curr_seq_no(CSeqNo::decseq(int32_t(c.initial_seq)))
        , flow_window(int32_t(c.flow_window))
        , congestion_window(int32_t(c.flow_window))
        , pending_dropped(0)
        , notified_dropped(0)
        , latency_ms(c.latency_ms)
        , snd_drop_delay_ms(c.snd_drop_delay_ms)
        , tlpktdrop(c.tlpktdrop != 0)
        , total_lost(0)
        , total_retransmits(0)
        , total_dropped(0)
        , total_dropped_bytes(0)
    {
    }

    void copy_packet(const CPacket& pkt, int64_t origin_us, SrtDiffSndPacket* meta,
                     uint8_t* payload, size_t capacity) const
    {
        meta->seq = uint32_t(pkt.seqno());
        meta->msgno_bits = uint32_t(pkt.msgflags());
        meta->origin_time_us = origin_us;
        meta->len = uint32_t(pkt.getLength());
        if (meta->len <= capacity)
            memcpy(payload, pkt.m_pcData, meta->len);
    }
};

namespace
{

// CSndBuffer's live front after dropped messages were removed.
int32_t physical_front(const SrtDiffSnd& snd)
{
    return CSeqNo::incseq(snd.last_data_ack, int32_t(snd.pending_dropped));
}

// Retire the notified tombstone prefix and apply the fake ACK while leaving
// CSndBuffer untouched (it removed dropped blocks at expiry).
void retire_notified(SrtDiffSnd* snd)
{
    const uint32_t retired = snd->notified_dropped;
    if (retired == 0)
        return;
    snd->last_data_ack = CSeqNo::incseq(snd->last_data_ack, int32_t(retired));
    snd->last_ack = snd->last_data_ack;
    snd->flow_window += int32_t(retired);
    snd->pending_dropped -= retired;
    snd->notified_dropped -= retired;
}

template <class F>
int32_t guarded(F f)
{
    try
    {
        return f();
    }
    catch (const std::bad_alloc&)
    {
        return SRT_DIFF_E_CAPACITY;
    }
    catch (...)
    {
        return SRT_DIFF_E_EXCEPTION;
    }
}

} // namespace

extern "C" int32_t srt_diff_snd_create(const SrtDiffSndConfig* config, SrtDiffSnd** out)
{
    if (!config || !out || config->flow_window == 0 || config->flow_window > 65536 ||
        config->max_payload == 0 || config->max_payload > 65536 || config->initial_seq > 0x7FFFFFFF)
        return SRT_DIFF_E_ARG;
    const uint64_t buffer_bytes =
        uint64_t(config->flow_window + 1) * uint64_t(config->max_payload);
    if (buffer_bytes > uint64_t(MAX_SND_BUFFER_BYTES))
        return SRT_DIFF_E_ARG;
    *out = NULL;
    struct Create
    {
        const SrtDiffSndConfig* c;
        SrtDiffSnd** o;
        int32_t operator()() const
        {
            *o = new SrtDiffSnd(*c);
            return SRT_DIFF_OK;
        }
    } create = {config, out};
    return guarded(create);
}

extern "C" void srt_diff_snd_destroy(SrtDiffSnd* snd)
{
    try
    {
        delete snd;
    }
    catch (...)
    {
    }
}

extern "C" int32_t srt_diff_snd_push(SrtDiffSnd* snd, const uint8_t* data, size_t len, uint8_t inorder,
                                     int64_t now_us, uint32_t* out_count, uint32_t* out_next_seq)
{
    // Bound the payload before countNumPacketsRequired/addBuffer can allocate
    // a multi-gigabyte CSndBuffer growth page or partially copy into it.
    if (!snd || !data || len == 0 || len > MAX_SND_MESSAGE_BYTES || !out_count ||
        !out_next_seq || !valid_time(now_us))
        return SRT_DIFF_E_ARG;
    struct Push
    {
        SrtDiffSnd* s;
        const uint8_t* d;
        size_t len;
        uint8_t inorder;
        int64_t now_us;
        uint32_t* out_count;
        uint32_t* out_next_seq;
        int32_t operator()() const
        {
            SRT_MSGCTRL ctrl;
            memset(&ctrl, 0, sizeof ctrl);
            ctrl.msgttl = SRT_MSGTTL_INF;
            ctrl.inorder = inorder != 0 ? 1 : 0;
            ctrl.srctime = now_us;
            ctrl.pktseq = int32_t(s->next_seq);
            ctrl.msgno = SRT_MSGNO_NONE;
            const int count = s->buffer.countNumPacketsRequired(int(len));
            if (count <= 0 || size_t(count) > MAX_SND_MESSAGE_BLOCKS)
                return SRT_DIFF_E_ARG;
            s->buffer.addBuffer(reinterpret_cast<const char*>(d), int(len), ctrl);
            s->next_seq = uint32_t(ctrl.pktseq);
            s->curr_seq_no = CSeqNo::decseq(int32_t(s->next_seq));
            *out_count = uint32_t(count);
            *out_next_seq = s->next_seq;
            return SRT_DIFF_OK;
        }
    } push = {snd, data, len, inorder, now_us, out_count, out_next_seq};
    return guarded(push);
}

extern "C" int32_t srt_diff_snd_take_original(SrtDiffSnd* snd, SrtDiffSndPacket* meta, uint8_t* payload,
                                               size_t capacity, uint8_t* present)
{
    if (!snd || !meta || !payload || !present)
        return SRT_DIFF_E_ARG;
    struct Take
    {
        SrtDiffSnd* s;
        SrtDiffSndPacket* meta;
        uint8_t* payload;
        size_t capacity;
        uint8_t* present;
        int32_t operator()() const
        {
            *present = 0;
            CPacket pkt;
            time_point origin;
            int seqno_inc = 0;
            // kflgs = EK_NOENC: plaintext, no key flag bits are recorded.
            const int readlen = s->buffer.readData(pkt, origin, int(srt::EK_NOENC), seqno_inc);
            if (readlen <= 0 || seqno_inc != 0)
                return SRT_DIFF_OK;
            if (size_t(readlen) > capacity)
                return SRT_DIFF_E_CAPACITY;
            s->copy_packet(pkt, srtsync::count_microseconds(origin), meta, payload, capacity);
            *present = 1;
            return SRT_DIFF_OK;
        }
    } take = {snd, meta, payload, capacity, present};
    return guarded(take);
}

extern "C" int32_t srt_diff_snd_ack(SrtDiffSnd* snd, uint32_t ack_seq, uint8_t has_advertised,
                                    uint32_t advertised_free)
{
    if (!snd || ack_seq > 0x7FFFFFFF || advertised_free > 0x7FFFFFFF)
        return SRT_DIFF_E_ARG;
    struct Ack
    {
        SrtDiffSnd* s;
        uint32_t ack_seq;
        uint8_t has_advertised;
        uint32_t advertised_free;
        int32_t operator()() const
        {
            const int32_t ack = int32_t(ack_seq);
            const int32_t old_logical = s->last_data_ack;
            // sndDropTooLate moves libsrt's virtual m_iSndLastAck /
            // m_iSndLastDataAck front past all pending TLPKTDROP tombstones
            // immediately. An ACK below this physical base is stale: it must
            // not retire a partial tombstone prefix, debit Lite flow credit,
            // or replace a Full/Small advertisement.
            const int32_t physical_base = physical_front(*s);
            const bool current = CSeqNo::seqcmp(ack, physical_base) >= 0;
            if (current)
            {
                const int32_t progress = CSeqNo::seqoff(old_logical, ack);
                const int32_t in_flight_span = CSeqNo::seqoff(old_logical, int32_t(s->next_seq));
                const bool accepted = progress > 0 && progress <= in_flight_span;
                if (accepted)
                {
                    // Cumulative ACK over retained tombstones credits those
                    // tombstones before subtracting live progress, matching
                    // the split TLPKTDROP accounting in srt-rs handle_ack.
                    // CSndBuffer already dropped the tombstone blocks at
                    // expiry, so only the live prefix is acknowledged there.
                    const uint32_t advance = uint32_t(progress);
                    const uint32_t tombstones =
                        advance < s->pending_dropped ? advance : s->pending_dropped;
                    const uint32_t live = advance - tombstones;
                    if (live != 0)
                        s->buffer.ackData(int32_t(live));
                    s->losses.removeUpTo(CSeqNo::decseq(ack));
                    s->pending_dropped -= tombstones;
                    s->notified_dropped -=
                        tombstones < s->notified_dropped ? tombstones : s->notified_dropped;
                    s->last_data_ack = ack;
                    s->last_ack = ack;
                    s->flow_window += int32_t(tombstones) - int32_t(live);
                }
            }
            // CUDT::processCtrlAck Full/Small flow branch (core.cpp:8759-8763,
            // 8821-8828): both the Lite delta and the Full/Small advertisement
            // are gated on the ack being at or ahead of the virtual anchor.
            if (has_advertised && current)
            {
                s->flow_window = int32_t(advertised_free);
                s->last_ack = ack;
            }
            return SRT_DIFF_OK;
        }
    } ack = {snd, ack_seq, has_advertised, advertised_free};
    return guarded(ack);
}

extern "C" int32_t srt_diff_snd_nak(SrtDiffSnd* snd, const SrtDiffSndRange* ranges, size_t count,
                                    SrtDiffSndRange* drop_ranges, uint32_t drop_capacity,
                                    uint32_t* out_drop_count)
{
    if (!snd || (count && !ranges) || !out_drop_count || (drop_capacity && !drop_ranges))
        return SRT_DIFF_E_ARG;
    *out_drop_count = 0;
    struct Nak
    {
        SrtDiffSnd* s;
        const SrtDiffSndRange* ranges;
        size_t count;
        SrtDiffSndRange* drop_ranges;
        uint32_t drop_capacity;
        uint32_t* out_drop_count;
        int32_t operator()() const
        {
            // CUDT::processCtrlLossReport (core.cpp:9120-9240) loops over
            // ranges and commits each valid range before inspecting the next:
            // a later malformed range rejects the report (and breaks the
            // connection) but does not undo the loss entries or DROPREQs
            // produced by earlier ranges. Keep that incremental commit; the
            // intentional srt-rs all-or-none validation difference is pinned
            // explicitly in sender_calibration.rs and docs.
            for (size_t i = 0; i < count; ++i)
            {
                const int32_t lo = int32_t(ranges[i].first & 0x7FFFFFFF);
                const int32_t hi = int32_t(ranges[i].last & 0x7FFFFFFF);
                if (CSeqNo::seqcmp(lo, hi) > 0 || CSeqNo::seqcmp(hi, s->curr_seq_no) > 0)
                    return SRT_DIFF_E_STATE;
                const int32_t effective_base = physical_front(*s);
                if (CSeqNo::seqcmp(lo, effective_base) >= 0)
                {
                    s->total_lost += uint64_t(s->losses.insert(lo, hi));
                }
                else
                {
                    int32_t drop_hi = hi;
                    if (CSeqNo::seqcmp(hi, effective_base) >= 0)
                    {
                        s->total_lost += uint64_t(s->losses.insert(effective_base, hi));
                        drop_hi = CSeqNo::decseq(effective_base);
                    }
                    if (CSeqNo::seqcmp(drop_hi, lo) >= 0)
                    {
                        if (*out_drop_count >= drop_capacity)
                            return SRT_DIFF_E_CAPACITY;
                        drop_ranges[*out_drop_count].first = uint32_t(lo);
                        drop_ranges[*out_drop_count].last = uint32_t(drop_hi);
                        ++*out_drop_count;
                    }
                }
            }
            return SRT_DIFF_OK;
        }
    } nak = {snd, ranges, count, drop_ranges, drop_capacity, out_drop_count};
    return guarded(nak);
}

extern "C" int32_t srt_diff_snd_retransmit(SrtDiffSnd* snd, SrtDiffSndPacket* meta, uint8_t* payload,
                                           size_t capacity, uint8_t* present)
{
    if (!snd || !meta || !payload || !present)
        return SRT_DIFF_E_ARG;
    struct Retransmit
    {
        SrtDiffSnd* s;
        SrtDiffSndPacket* meta;
        uint8_t* payload;
        size_t capacity;
        uint8_t* present;
        int32_t operator()() const
        {
            *present = 0;
            for (;;)
            {
                const int32_t seq = s->losses.popLostSeq();
                if (seq == SRT_SEQNO_NONE)
                    return SRT_DIFF_OK;
                const int offset = CSeqNo::seqoff(physical_front(*s), seq);
                if (offset < 0)
                    continue; // CUDT::getCleanRexmitOffset skips entries behind the buffer.
                CPacket pkt;
                pkt.set_seqno(seq);
                time_point origin;
                CSndBuffer::DropRange drop;
                // CSndBuffer::readData(offset, ...) (buffer_snd.cpp:425-525).
                // TTL is unlimited (SRT_MSGTTL_INF), so READ_DROP is unreachable.
                const int readlen = s->buffer.readData(offset, pkt, origin, drop);
                if (readlen <= 0)
                    return SRT_DIFF_E_STATE;
                if (size_t(readlen) > capacity)
                    return SRT_DIFF_E_CAPACITY;
                // CUDT::packLostData sets the retransmission flag before
                // sending (core.cpp:10040-10045).
                pkt.set_msgflags(pkt.msgflags() | int32_t(srt::PACKET_SND_REXMIT));
                s->copy_packet(pkt, srtsync::count_microseconds(origin), meta, payload, capacity);
                *present = 1;
                s->total_retransmits += 1;
                return SRT_DIFF_OK;
            }
        }
    } retransmit = {snd, meta, payload, capacity, present};
    return guarded(retransmit);
}

extern "C" int32_t srt_diff_snd_expire(SrtDiffSnd* snd, int64_t now_us, SrtDiffSndDrop* out)
{
    if (!snd || !out || !valid_time(now_us))
        return SRT_DIFF_E_ARG;
    memset(out, 0, sizeof *out);
    struct Expire
    {
        SrtDiffSnd* s;
        int64_t now_us;
        SrtDiffSndDrop* out;
        int32_t operator()() const
        {
            if (!s->tlpktdrop || s->snd_drop_delay_ms < 0)
                return SRT_DIFF_OK;
            // SenderBuffer::drop_expired retires notified prefix tombstones
            // at entry before scanning for newly expired messages.
            retire_notified(s);
            const int threshold_ms =
                (s->latency_ms + s->snd_drop_delay_ms > 1000 ? int(s->latency_ms) + s->snd_drop_delay_ms : 1000) +
                (2 * srt::CUDT::COMM_SYN_INTERVAL_US / 1000);
            if (threshold_ms <= 0)
                return SRT_DIFF_OK;

            const time_point tnow = at(now_us);
            const int buffdelay_ms = int(srtsync::count_milliseconds(s->buffer.getBufferingDelay(tnow)));
            if (buffdelay_ms <= threshold_ms)
                return SRT_DIFF_OK;

            int dbytes = 0;
            int32_t first_msgno = 0;
            const int dpkts =
                s->buffer.dropLateData(dbytes, first_msgno, tnow - srtsync::milliseconds_from(threshold_ms));
            if (dpkts <= 0)
                return SRT_DIFF_OK;

            // Phase one of sndDropTooLate: CSndBuffer dropped the blocks.
            // The fake ACK and relative-flow credit are deferred until
            // retire/peer-ACK accounting so an ACK can interleave.
            const int32_t start = physical_front(*s);
            const int32_t new_end = CSeqNo::incseq(start, dpkts);
            const int32_t minlastack = CSeqNo::decseq(new_end);
            s->pending_dropped += uint32_t(dpkts);
            s->losses.removeUpTo(minlastack);
            if (CSeqNo::seqcmp(s->curr_seq_no, minlastack) < 0)
                s->curr_seq_no = minlastack;
            s->total_dropped += uint64_t(dpkts);
            s->total_dropped_bytes += uint64_t(dbytes);

            out->packets = uint32_t(dpkts);
            out->bytes = uint32_t(dbytes);
            out->first_seq = uint32_t(start);
            out->last_seq = uint32_t(minlastack);
            return SRT_DIFF_OK;
        }
    } expire = {snd, now_us, out};
    return guarded(expire);
}

extern "C" int32_t srt_diff_snd_dropreq_submitted(SrtDiffSnd* snd)
{
    if (!snd)
        return SRT_DIFF_E_ARG;
    snd->notified_dropped = snd->pending_dropped;
    return SRT_DIFF_OK;
}

extern "C" int32_t srt_diff_snd_retire(SrtDiffSnd* snd)
{
    if (!snd)
        return SRT_DIFF_E_ARG;
    retire_notified(snd);
    return SRT_DIFF_OK;
}

extern "C" int32_t srt_diff_snd_state(const SrtDiffSnd* snd, SrtDiffSndState* out)
{
    if (!snd || !out)
        return SRT_DIFF_E_ARG;
    const int32_t flight_span = srt::CUDT::getFlightSpan(snd->last_ack, snd->curr_seq_no);
    const int32_t cwnd = snd->flow_window < snd->congestion_window ? snd->flow_window : snd->congestion_window;
    const int32_t remaining = cwnd > flight_span ? cwnd - flight_span : 0;
    out->next_seq = snd->next_seq;
    out->base_seq = uint32_t(snd->last_data_ack);
    out->packets_in_buffer = uint32_t(snd->buffer.getCurrBufSize()) + snd->pending_dropped;
    out->packets_in_loss_list = uint32_t(snd->losses.getLossLength());
    out->remaining_window = uint32_t(remaining);
    out->reserved = 0;
    out->total_lost = snd->total_lost;
    out->total_retransmits = snd->total_retransmits;
    out->total_dropped = snd->total_dropped;
    out->total_dropped_bytes = snd->total_dropped_bytes;
    return SRT_DIFF_OK;
}
