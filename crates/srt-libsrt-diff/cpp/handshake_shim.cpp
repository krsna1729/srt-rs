/*
 * libsrt 1.5.7 handshake-shape oracle for srt-libsrt-diff.
 *
 * CHandShake (handshake.cpp) and SrtExtractHandshakeExtensions (core.cpp) are
 * compiled from LIBSRT_SRC. This file only converts between wire big-endian
 * words and libsrt's host-order control buffer, as CChannel does.
 */
#include "platform_sys.h"

#include <cstring>
#include <exception>
#include <new>
#include <vector>

#include "common.h"
#include "core.h"
#include "handshake.h"
#include "packet.h"
#include "srt.h"

#include "handshake_shim.h"

using srt::CHandShake;
using srt::CIPAddress;
using srt::SrtHandshakeExtension;
using srt::UDTRequestType;
using srt::sockaddr_any;

// In libsrt 1.5.7 the definition in core.cpp is at global namespace even
// though handshake.h declares it inside `namespace srt`. Bind the actual
// exported symbol rather than the header's unresolved declaration.
void SrtExtractHandshakeExtensions(const char* bufbegin, size_t size,
        std::vector<srt::SrtHandshakeExtension>& w_output);

namespace
{

uint32_t read_be32(const uint8_t* p)
{
    return (uint32_t(p[0]) << 24) | (uint32_t(p[1]) << 16) | (uint32_t(p[2]) << 8) | uint32_t(p[3]);
}

void write_be32(uint8_t* p, uint32_t value)
{
    p[0] = uint8_t(value >> 24);
    p[1] = uint8_t(value >> 16);
    p[2] = uint8_t(value >> 8);
    p[3] = uint8_t(value);
}

void wire_to_host(const uint8_t* wire, size_t len, std::vector<uint32_t>& host)
{
    host.resize(len / 4);
    for (size_t i = 0; i < host.size(); ++i)
        host[i] = read_be32(wire + i * 4);
}

void host_to_wire_word(uint32_t word, uint8_t* out)
{
    write_be32(out, word);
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

int32_t fill_handshake(const SrtDiffHandshake& fields, CHandShake& hs)
{
    hs.m_iVersion = int32_t(fields.version);
    hs.m_iType = int32_t(fields.type);
    hs.m_iISN = int32_t(fields.initial_seq);
    hs.m_iMSS = int32_t(fields.mtu);
    hs.m_iFlightFlagSize = int32_t(fields.flow_window);
    hs.m_iReqType = UDTRequestType(fields.request_type);
    hs.m_iID = int32_t(fields.socket_id);
    hs.m_iCookie = int32_t(fields.syn_cookie);

    sockaddr_any addr(fields.is_ipv6 ? AF_INET6 : AF_INET);
    if (fields.is_ipv6)
    {
        // sockaddr_any::reset zeroes the union; copy the address octets.
        std::memcpy(addr.sin6.sin6_addr.s6_addr, fields.peer_ip, 16);
    }
    else
    {
        std::memcpy(&addr.sin.sin_addr.s_addr, fields.peer_ip, 4);
    }
    CIPAddress::ntop(addr, hs.m_piPeerIP);
    return SRT_DIFF_OK;
}

void read_handshake(const CHandShake& hs, uint8_t is_ipv6, SrtDiffHandshake& out)
{
    out.version = uint32_t(hs.m_iVersion);
    out.type = uint32_t(hs.m_iType);
    out.initial_seq = uint32_t(hs.m_iISN);
    out.mtu = uint32_t(hs.m_iMSS);
    out.flow_window = uint32_t(hs.m_iFlightFlagSize);
    out.request_type = int32_t(hs.m_iReqType);
    out.socket_id = uint32_t(hs.m_iID);
    out.syn_cookie = uint32_t(hs.m_iCookie);
    std::memcpy(out.peer_ip, hs.m_piPeerIP, 16);
    // The handshake wire format carries only the 128-bit address field, not
    // the peer socket's address family (a valid IPv6 address may have an
    // all-zero low 96 bits). Preserve the caller-supplied family.
    out.is_ipv6 = is_ipv6 ? 1 : 0;
    out.reserved[0] = 0;
    out.reserved[1] = 0;
    out.reserved[2] = 0;
}

} // namespace

extern "C" int32_t srt_diff_hs_store_wire(const SrtDiffHandshake* fields, uint8_t* out, size_t capacity)
{
    if (!fields || !out || capacity < SRT_DIFF_HANDSHAKE_SIZE)
        return SRT_DIFF_E_ARG;
    struct Store
    {
        const SrtDiffHandshake* fields;
        uint8_t* out;
        int32_t operator()() const
        {
            CHandShake hs;
            fill_handshake(*fields, hs);
            alignas(4) uint32_t host[SRT_DIFF_HANDSHAKE_SIZE / 4];
            size_t size = SRT_DIFF_HANDSHAKE_SIZE;
            if (hs.store_to(reinterpret_cast<char*>(host), size) != 0 ||
                size != SRT_DIFF_HANDSHAKE_SIZE)
                return SRT_DIFF_E_ARG;
            for (size_t i = 0; i < SRT_DIFF_HANDSHAKE_SIZE / 4; ++i)
                write_be32(out + i * 4, host[i]);
            return SRT_DIFF_OK;
        }
    } store = {fields, out};
    return guarded(store);
}

extern "C" int32_t srt_diff_hs_load_wire(const uint8_t* wire, size_t len, uint8_t is_ipv6,
                                             SrtDiffHandshake* out)
{
    if (!wire || !out || len != SRT_DIFF_HANDSHAKE_SIZE)
        return SRT_DIFF_E_ARG;
    struct Load
    {
        const uint8_t* wire;
        uint8_t is_ipv6;
        SrtDiffHandshake* out;
        int32_t operator()() const
        {
            alignas(4) uint32_t host[SRT_DIFF_HANDSHAKE_SIZE / 4];
            for (size_t i = 0; i < SRT_DIFF_HANDSHAKE_SIZE / 4; ++i)
                host[i] = read_be32(wire + i * 4);
            CHandShake hs;
            if (hs.load_from(reinterpret_cast<const char*>(host), SRT_DIFF_HANDSHAKE_SIZE) != 0)
                return SRT_DIFF_E_ARG;
            read_handshake(hs, is_ipv6, *out);
            return SRT_DIFF_OK;
        }
    } load = {wire, is_ipv6, out};
    return guarded(load);
}

extern "C" int32_t srt_diff_hs_valid(const SrtDiffHandshake* fields, uint8_t* valid)
{
    if (!fields || !valid)
        return SRT_DIFF_E_ARG;
    struct Valid
    {
        const SrtDiffHandshake* fields;
        uint8_t* valid;
        int32_t operator()() const
        {
            CHandShake hs;
            fill_handshake(*fields, hs);
            *valid = hs.valid() ? 1 : 0;
            return SRT_DIFF_OK;
        }
    } check = {fields, valid};
    return guarded(check);
}

extern "C" int32_t srt_diff_hs_extract(const uint8_t* wire, size_t len, SrtDiffExtension* exts,
                                       uint32_t ext_capacity, uint8_t* payload, size_t payload_capacity,
                                       uint32_t* out_count, size_t* out_payload_len, SrtDiffHsReq* hsreq)
{
    if (!wire || len < SRT_DIFF_HANDSHAKE_SIZE || len % 4 != 0 || !out_count || !out_payload_len ||
        !hsreq || (ext_capacity && !exts) || (payload_capacity && !payload))
        return SRT_DIFF_E_ARG;
    *out_count = 0;
    *out_payload_len = 0;
    std::memset(hsreq, 0, sizeof *hsreq);
    struct Extract
    {
        const uint8_t* wire;
        size_t len;
        SrtDiffExtension* exts;
        uint32_t ext_capacity;
        uint8_t* payload;
        size_t payload_capacity;
        uint32_t* out_count;
        size_t* out_payload_len;
        SrtDiffHsReq* hsreq;
        int32_t operator()() const
        {
            std::vector<uint32_t> host;
            wire_to_host(wire, len, host);
            std::vector<SrtHandshakeExtension> parsed;
            ::SrtExtractHandshakeExtensions(reinterpret_cast<const char*>(host.data()), len, parsed);
            std::vector<uint8_t> out;
            std::vector<SrtDiffExtension> metas;
            out.reserve(parsed.size() * 16);
            for (const SrtHandshakeExtension& ext : parsed)
            {
                SrtDiffExtension meta;
                meta.type = int32_t(ext.type);
                meta.offset = uint32_t(out.size());
                meta.len = uint32_t(ext.contents.size() * 4);
                out.resize(out.size() + meta.len);
                for (size_t i = 0; i < ext.contents.size(); ++i)
                    host_to_wire_word(ext.contents[i], out.data() + meta.offset + i * 4);
                if ((ext.type == srt::SRT_CMD_HSREQ || ext.type == srt::SRT_CMD_HSRSP) &&
                    ext.contents.size() >= size_t(srt::SRT_HS_E_SIZE))
                {
                    const uint32_t latency = ext.contents[srt::SRT_HS_LATENCY];
                    hsreq->version = ext.contents[srt::SRT_HS_VERSION];
                    hsreq->flags = ext.contents[srt::SRT_HS_FLAGS];
                    hsreq->recv_delay_ms = srt::SRT_HS_LATENCY_RCV::unwrap(latency);
                    hsreq->send_delay_ms = srt::SRT_HS_LATENCY_SND::unwrap(latency);
                    hsreq->present = 1;
                }
                metas.push_back(meta);
            }
            if (metas.size() > ext_capacity || out.size() > payload_capacity)
                return SRT_DIFF_E_CAPACITY;
            for (size_t i = 0; i < metas.size(); ++i)
                exts[i] = metas[i];
            if (!out.empty())
                std::memcpy(payload, out.data(), out.size());
            *out_count = uint32_t(metas.size());
            *out_payload_len = out.size();
            return SRT_DIFF_OK;
        }
    } extract = {wire, len, exts, ext_capacity, payload, payload_capacity, out_count, out_payload_len, hsreq};
    return guarded(extract);
}
