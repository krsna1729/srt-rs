/*
 * C ABI of the libsrt 1.5.7 handshake-shape oracle used by srt-libsrt-diff.
 *
 * CHandShake::store_to/load_from/valid and SrtExtractHandshakeExtensions are
 * libsrt's own code from LIBSRT_SRC. Wire conversions mirror CChannel's
 * whole-control-word byte swap: CHandShake stores host-order 32-bit words and
 * the control packet swaps every word to big endian on the wire.
 */
#ifndef SRT_LIBSRT_DIFF_HANDSHAKE_SHIM_H
#define SRT_LIBSRT_DIFF_HANDSHAKE_SHIM_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

#define SRT_DIFF_OK 0
#define SRT_DIFF_E_ARG (-1)
#define SRT_DIFF_E_EXCEPTION (-2)
#define SRT_DIFF_E_CAPACITY (-3)

#define SRT_DIFF_HANDSHAKE_SIZE 48

typedef struct {
    uint32_t version;
    /* Packed m_iType: encryption field in bits 31..16, extension bits 15..0. */
    uint32_t type;
    uint32_t initial_seq;
    uint32_t mtu;
    uint32_t flow_window;
    int32_t request_type;
    uint32_t socket_id;
    uint32_t syn_cookie;
    /* Network-order address bytes: IPv4 uses the first four, IPv6 all 16. */
    uint8_t peer_ip[16];
    uint8_t is_ipv6;
    uint8_t reserved[3];
} SrtDiffHandshake;

typedef struct {
    int32_t type;
    uint32_t offset;
    uint32_t len;
} SrtDiffExtension;

typedef struct {
    uint32_t version;
    uint32_t flags;
    uint16_t recv_delay_ms;
    uint16_t send_delay_ms;
    uint8_t present;
    uint8_t reserved[3];
} SrtDiffHsReq;

/* Serialize `fields` through CHandShake::store_to into a 48-byte wire CIF. */
int32_t srt_diff_hs_store_wire(const SrtDiffHandshake* fields, uint8_t* out, size_t capacity);

/* Load a 48-byte wire CIF through CHandShake::load_from. The wire CIF has no
 * address-family field, so the caller supplies the peer socket family
 * explicitly (`is_ipv6` nonzero for IPv6); the shim never infers the family
 * from address bits. */
int32_t srt_diff_hs_load_wire(const uint8_t* wire, size_t len, uint8_t is_ipv6, SrtDiffHandshake* out);

/* CHandShake::valid() on the supplied fields. */
int32_t srt_diff_hs_valid(const SrtDiffHandshake* fields, uint8_t* valid);

/* Run SrtExtractHandshakeExtensions over a complete handshake wire image
 * (48-byte CIF + extension blocks). Each extracted extension's payload is
 * returned as wire-order bytes in `payload`; HSREQ fields, when present, are
 * decoded through the libsrt word layout constants. */
int32_t srt_diff_hs_extract(const uint8_t* wire, size_t len, SrtDiffExtension* exts,
                            uint32_t ext_capacity, uint8_t* payload, size_t payload_capacity,
                            uint32_t* out_count, size_t* out_payload_len, SrtDiffHsReq* hsreq);

#ifdef __cplusplus
}
#endif

#endif
