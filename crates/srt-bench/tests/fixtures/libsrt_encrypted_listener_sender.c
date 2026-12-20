// Public-API encrypted listener that sends immediately after accept.
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <stdbool.h>
#include <stdio.h>
#include <unistd.h>
#include <srt/srt.h>

static int fail(const char* operation) {
    fprintf(stderr, "%s: %s\n", operation, srt_getlasterror_str());
    return 1;
}

int main(void) {
    alarm(8);
    if (srt_startup() == SRT_ERROR) return fail("srt_startup");
    SRTSOCKET listener = srt_create_socket();
    if (listener == SRT_INVALID_SOCK) return fail("srt_create_socket");
    const char passphrase[] = "interop-passphrase";
    int key_length = 16;
    bool yes = true;
    if (srt_setsockflag(listener, SRTO_SENDER, &yes, sizeof(yes)) == SRT_ERROR ||
        srt_setsockflag(listener, SRTO_ENFORCEDENCRYPTION, &yes, sizeof(yes)) == SRT_ERROR ||
        srt_setsockflag(listener, SRTO_PBKEYLEN, &key_length, sizeof(key_length)) == SRT_ERROR ||
        srt_setsockflag(listener, SRTO_PASSPHRASE, passphrase, sizeof(passphrase) - 1) == SRT_ERROR)
        return fail("configure encrypted sender");

    struct sockaddr_in addr = {0};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int addr_len = sizeof(addr);
    if (srt_bind(listener, (struct sockaddr*)&addr, addr_len) == SRT_ERROR ||
        srt_listen(listener, 1) == SRT_ERROR ||
        srt_getsockname(listener, (struct sockaddr*)&addr, &addr_len) == SRT_ERROR)
        return fail("bind/listen");
    printf("%u\n", (unsigned)ntohs(addr.sin_port));
    fflush(stdout);

    SRTSOCKET peer = srt_accept(listener, NULL, NULL);
    if (peer == SRT_INVALID_SOCK) return fail("srt_accept");
    for (int chunk = 0; chunk < 3; chunk++) {
        unsigned char payload[1000];
        for (int i = 0; i < (int)sizeof(payload); i++)
            payload[i] = (unsigned char)((chunk * sizeof(payload) + i) % 256);
        if (srt_sendmsg(peer, (const char*)payload, sizeof(payload), -1, 0) != (int)sizeof(payload))
            return fail("srt_sendmsg");
    }

    // Hold the session open until the Rust receiver has serviced loss and TSBPD.
    (void)getchar();
    int km_state = 0;
    int km_state_len = sizeof(km_state);
    if (srt_getsockflag(peer, SRTO_SNDKMSTATE, &km_state, &km_state_len) == SRT_ERROR)
        return fail("srt_getsockflag(SRTO_SNDKMSTATE)");
    if (km_state != SRT_KM_S_SECURED) {
        fprintf(stderr, "expected secured sender key state, got %d\n", km_state);
        return 1;
    }
    srt_close(peer);
    srt_close(listener);
    srt_cleanup();
    return 0;
}
