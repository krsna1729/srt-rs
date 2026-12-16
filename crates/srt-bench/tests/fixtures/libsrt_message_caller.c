// Minimal black-box libsrt message-API caller: sends three distinct messages
// and receives one reassembled multi-fragment message from the Rust listener.
#define _DEFAULT_SOURCE
#include <arpa/inet.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <srt/srt.h>

static int fail(const char* operation) {
    fprintf(stderr, "%s: %s\n", operation, srt_getlasterror_str());
    return 1;
}

int main(int argc, char** argv) {
    if (argc != 2) {
        fprintf(stderr, "usage: %s <port>\n", argv[0]);
        return 2;
    }
    if (srt_startup() == SRT_ERROR) return fail("srt_startup");
    SRTSOCKET socket = srt_create_socket();
    if (socket == SRT_INVALID_SOCK) return fail("srt_create_socket");
    int live = SRTT_LIVE;
    int message_api = 1;
    int timeout = 8000;
    if (srt_setsockflag(socket, SRTO_TRANSTYPE, &live, sizeof(live)) == SRT_ERROR ||
        srt_setsockflag(socket, SRTO_MESSAGEAPI, &message_api, sizeof(message_api)) == SRT_ERROR ||
        srt_setsockflag(socket, SRTO_RCVTIMEO, &timeout, sizeof(timeout)) == SRT_ERROR ||
        srt_setsockflag(socket, SRTO_SNDTIMEO, &timeout, sizeof(timeout)) == SRT_ERROR)
        return fail("srt_setsockflag");
    struct sockaddr_in peer = {0};
    peer.sin_family = AF_INET;
    peer.sin_port = htons((unsigned short)strtoul(argv[1], NULL, 10));
    peer.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (srt_connect(socket, (struct sockaddr*)&peer, sizeof(peer)) == SRT_ERROR)
        return fail("srt_connect");

    static const char* messages[] = {"alpha", "bravo", "charlie-msg"};
    for (size_t i = 0; i < 3; ++i) {
        int len = (int)strlen(messages[i]);
        if (srt_sendmsg(socket, messages[i], len, -1, 0) != len)
            return fail("srt_sendmsg");
    }

    char received[4096];
    int size = srt_recvmsg(socket, received, sizeof(received));
    if (size != 2500) {
        fprintf(stderr, "expected one reassembled 2500-byte message, got %d: %s\n",
                size, srt_getlasterror_str());
        srt_close(socket);
        srt_cleanup();
        return 1;
    }
    for (int i = 0; i < size; ++i) {
        if ((unsigned char)received[i] != (unsigned char)(i % 251)) {
            fprintf(stderr, "reassembled message byte %d mismatch\n", i);
            srt_close(socket);
            srt_cleanup();
            return 1;
        }
    }
    fputs("message-ok", stdout);
    usleep(200 * 1000);
    srt_close(socket);
    srt_cleanup();
    return 0;
}
