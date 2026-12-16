# Pinned-source live libsrt interop image.
#
# Unlike interop-sid.Dockerfile (Debian sid rolling), this image builds a
# known Haivision/srt commit so failures can be attributed to srt-rs rather
# than to a changed distro package. Build arguments are supplied explicitly by
# .github/workflows/interop-image.yml and the scheduled ci.yml matrix:
#   LIBSRT_REF=899348d8318eb9a3c5a5b6ec43c4a1114288773a  (v1.5.7)
#   LIBSRT_REF=a8c6b65520f814c5bd8f801be48c33ceece7c4a6  (v1.5.4)
# Both revisions support bonding; AEAD preview requires OpenSSL-EVP.
FROM debian:bookworm-slim

ARG LIBSRT_REPOSITORY=https://github.com/Haivision/srt.git
ARG LIBSRT_REF=899348d8318eb9a3c5a5b6ec43c4a1114288773a
ARG LIBSRT_LABEL=v1.5.7
ARG RUST_VERSION=1.96.0

RUN apt-get update \
    && apt-get install --yes --no-install-recommends \
        build-essential \
        ca-certificates \
        clang \
        cmake \
        curl \
        git \
        libssl-dev \
        linux-libc-dev \
        mold \
        ninja-build \
        pkg-config \
    && git clone --filter=blob:none --no-checkout "${LIBSRT_REPOSITORY}" /tmp/libsrt-src \
    && git -C /tmp/libsrt-src checkout --detach "${LIBSRT_REF}" \
    && test "$(git -C /tmp/libsrt-src rev-parse HEAD)" = "${LIBSRT_REF}" \
    && cmake -S /tmp/libsrt-src -B /tmp/libsrt-build -G Ninja \
        -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_INSTALL_PREFIX=/usr/local \
        -DENABLE_APPS=ON \
        -DENABLE_BONDING=ON \
        -DENABLE_AEAD_API_PREVIEW=ON \
        -DENABLE_TESTING=OFF \
        -DUSE_ENCLIB=openssl-evp \
    && cmake --build /tmp/libsrt-build \
    && cmake --install /tmp/libsrt-build \
    && ldconfig \
    && printf '%s\n' "${LIBSRT_LABEL}" > /usr/local/share/srt-libsrt-ref \
    && rm -rf /tmp/libsrt-src /tmp/libsrt-build /var/lib/apt/lists/* \
    && curl --fail --show-error --silent --location https://sh.rustup.rs \
        --output /tmp/rustup-init.sh \
    && sh /tmp/rustup-init.sh -y --profile minimal --default-toolchain "${RUST_VERSION}" \
    && rm /tmp/rustup-init.sh

ENV PATH=/root/.cargo/bin:${PATH} \
    LD_LIBRARY_PATH=/usr/local/lib \
    SRT_REQUIRE_INTEROP=1 \
    SRT_REQUIRE_BONDING=1 \
    SRT_REQUIRE_GCM=1

RUN srt-live-transmit -version \
    && srt-file-transmit -version \
    && test -x "$(command -v cc)" \
    && echo "pinned libsrt: $(cat /usr/local/share/srt-libsrt-ref)"
