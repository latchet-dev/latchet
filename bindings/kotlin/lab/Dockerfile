# Build and test environment for the Kotlin binding: JDK, Gradle, the Rust
# toolchain for the native library, a C compiler for the JNI layer and the
# libraries the Android emulator needs. The Android SDK and NDK are downloaded
# into a volume by android-sdk.sh, not baked into the image.
#
# Licenses of what is installed: OpenJDK (GPL-2.0 with the classpath exception),
# Gradle (Apache-2.0), Rust (MIT or Apache-2.0). The Android SDK and NDK are
# under the Android SDK license, which android-sdk.sh asks the caller to accept
# by setting LATCHET_ACCEPT_ANDROID_LICENSES=yes.
#
# Built by the Kotlin SDK lab scenario; nothing is published.
FROM rust:1.89.0-bookworm AS rust
FROM debian:bookworm-slim

ARG GRADLE_VERSION=8.10.2
ARG GRADLE_SHA256=31c55713e40233a8303827ceb42ca48a47267a0ad4bab9177123121e71524c26

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates curl unzip gcc libc6-dev make \
        openjdk-17-jdk-headless \
        nftables iproute2 procps \
        libpulse0 libgl1 libnss3 libxcomposite1 libxcursor1 libxi6 libxtst6 \
        libasound2 libx11-xcb1 libxkbfile1 libdbus-1-3 libglib2.0-0 \
    && rm -rf /var/lib/apt/lists/*

RUN curl -fsSL -o /tmp/gradle.zip "https://services.gradle.org/distributions/gradle-${GRADLE_VERSION}-bin.zip" \
    && echo "${GRADLE_SHA256}  /tmp/gradle.zip" | sha256sum -c - \
    && unzip -q /tmp/gradle.zip -d /opt \
    && rm /tmp/gradle.zip \
    && ln -s /opt/gradle-${GRADLE_VERSION}/bin/gradle /usr/local/bin/gradle

COPY --from=rust /usr/local/rustup /usr/local/rustup
COPY --from=rust /usr/local/cargo /usr/local/cargo
ENV RUSTUP_HOME=/usr/local/rustup \
    CARGO_HOME=/usr/local/cargo \
    PATH=/usr/local/cargo/bin:$PATH \
    JAVA_HOME=/usr/lib/jvm/java-17-openjdk-amd64 \
    ANDROID_HOME=/opt/android-sdk \
    GRADLE_USER_HOME=/gradle-home

# The Android standard libraries are part of the image so building the native
# library for a phone never needs the network.
RUN rustup target add aarch64-linux-android x86_64-linux-android

WORKDIR /work
