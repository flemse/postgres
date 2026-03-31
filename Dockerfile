# PostgreSQL with Workload Identity Support
# Based on official PostgreSQL Docker methodology
# Multi-stage build for optimized image size

# Build stage - PostgreSQL with Workload Identity
FROM ubuntu:24.04 AS builder

# Install build dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    gcc \
    g++ \
    make \
    bison \
    flex \
    perl \
    libreadline-dev \
    zlib1g-dev \
    libssl-dev \
    libpam0g-dev \
    libxml2-dev \
    libxslt1-dev \
    libldap2-dev \
    libsystemd-dev \
    gettext \
    uuid-dev \
    tcl-dev \
    libperl-dev \
    python3-dev \
    libicu-dev \
    pkg-config \
    cmake \
    wget \
    unzip \
    ca-certificates \
    libxml2-utils \
    # Workload identity dependencies
    libjansson-dev \
    libcurl4-openssl-dev \
    && rm -rf /var/lib/apt/lists/*

# Build libjwt v3.3.2 from source (latest version with modern JWT API)
# The workload identity code requires jwt_checker_t, jwk_set_t, and JWT_CLAIM_AUD
# Note: cmake creates regular files instead of symlinks - we'll fix in runtime stage
RUN cd /tmp && \
    wget -O libjwt.zip https://github.com/benmcollins/libjwt/archive/refs/tags/v3.3.2.zip && \
    unzip libjwt.zip && \
    cd libjwt-3.3.2 && \
    mkdir build && \
    cd build && \
    cmake -DCMAKE_INSTALL_PREFIX=/usr/local -DENABLE_PIC=ON .. && \
    make -j$(nproc) && \
    make install && \
    cd / && \
    rm -rf /tmp/libjwt*

# Set up build environment
WORKDIR /usr/src/postgresql

# Copy source code (build artifacts excluded via .dockerignore)
COPY . .

# Configure and build PostgreSQL with workload identity support
# Following official PostgreSQL Docker approach with --disable-rpath
RUN set -eux; \
    ./configure \
        --prefix=/usr/local/pgsql \
        --disable-rpath \
        --with-openssl \
        --with-libxml \
        --with-libxslt \
        --with-icu \
        --with-systemd \
        --with-ldap \
        --with-pam \
        --with-perl \
        --with-python \
        --with-tcl \
        --with-uuid=e2fs \
        --with-includes=/usr/local/include \
        --with-libraries=/usr/local/lib \
    ; \
    make USE_WORKLOAD_IDENTITY=1 -j$(nproc); \
    make USE_WORKLOAD_IDENTITY=1 install; \
    make -C contrib USE_WORKLOAD_IDENTITY=1 install

# Runtime stage
FROM ubuntu:24.04

# Install base runtime dependencies
RUN apt-get update && apt-get install -y --no-install-recommends \
    libreadline8t64 \
    zlib1g \
    libssl3t64 \
    libpam0g \
    libxml2 \
    libxslt1.1 \
    libldap2 \
    libsystemd0 \
    locales \
    libuuid1 \
    libicu74 \
    libjansson4 \
    libcurl4t64 \
    ca-certificates \
    bash \
    && rm -rf /var/lib/apt/lists/*

# Set locale
RUN sed -i '/en_US.UTF-8/s/^# //g' /etc/locale.gen && \
    locale-gen
ENV LANG=en_US.UTF-8 \
    LANGUAGE=en_US:en \
    LC_ALL=en_US.UTF-8

# Copy PostgreSQL binaries and libraries from builder
COPY --from=builder /usr/local/pgsql /usr/local/pgsql

# Copy libjwt v3.3.2 real library file from builder
# Docker COPY dereferences symlinks, so we only copy the actual .so file and recreate links
COPY --from=builder /usr/local/lib/libjwt.so.14.2.6 /usr/local/lib/

# Create proper symlinks for libjwt and configure library paths
RUN cd /usr/local/lib && \
    ln -s libjwt.so.14.2.6 libjwt.so.14 && \
    ln -s libjwt.so.14 libjwt.so && \
    echo "Removing bogus eaderpad_max_install_names symlink..." && \
    rm -f /usr/local/pgsql/lib/eaderpad_max_install_names && \
    echo "/usr/local/pgsql/lib" > /etc/ld.so.conf.d/postgres.conf && \
    ldconfig && \
    echo "Verifying libraries in cache:" && \
    ldconfig -p | grep -E "libpq|libjwt"

# Add PostgreSQL binaries to PATH
ENV PATH=/usr/local/pgsql/bin:$PATH \
    PGDATA=/var/lib/postgresql/data

# Create postgres user and group
RUN groupadd -r postgres --gid=999 && \
    useradd -r -g postgres --uid=999 --home-dir=/var/lib/postgresql --shell=/bin/bash postgres && \
    mkdir -p /var/lib/postgresql/data && \
    chown -R postgres:postgres /var/lib/postgresql && \
    mkdir -p /var/run/postgresql && \
    chown -R postgres:postgres /var/run/postgresql

# Create volume for data
VOLUME /var/lib/postgresql/data

# Switch to postgres user
USER postgres

# Expose PostgreSQL port
EXPOSE 5432

# Add entrypoint script
COPY --chown=postgres:postgres docker-entrypoint.sh /usr/local/bin/
USER root
RUN chmod +x /usr/local/bin/docker-entrypoint.sh
USER postgres

ENTRYPOINT ["docker-entrypoint.sh"]
CMD ["postgres"]
