FROM debian:trixie-slim
RUN apt-get update \
    && apt-get install -y --no-install-recommends gettext-base nginx openssl \
    && rm -rf /var/lib/apt/lists/*
COPY nginx.conf.template /etc/baihua/nginx.conf.template
COPY --chmod=755 start-entry.sh /usr/local/bin/start-entry
ENTRYPOINT ["/usr/local/bin/start-entry"]
