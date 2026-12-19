FROM debian:trixie-slim AS strict
RUN apt-get update \
    && apt-get install -y --no-install-recommends gettext-base nginx openssl \
    && rm -rf /var/lib/apt/lists/*
COPY strict.conf.template /etc/baihua/strict.conf.template
COPY --chmod=755 start-strict-entry.sh /usr/local/bin/start-entry
ENTRYPOINT ["/usr/local/bin/start-entry"]

FROM strict AS standard
RUN apt-get update \
    && apt-get install -y --no-install-recommends ca-certificates certbot \
    && rm -rf /var/lib/apt/lists/*
COPY standard.conf.template standard-encrypted.conf.template /etc/baihua/
COPY --chmod=755 start-standard-entry.sh /usr/local/bin/start-standard-entry
ENTRYPOINT ["/usr/local/bin/start-standard-entry"]
