#!/bin/sh
set -eu
umask 077

: "${BAIHUA_DOMAIN:?Set the public DNS name}"
: "${BAIHUA_TRUSTED_PROXY_SECRET:?Set the shared proxy secret}"
BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS=${BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS:-120}
export BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS
if [ "${BAIHUA_RELAY_ENTRY:-false}" = true ]; then
    BAIHUA_ENTRY_ERROR_LOG=/dev/null
    BAIHUA_ENTRY_ACCESS_LOG=off
    BAIHUA_ENTRY_REAL_ADDRESS=''
else
    BAIHUA_ENTRY_ERROR_LOG=stderr
    BAIHUA_ENTRY_ACCESS_LOG='/dev/stdout transport'
    BAIHUA_ENTRY_REAL_ADDRESS='$remote_addr'
fi
export BAIHUA_ENTRY_ERROR_LOG BAIHUA_ENTRY_ACCESS_LOG BAIHUA_ENTRY_REAL_ADDRESS

printf '%s\n' "$BAIHUA_DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' ||
    { printf '%s\n' 'Invalid public DNS name.' >&2; exit 1; }
printf '%s\n' "$BAIHUA_TRUSTED_PROXY_SECRET" | grep -Eq '^[0-9a-fA-F]{64}$' ||
    { printf '%s\n' 'Generate the proxy secret with openssl rand -hex 32.' >&2; exit 1; }
case "$BAIHUA_DOMAIN$BAIHUA_TRUSTED_PROXY_SECRET" in
    *[!A-Za-z0-9.-]*) printf '%s\n' 'Invalid entry configuration.' >&2; exit 1 ;;
esac

case "$BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS" in
    0*|*[!0-9]*) printf '%s\n' 'The proxy idle timeout must be a positive integer.' >&2; exit 1 ;;
esac

for certificate in /certificates/root.pem /certificates/server.pem; do
    test "$(grep -c '^-----BEGIN CERTIFICATE-----' "$certificate")" -eq 1
    description=$(openssl x509 -in "$certificate" -noout -text)
    printf '%s\n' "$description" | awk '
        /Public Key Algorithm:/ { public_key = ($NF == "ML-DSA-44") }
        /Signature Algorithm:/ { signatures++; if ($NF != "ML-DSA-44") invalid = 1 }
        END { exit !(public_key && signatures == 2 && !invalid) }
    ' || { printf '%s\n' 'The root and server certificates must use ML-DSA-44.' >&2; exit 1; }
done

openssl version
openssl verify -trusted /certificates/root.pem -check_ss_sig -x509_strict /certificates/root.pem
openssl x509 -in /certificates/server.pem -noout -ext subjectAltName | grep -q 'DNS:' ||
    { printf '%s\n' 'The server certificate requires a DNS subject alternative name.' >&2; exit 1; }
openssl verify -trusted /certificates/root.pem -x509_strict -purpose sslserver \
    -verify_hostname "$BAIHUA_DOMAIN" /certificates/server.pem
envsubst '${BAIHUA_DOMAIN} ${BAIHUA_TRUSTED_PROXY_SECRET} ${BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS} ${BAIHUA_ENTRY_ERROR_LOG} ${BAIHUA_ENTRY_ACCESS_LOG} ${BAIHUA_ENTRY_REAL_ADDRESS}' \
    </etc/baihua/strict.conf.template >/run/baihua-nginx.conf
nginx -t -c /run/baihua-nginx.conf
exec nginx -c /run/baihua-nginx.conf -g 'daemon off;'
