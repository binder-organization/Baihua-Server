#!/bin/sh
set -eu
umask 077

: "${BAIHUA_DOMAIN:?Set the public DNS name}"
: "${BAIHUA_TRUSTED_PROXY_SECRET:?Set the independent proxy secret}"
BAIHUA_PUBLIC_PORT=${BAIHUA_PUBLIC_PORT:-2424}
BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS=${BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS:-120}
BAIHUA_CERTIFICATE_MODE=${BAIHUA_CERTIFICATE_MODE:-automatic}
export BAIHUA_PUBLIC_PORT BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS

printf '%s\n' "$BAIHUA_DOMAIN" | grep -Eq '^[A-Za-z0-9]([A-Za-z0-9.-]*[A-Za-z0-9])?$' ||
    { printf '%s\n' 'Invalid public DNS name.' >&2; exit 1; }
printf '%s\n' "$BAIHUA_TRUSTED_PROXY_SECRET" | grep -Eq '^[A-Za-z0-9+/_=-]{32,}$' ||
    { printf '%s\n' 'Generate the proxy secret with openssl rand -base64 48 or openssl rand -hex 32.' >&2; exit 1; }
case "$BAIHUA_PUBLIC_PORT" in
    0*|*[!0-9]*) printf '%s\n' 'Invalid public port.' >&2; exit 1 ;;
esac
[ "$BAIHUA_PUBLIC_PORT" -le 65535 ] || { printf '%s\n' 'Invalid public port.' >&2; exit 1; }
case "$BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS" in
    0*|*[!0-9]*) printf '%s\n' 'The proxy idle timeout must be a positive integer.' >&2; exit 1 ;;
esac
case "$BAIHUA_CERTIFICATE_MODE" in
    automatic) : "${BAIHUA_ACME_EMAIL:?Set the certificate authority contact address}" ;;
    provided) ;;
    *) printf '%s\n' 'Certificate mode must be automatic or provided.' >&2; exit 1 ;;
esac

certificate_directory="/etc/letsencrypt/live/$BAIHUA_DOMAIN"
challenge_directory=/var/www/baihua-certificate-challenge
configuration=/run/baihua-nginx.conf
encrypted_configuration=/run/baihua-standard-encrypted.conf
mkdir -p "$challenge_directory/.well-known/acme-challenge"
chmod 755 "$challenge_directory" "$challenge_directory/.well-known" "$challenge_directory/.well-known/acme-challenge"

envsubst '${BAIHUA_DOMAIN} ${BAIHUA_PUBLIC_PORT}' \
    </etc/baihua/standard.conf.template >"$configuration"

certificate_available() {
    test -s "$certificate_directory/fullchain.pem" && test -s "$certificate_directory/privkey.pem"
}

render_encrypted_configuration() {
    envsubst '${BAIHUA_DOMAIN} ${BAIHUA_TRUSTED_PROXY_SECRET} ${BAIHUA_PROXY_IDLE_TIMEOUT_SECONDS}' \
        </etc/baihua/standard-encrypted.conf.template >"$encrypted_configuration"
}

if certificate_available; then
    render_encrypted_configuration
elif [ "$BAIHUA_CERTIFICATE_MODE" = provided ]; then
    printf '%s\n' "Missing provided certificate or private key in $certificate_directory." >&2
    exit 1
else
    : >"$encrypted_configuration"
fi
nginx -t -c "$configuration"

if [ "$BAIHUA_CERTIFICATE_MODE" = automatic ]; then
    (
        while ! test -s /run/nginx.pid; do sleep 1; done
        while :; do
            if ! test -s "$encrypted_configuration"; then
                if (umask 022; certbot certonly --non-interactive --agree-tos --keep-until-expiring \
                    --email "$BAIHUA_ACME_EMAIL" --cert-name "$BAIHUA_DOMAIN" -d "$BAIHUA_DOMAIN" \
                    --webroot --webroot-path "$challenge_directory"); then
                    render_encrypted_configuration
                    if ! nginx -t -c "$configuration" || ! nginx -s reload -c "$configuration"; then
                        : >"$encrypted_configuration"
                        printf '%s\n' 'Could not enable the encrypted listener.' >&2
                    fi
                fi
                if ! test -s "$encrypted_configuration"; then
                    sleep 3600
                    continue
                fi
            fi
            (umask 022; certbot renew --non-interactive --cert-name "$BAIHUA_DOMAIN" \
                --deploy-hook 'nginx -t -c /run/baihua-nginx.conf && nginx -s reload -c /run/baihua-nginx.conf') ||
                printf '%s\n' 'Certificate renewal failed; will retry.' >&2
            sleep 43200
        done
    ) &
fi
exec nginx -c "$configuration" -g 'daemon off;'
