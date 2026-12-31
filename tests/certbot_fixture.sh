#!/bin/sh
set -eu

case "$1" in
    certonly)
        mkdir -p /var/www/baihua-certificate-challenge/.well-known/acme-challenge
        chmod 755 /var/www/baihua-certificate-challenge/.well-known /var/www/baihua-certificate-challenge/.well-known/acme-challenge
        printf '%s' certificate-fixture >/var/www/baihua-certificate-challenge/.well-known/acme-challenge/fixture
        chmod 644 /var/www/baihua-certificate-challenge/.well-known/acme-challenge/fixture
        mkdir -p /etc/letsencrypt/live/localhost
        cp /test-certificate/fullchain.pem /test-certificate/privkey.pem /etc/letsencrypt/live/localhost/
        ;;
    renew)
        shift
        while [ "$#" -gt 0 ]; do
            if [ "$1" = --deploy-hook ]; then
                sh -c "$2"
                touch /run/certificate-renewed
                exit 0
            fi
            shift
        done
        exit 1
        ;;
    *) exit 1 ;;
esac
