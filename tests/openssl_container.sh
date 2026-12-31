#!/bin/sh
set -eu
exec docker run --rm -i --network host --user "$(id -u):$(id -g)" --volume /tmp:/tmp \
    --entrypoint openssl "${BAIHUA_TEST_ENTRY_IMAGE:-baihua-entry-integration:latest}" "$@"
