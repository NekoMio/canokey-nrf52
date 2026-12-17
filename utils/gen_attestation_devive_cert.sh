#!/bin/bash
set -eu

# No reader: generate files only. With a reader: provision a fresh device,
# including its write-once serial, without saving the device key to disk.
if [[ $# -gt 1 || ( $# == 1 && -z $1 ) || -z ${CANOKEY_SERIAL:-} ]]; then
    echo "Usage: CANOKEY_SERIAL=1234abcd $0 ['exact reader name']" >&2
    exit 1
fi
umask 077
exec python3 "$(dirname -- "$0")/provision.py" generate "$@"
