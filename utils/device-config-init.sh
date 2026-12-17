#!/bin/bash
set -eu

utils=$(dirname -- "$0")
export CANOKEY_SERIAL=${CANOKEY_SERIAL-$(printf '%08x' "$(date +%s)")}

if [[ $# == 1 && -n $1 && ${GEN_CERT:-} == 1 ]]; then
    exec "$utils/gen_attestation_devive_cert.sh" "$1"
elif [[ $# == 2 && $1 == --demo && -n $2 && ${GEN_CERT:-0} == 0 ]]; then
    exec python3 "$utils/provision.py" demo "$2"
fi

echo "Usage: GEN_CERT=1 $0 'exact reader name'" >&2
echo "       $0 --demo 'exact reader name'  (PUBLIC key; testing only)" >&2
exit 1
