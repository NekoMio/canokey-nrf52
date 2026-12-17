#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Measure CTAP2/HID round-trip times without a browser or WebAuthn UI."""

import argparse
import os
import statistics
import time

from fido2.ctap2 import Ctap2
from fido2.hid import CTAPHID, CtapHidDevice


def bench(name, fn, iterations):
    samples = []
    result = None
    for _ in range(iterations):
        start = time.perf_counter()
        result = fn()
        samples.append((time.perf_counter() - start) * 1000.0)
    ordered = sorted(samples)
    print(
        f"{name:22s} "
        f"min={ordered[0]:7.2f}  "
        f"median={statistics.median(samples):7.2f}  "
        f"avg={statistics.mean(samples):7.2f}  "
        f"max={ordered[-1]:7.2f} ms"
    )
    return result


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--iterations", type=int, default=5)
    parser.add_argument("--rk", action="store_true", help="request a resident credential")
    parser.add_argument("--serial", help="select a device by serial number")
    parser.add_argument("--ping-only", action="store_true", help="only run CTAPHID ping benchmarks")
    parser.add_argument(
        "--ping-sizes",
        default="1,57,58,100,192,193",
        help="comma-separated ping payload sizes (default: 1,57,58,100,192,193)",
    )
    parser.add_argument("--trace-size", type=int, help="trace one ping of this size packet by packet")
    args = parser.parse_args()

    devices = list(CtapHidDevice.list_devices())
    if args.serial:
        devices = [d for d in devices if d.serial_number == args.serial]
    if not devices:
        raise SystemExit("No CTAP HID device found (on WSL check /dev/hidraw* and permissions)")

    for dev in devices:
        print(
            f"device: product={dev.product_name!r} serial={dev.serial_number!r} "
            f"hid_version={dev.version} device_version={dev.device_version}"
        )

    dev = devices[0]

    if args.trace_size is not None:
        conn = dev._connection
        orig_write = conn.write_packet
        orig_read = conn.read_packet

        def timed_write(data):
            start = time.perf_counter()
            orig_write(data)
            print(f"  WRITE {len(data)} bytes: {(time.perf_counter() - start) * 1000:8.2f} ms")

        def timed_read():
            start = time.perf_counter()
            data = orig_read()
            print(f"  READ  {len(data)} bytes: {(time.perf_counter() - start) * 1000:8.2f} ms")
            return data

        conn.write_packet = timed_write
        conn.read_packet = timed_read
        payload = bytes((i & 0xFF) for i in range(args.trace_size)) or b"\x01"
        start = time.perf_counter()
        dev.ping(payload)
        print(f"  TOTAL ping({args.trace_size}): {(time.perf_counter() - start) * 1000:.2f} ms")
        return

    iterations = max(1, args.iterations)

    # Raw CTAPHID ping isolates the HID transport from all CTAP2 crypto/Flash work.
    ping_sizes = [int(x) for x in args.ping_sizes.split(",") if x.strip()]
    for size in ping_sizes:
        payload = bytes((i & 0xFF) for i in range(size)) or b"\x01"
        bench(
            f"ping({size})",
            lambda p=payload: dev.ping(p),
            max(10, iterations * 2) if size <= 58 else iterations,
        )

    if args.ping_only:
        return

    ctap = Ctap2(dev)
    info_raw = dev.call(CTAPHID.CBOR, b"\x04")
    print(f"getInfo raw response: {len(info_raw)} bytes")
    bench("getInfo", lambda: ctap.send_cbor(Ctap2.CMD.GET_INFO), max(10, iterations * 2))

    client_data_hash = os.urandom(32)
    rp = {"id": "bench.local", "name": "bench.local"}
    user = {"id": b"cano-ki-bench-user", "name": "bench", "displayName": "bench"}
    key_params = [{"type": "public-key", "alg": -7}]  # ES256

    def make_credential():
        return ctap.make_credential(
            client_data_hash,
            rp,
            user,
            key_params,
            options={"rk": args.rk},
        )

    attestation = bench("makeCredential", make_credential, iterations)
    credential_id = attestation.auth_data.credential_data.credential_id
    print(f"credential_id: {credential_id.hex()[:32]}... ({len(credential_id)} bytes)")

    allow_list = [{"type": "public-key", "id": credential_id}]

    def get_assertion():
        return ctap.get_assertion(
            rp["id"],
            client_data_hash,
            allow_list=allow_list,
        )

    bench("getAssertion", get_assertion, iterations)


if __name__ == "__main__":
    main()
