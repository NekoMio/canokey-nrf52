#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Time PIV signatures, RSA decryption or ECDH via GnuPG scdaemon (cryptography required).

Only for the test keys in 82..87 with PIN-once policy. No key generation.
The measurement includes agent and USB latency, not PIN entry or host verification.
"""
import argparse
import contextlib
import getpass
import hashlib
import json
import math
import os
import socket
import statistics
import subprocess
import time
import urllib.parse

from cryptography.hazmat.primitives import hashes, serialization
from hmac import compare_digest
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa, utils

SLOTS = {0x82: (0x11, 'P-256'), 0x83: (0x14, 'P-384'), 0x84: (0xe0, 'Ed25519'),
         0x85: (0x07, 'RSA-2048'), 0x86: (0x05, 'RSA-3072'), 0x87: (0x16, 'RSA-4096')}
RSA_BYTES = {0x07: 256, 0x05: 384, 0x16: 512}


def require(condition, message):
    if not condition:
        raise SystemExit(message)


def split_tlv(data, tag):
    require(len(data) >= 2 and data[0] == tag, 'Unexpected PIV tag')
    size, offset = data[1], 2
    if size >= 128:
        require(size in (129, 130), 'Unsupported PIV length')
        offset += size - 128
        size = int.from_bytes(data[2:offset], 'big')
    require(offset + size <= len(data), 'Truncated PIV response')
    return data[offset:offset+size], data[offset+size:]


def unwrap(data, tag):
    value, rest = split_tlv(data, tag)
    require(not rest, 'Trailing PIV response data')
    return value


def tlv(tag, data):
    n = len(data)
    length = bytes([n]) if n < 128 else b'\x82' + n.to_bytes(2, 'big')
    return bytes([tag]) + length + data


def authenticate(exchange, alg, slot, challenge, samples, tag=0x81):
    body = tlv(0x7c, b'\x82\x00' + tlv(tag, challenge))
    parts = []
    while body:
        chunk, body = body[:240], body[240:]
        header = bytes([0x10 if body else 0, 0x87, alg, slot, len(chunk)])
        reply = exchange(header + chunk + (b'' if body else b'\0'), samples=parts)
        require(not body or not reply, 'Unexpected intermediate response')
    samples.append(sum(parts))
    return unwrap(unwrap(reply, 0x7c), 0x82)


@contextlib.contextmanager
def card(timeout=15):
    path = subprocess.check_output(['gpgconf', '--list-dirs', 'agent-socket']).strip()
    with socket.socket(socket.AF_UNIX) as sock, sock.makefile('rb') as stream:
        sock.settimeout(timeout)
        sock.connect(path)

        def agent(command=None):
            if command:
                sock.sendall(command + b'\n')
            data = bytearray()
            while True:
                line = stream.readline().rstrip(b'\r\n')
                if line.startswith(b'OK'):
                    return bytes(data)
                if line.startswith(b'D '):
                    data.extend(urllib.parse.unquote_to_bytes(line[2:]))
                elif not line.startswith((b'S ', b'#')):
                    raise SystemExit('GnuPG agent error; stopped without retry')

        last_end = 0

        def exchange(command, expected=b'\x90\x00', *, samples=None):
            nonlocal last_end
            # Pace consecutive scdaemon APDUs; exclude this gap from measurements.
            time.sleep(max(0, last_end + 0.03 - time.monotonic()))
            start = time.perf_counter_ns()
            reply = agent(b'SCD APDU --more --exlen=4096 ' + command.hex().encode())
            elapsed = (time.perf_counter_ns() - start) / 1e6
            last_end = time.monotonic()
            require(reply[-2:] == expected, f'INS {command[1]:02x}: status {reply[-2:].hex()}')
            if samples is not None:
                samples.append(elapsed)
            return reply[:-2]

        agent()
        readers = agent(b'SCD GETINFO reader_list').strip().splitlines()
        require(len(readers) == 1 and readers[0].startswith(b'20A0:42D4:'), 'Connect only the target CanoKey')
        agent(b'SCD SERIALNO')
        fci = exchange(bytes.fromhex('00a404000ba00000030800001000010000'))
        try:
            require(b'\x4f\x05\xa0\x00\x00\x03\x08' in fci, 'Unexpected PIV application')
            yield exchange
        finally:
            # Switching applets terminates the PIV session and restores OpenPGP.
            exchange(bytes.fromhex('00a4040006d2760001240100'))


def summary(samples):
    return {k: round(v, 3) for k, v in dict(mean_ms=statistics.mean(samples),
            median_ms=statistics.median(samples), p95_ms=sorted(samples)[math.ceil(.95*len(samples))-1],
            max_ms=max(samples)).items()}


def measure(exchange, slot, count, operation='sign'):
    alg, name = SLOTS[slot]
    meta = exchange(bytes([0, 0xf7, 0, slot, 0]))
    require(meta.startswith(bytes([1, 1, alg, 2, 2, 2])) and meta[7:9] == b'\x03\x01',
            f'Unexpected algorithm or PIN policy in slot {slot:02x}')
    public = unwrap(meta[10:], 4)
    if alg in RSA_BYTES:
        modulus, rest = split_tlv(public, 0x81)
        exponent = unwrap(rest, 0x82)
        pub = rsa.RSAPublicNumbers(int.from_bytes(exponent, 'big'), int.from_bytes(modulus, 'big')).public_key()
        require(pub.key_size == RSA_BYTES[alg]*8, 'Unexpected RSA key size')
    elif alg == 0xe0:
        pub = ed25519.Ed25519PublicKey.from_public_bytes(unwrap(public, 0x86))
    else:
        curve, digest = (ec.SECP256R1(), hashes.SHA256()) if alg == 0x11 else (ec.SECP384R1(), hashes.SHA384())
        pub = ec.EllipticCurvePublicKey.from_encoded_point(curve, unwrap(public, 0x86))
    if operation != 'sign':
        samples = []
        for _ in range(count):
            if operation == 'ecdh':
                peer = ec.generate_private_key(pub.curve)
                point = peer.public_key().public_bytes(serialization.Encoding.X962,
                                                       serialization.PublicFormat.UncompressedPoint)
                expected = peer.exchange(ec.ECDH(), pub)
                actual = authenticate(exchange, alg, slot, point, samples, tag=0x85)
            else:
                # Test only locally generated ciphertext. PIV returns the entire
                # RSA block; compare against the exact padded input, not a suffix.
                size = RSA_BYTES[alg]
                message = os.urandom(32)
                ps = bytearray()
                while len(ps) < size - len(message) - 3:
                    ps.extend(os.urandom(size).replace(b'\0', b''))
                expected = b'\x00\x02' + ps[:size-len(message)-3] + b'\x00' + message
                numbers = pub.public_numbers()
                ciphertext = pow(int.from_bytes(expected, 'big'), numbers.e, numbers.n).to_bytes(size, 'big')
                actual = authenticate(exchange, alg, slot, ciphertext, samples)
            require(compare_digest(actual, expected), f'{name} {operation} mismatch')
        return dict(slot=f'{slot:02X}', algorithm=name, verified=count, **{operation: summary(samples)})

    signing, verification = [], []
    for _ in range(count):
        challenge = os.urandom(48 if alg == 0x14 else 32)
        if alg in RSA_BYTES:
            # PIV expects the complete EMSA-PKCS1-v1_5 representative.
            message = b'CanoKey PIV benchmark\0' + challenge
            info = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(message).digest()
            challenge = b'\x00\x01' + b'\xff' * (RSA_BYTES[alg]-len(info)-3) + b'\x00' + info
        signature = authenticate(exchange, alg, slot, challenge, signing)
        stop = time.perf_counter_ns()
        if alg in RSA_BYTES:
            pub.verify(signature, message, padding.PKCS1v15(), hashes.SHA256())
        elif alg == 0xe0:
            pub.verify(signature, challenge)
        else:
            pub.verify(signature, challenge, ec.ECDSA(utils.Prehashed(digest)))
        verification.append((time.perf_counter_ns()-stop)/1e6)
    return dict(slot=f'{slot:02X}', algorithm=name, verified=count,
                sign=summary(signing), host_verify=summary(verification))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--iterations', type=int, default=20)
    parser.add_argument('--operation', choices=['sign', 'decrypt', 'ecdh'], default='sign')
    parser.add_argument('--slot', choices=[f'{s:02X}' for s in SLOTS], action='append')
    args = parser.parse_args()
    require(1 <= args.iterations <= 1000, 'Use 1..1000 iterations')
    compatible = {'sign': list(SLOTS), 'decrypt': [0x85, 0x86, 0x87], 'ecdh': [0x82, 0x83]}[args.operation]
    slots = [int(x, 16) for x in args.slot] if args.slot else compatible
    require(all(slot in compatible for slot in slots), 'Incompatible slot for requested operation')
    pin = getpass.getpass('PIV PIN: ').encode()
    require(6 <= len(pin) <= 8, 'Expected 6..8 bytes')
    with card() as exchange:
        exchange(bytes.fromhex('0020008008') + pin.ljust(8, b'\xff'))
        del pin
        print(json.dumps([measure(exchange, slot, args.iterations, args.operation) for slot in slots], indent=2))


if __name__ == '__main__':
    main()
