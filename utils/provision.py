"""Fresh-device provisioning for canokey-core e8a919b3 (short CCID APDUs)."""

import os
from pathlib import Path
import re
import subprocess
import sys

UTILS = Path(__file__).resolve().parent
MAX_CERT_SIZE = 1152
READ_SERIAL = bytes.fromhex('0032000004')


class ProvisionError(Exception):
    """Only messages safe to display, never raw APDUs or library exceptions."""


def openssl(data, *args):
    try:
        return subprocess.run(['openssl', *args], input=data, capture_output=True, check=True).stdout
    except (OSError, subprocess.CalledProcessError):
        raise ProvisionError(f'OpenSSL {args[0]} failed; check CA files and configuration.') from None


def key_pem(key):
    from cryptography.hazmat.primitives import serialization
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL,
                             serialization.NoEncryption())


def generate():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    config = str(UTILS / 'attestation-device-cert.cnf')
    key = ec.generate_private_key(ec.SECP256R1())
    csr = openssl(key_pem(key), 'req', '-config', config, '-new', '-key', '/dev/stdin')
    cert = openssl(csr, 'x509', '-req', '-extfile', config, '-extensions', 'extensions_sec',
                   '-days', '3560', '-CA', 'ca.pem', '-CAserial', 'ca.srl', '-CAkey', 'ca.key')
    openssl(cert, 'verify', '-CAfile', 'ca.pem')
    return key, x509.load_pem_x509_certificate(cert)


def demo():
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec
    print('WARNING: public demo attestation key; for testing only!', file=sys.stderr)
    # Public test fixture: 32-byte P-256 scalar followed by the DER certificate.
    data = bytes.fromhex((UTILS / 'demo-only.hex').read_text())
    key = ec.derive_private_key(int.from_bytes(data[:32], 'big'), ec.SECP256R1())
    return key, x509.load_der_x509_certificate(data[32:])


def exchange(card, step, apdu, expected=0):
    try:
        data, sw1, sw2 = card.transmit(list(apdu))
    except Exception:
        raise ProvisionError(f'{step}: PC/SC transmission failed.') from None
    if (sw1, sw2) != (0x90, 0x00):
        raise ProvisionError(f'{step}: SW={sw1:02X}{sw2:02X}.')
    if len(data) != expected:
        raise ProvisionError(f'{step}: unexpected response length.')
    return bytes(data)


def provision(card, serial, private, der):
    exchange(card, 'Select Admin', bytes.fromhex('00A4040005F000000000'))
    if exchange(card, 'Read serial', READ_SERIAL, 4) != bytes(4):
        raise ProvisionError('Serial already set; refusing to reprovision.')

    # A standalone key/cert install may have left the serial blank. Check the
    # Admin applet usage records (id, flags, big-endian size) before login.
    # Fresh CTAP: counter + KH/HE keys + DC metadata + initial large blob.
    usage = exchange(card, 'Read applet usage', bytes.fromhex('0041010030'), 48)
    ctap_sizes = [int.from_bytes(usage[i + 2:i + 6], 'big') for i in range(0, 48, 6) if usage[i] == 5]
    if ctap_sizes != [4 + 32 + 32 + 9 + 17]:
        raise ProvisionError('CTAP storage is not fresh; refusing to reprovision.')

    exchange(card, 'Verify factory Admin PIN', bytes.fromhex('0020000006') + b'123456')
    # Commit the write-once serial first. Never resume or retry after a failure.
    try:
        exchange(card, 'Write serial', bytes.fromhex('0030000004') + serial)
        if exchange(card, 'Confirm serial', READ_SERIAL, 4) != serial:
            raise ProvisionError('Serial readback mismatch.')
        exchange(card, 'Write attestation key', bytes.fromhex('0001000020') + private)
        for offset in range(0, len(der), 255):
            chunk = der[offset:offset + 255]
            cla = 0x10 if offset + len(chunk) < len(der) else 0x00
            exchange(card, f'Write certificate at offset {offset}', bytes([cla, 2, 0, 0, len(chunk)]) + chunk)
    except ProvisionError as error:
        raise ProvisionError(f'{error} Device may be partially provisioned; do not retry.') from None


def connect(name):
    # Keep offline certificate generation independent of PC/SC.
    from smartcard.scard import SCARD_SHARE_EXCLUSIVE
    from smartcard.System import readers

    matches = [reader for reader in readers() if str(reader) == name]
    if len(matches) != 1:
        raise ProvisionError('Expected exactly one matching PC/SC reader.')
    card = matches[0].createConnection()
    card.connect(mode=SCARD_SHARE_EXCLUSIVE)
    return card


def main(mode, reader=None):
    from cryptography.hazmat.primitives import serialization
    serial = os.environ.get('CANOKEY_SERIAL', '')
    if not re.fullmatch('[0-9a-fA-F]{8}', serial) or serial == '00000000':
        raise ProvisionError('CANOKEY_SERIAL must be eight hex digits and nonzero.')
    if mode == 'demo' and reader:
        key, cert = demo()
    elif mode == 'generate':
        if reader is None and any(Path(name).exists() for name in ('dev.key', 'dev.pem', 'dev.der')):
            raise ProvisionError('Move existing dev.key, dev.pem and dev.der before generating files.')
        key, cert = generate()
    else:
        raise ProvisionError('Use device-config-init.sh or gen_attestation_devive_cert.sh.')

    der = cert.public_bytes(serialization.Encoding.DER)
    if not 0 < len(der) <= MAX_CERT_SIZE:
        raise ProvisionError('Attestation certificate must be 1–1152 bytes.')
    if cert.public_key().public_numbers() != key.public_key().public_numbers():
        raise ProvisionError('Attestation certificate does not match the key.')
    if reader is None:
        os.umask(0o077)
        with open('dev.key', 'xb') as out:
            out.write(key_pem(key))
        with open('dev.pem', 'xb') as out:
            out.write(cert.public_bytes(serialization.Encoding.PEM))
        with open('dev.der', 'xb') as out:
            out.write(der)
        return

    private = key.private_numbers().private_value.to_bytes(32, 'big')
    card = connect(reader)
    try:
        provision(card, bytes.fromhex(serial), private, der)
    finally:
        card.disconnect()
    print(f'Provisioned serial {serial}. Replug and verify before enrolling credentials.')


if __name__ == '__main__':
    try:
        main(*sys.argv[1:])
    except ProvisionError as error:
        sys.exit(str(error))
    except ImportError:
        sys.exit('Install cryptography for certificates and pyscard for PC/SC provisioning.')
    except Exception:
        # Some PC/SC errors include the command bytes, including PIN or key.
        sys.exit('Provisioning failed. Check inputs and reader state; do not blindly retry.')
