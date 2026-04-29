import argparse
import base64
import time
from pathlib import Path

from Cryptodome.Cipher import AES


_WDS_KEY_XOR_A = bytes.fromhex('0247f1873fd02d9e7cbe4fc85ae125af')
_WDS_KEY_XOR_B = bytes.fromhex('3a7fc1b25de319a74cd82ef06b85139d')
_WDS_AES_KEY = bytes(a ^ b for a, b in zip(_WDS_KEY_XOR_A, _WDS_KEY_XOR_B))


def _pkcs7_unpad(data: bytes) -> bytes:
    if not data:
        raise ValueError('empty padded data')
    pad = data[-1]
    if pad < 1 or pad > AES.block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError('invalid PKCS#7 padding')
    return data[:-pad]


def _aes128_ecb_decrypt(data: bytes, key: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError('AES-128 key must be 16 bytes')
    if len(data) % AES.block_size:
        raise ValueError('AES-ECB ciphertext length must be a multiple of 16')
    return AES.new(key, AES.MODE_ECB).decrypt(data)


def _aes128_cbc_decrypt(data: bytes, key: bytes, iv: bytes) -> bytes:
    if len(key) != 16:
        raise ValueError('AES-128 key must be 16 bytes')
    if len(iv) != AES.block_size:
        raise ValueError('AES-CBC IV must be 16 bytes')
    if len(data) % AES.block_size:
        raise ValueError('AES-CBC ciphertext length must be a multiple of 16')
    return AES.new(key, AES.MODE_CBC, iv).decrypt(data)


def check_wds_key(wds_key: str, now: int | None = None) -> bool:
    encrypted = base64.b64decode(wds_key)
    plain = _pkcs7_unpad(_aes128_ecb_decrypt(encrypted, _WDS_AES_KEY))
    expires_at = int(plain.rstrip(b'\x00').decode())
    if now is None:
        now = int(time.time())
    return abs(expires_at - now) < 302


def _recover_media_key_material(encrypted_data: bytes) -> tuple[bytes, bytes]:
    if len(encrypted_data) < 48:
        raise ValueError('encrypted data is shorter than WebDRM header')

    shift_offset = int.from_bytes(encrypted_data[2:4], 'big')
    if shift_offset > 96:
        raise ValueError('invalid WebDRM header shift offset')
    shift_bits = 96 - shift_offset

    header = bytearray(encrypted_data[4:48])
    whole_bytes = shift_bits // 8
    bit_remainder = shift_bits % 8

    if whole_bytes < 44:
        header[whole_bytes:] = header[:44 - whole_bytes]
        header[:whole_bytes] = b'\x00' * whole_bytes
        if bit_remainder > 0:
            for i in range(43, 0, -1):
                header[i] = ((header[i - 1] << (8 - bit_remainder)) & 0xFF) | (header[i] >> bit_remainder)
            header[0] >>= bit_remainder
    else:
        header = bytearray(44)

    material = bytearray(header[12:44])
    for i in range(0, 32, 2):
        material[i], material[i + 1] = material[i + 1], material[i]
    return bytes(material[:16]), bytes(material[16:32])


def mdx_decrypt(wds_key: str, encrypted_data: bytes, verify_wds: bool = False) -> bytes:
    if verify_wds and not check_wds_key(wds_key):
        raise RuntimeError('wds key check failed')
    if len(encrypted_data) < 48:
        raise ValueError('encrypted data is shorter than WebDRM header')

    payload = encrypted_data[48:]
    if len(payload) % AES.block_size:
        raise ValueError('encrypted payload length must be a multiple of 16')

    key, iv = _recover_media_key_material(encrypted_data)
    return _pkcs7_unpad(_aes128_cbc_decrypt(payload, key, iv))


class YoukuWebDrm:
    def __init__(self, verify_wds: bool = False) -> None:
        self.verify_wds = verify_wds

    def mdx_decrypt(self, wds_key: str, encrypted_data: bytes) -> bytes:
        return mdx_decrypt(wds_key, encrypted_data, verify_wds=self.verify_wds)


def main() -> None:
    parser = argparse.ArgumentParser(description='Decrypt a Youku WebDRM encrypted init/media file.')
    parser.add_argument('-k', '--wds-key', required=True, help='WDS key')
    parser.add_argument('-i', '--input', required=True, help='encrypted input file path')
    parser.add_argument('-o', '--output', required=True, help='decrypted output file path')
    parser.add_argument(
        '--verify-wds',
        action='store_true',
        default=False,
        help='verify the time-limited WDS key before decrypting',
    )
    args = parser.parse_args()

    encrypted_path = Path(args.input)
    output_path = Path(args.output)

    print(f'Decrypting: {encrypted_path}')

    drm = YoukuWebDrm(verify_wds=args.verify_wds)
    output = drm.mdx_decrypt(args.wds_key, encrypted_path.read_bytes())
    output_path.write_bytes(output)

    print(f'Decrypted: {output_path}')


if __name__ == '__main__':
    main()
