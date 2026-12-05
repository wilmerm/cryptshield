"""Key derivation, the versioned format, legacy compatibility, integrity."""
import io
import os
import shutil

import pytest

from cryptshield import cryptshield as cs
from conftest import DEFAULT_LOG_N, FIXTURES, PASSWORD


def encrypt_bytes(data, password=PASSWORD):
    out = io.BytesIO()
    enc = cs._StreamEncryptor(out, password)
    enc.write(data)
    enc.finish()
    return out.getvalue()


def decrypt_bytes(blob, password=PASSWORD):
    with cs._DecryptingReader(io.BytesIO(blob), password) as reader:
        return reader.read()


# --- round trips ------------------------------------------------------------

def test_text_round_trip_unicode():
    token = cs.encrypt_text('contraseña ✓ — texto', PASSWORD)
    assert isinstance(token, bytes)
    assert cs.decrypt_text(token, PASSWORD) == 'contraseña ✓ — texto'
    assert cs.decrypt_text(token.decode(), PASSWORD, to_str=False) == 'contraseña ✓ — texto'.encode()


@pytest.mark.parametrize('size', [0, 1, 63, 64, 65, 127, 128, 129, 1000])
def test_stream_round_trip_chunk_boundaries(small_chunks, size):
    data = os.urandom(size)
    blob = encrypt_bytes(data)
    assert decrypt_bytes(blob) == data
    # the last chunk is never empty unless the whole plaintext is empty
    expected = cs.HEADER_SIZE + size + cs.TAG_SIZE * max(1, -(-size // 64))
    assert len(blob) == expected


def test_reader_is_seekable(small_chunks):
    data = bytes(range(256)) * 3
    with cs._DecryptingReader(io.BytesIO(encrypt_bytes(data)), PASSWORD) as r:
        r.seek(100)
        assert r.read(50) == data[100:150]
        r.seek(-10, os.SEEK_END)
        assert r.read() == data[-10:]
        r.seek(5)
        assert r.read(1000) == data[5:1005]


def test_default_kdf_cost_is_strong_and_within_bounds():
    assert DEFAULT_LOG_N >= 17
    cs._check_kdf_params(DEFAULT_LOG_N, cs.SCRYPT_R, cs.SCRYPT_P)


# --- randomness and header ----------------------------------------------------

def test_random_salt_and_unique_ciphertext():
    a, b = encrypt_bytes(b'same'), encrypt_bytes(b'same')
    assert a != b
    assert a[:cs.HEADER_SIZE] != b[:cs.HEADER_SIZE]
    salt_a, salt_b = a[cs.HEADER_SIZE - cs.SALT_SIZE:cs.HEADER_SIZE], b[cs.HEADER_SIZE - cs.SALT_SIZE:cs.HEADER_SIZE]
    assert salt_a != salt_b and len(salt_a) == 16


def test_header_is_versioned_and_records_kdf_parameters():
    blob = encrypt_bytes(b'x')
    assert blob[:4] == cs.MAGIC
    log_n, r, p, salt = cs._parse_header(blob[:cs.HEADER_SIZE])
    assert (blob[4], blob[5]) == (cs.FORMAT_VERSION, cs.KDF_SCRYPT)
    assert (log_n, r, p) == (cs.SCRYPT_MIN_LOG_N, cs.SCRYPT_R, cs.SCRYPT_P)


def test_kdf_parameters_come_from_the_header_not_current_defaults(monkeypatch):
    blob = encrypt_bytes(b'data')
    monkeypatch.setattr(cs, 'SCRYPT_LOG_N', 15)  # defaults changed later
    assert decrypt_bytes(blob) == b'data'


def header(version=2, kdf=1, log_n=14, r=8, p=1, magic=b'CSHD', salt=b'\x00' * 16):
    return cs._HEADER_STRUCT.pack(magic, version, kdf, log_n, r, p, salt)


@pytest.mark.parametrize('kwargs', [
    dict(magic=b'XXXX'), dict(version=1), dict(version=3), dict(version=255), dict(kdf=0), dict(kdf=2),
    dict(log_n=0), dict(log_n=13), dict(log_n=21), dict(log_n=255),
    dict(r=0), dict(r=17), dict(r=255), dict(p=0), dict(p=9), dict(p=255),
    dict(log_n=20, r=16),  # 128 * 2**20 * 16 = 2 GiB
    dict(log_n=20, r=8),   # 1 GiB, over the 512 MiB budget
])
def test_untrusted_header_is_rejected_before_any_key_derivation(monkeypatch, kwargs):
    def boom(*a, **k):
        raise AssertionError('scrypt must not run for an out-of-bounds header')
    monkeypatch.setattr(cs, 'Scrypt', boom)
    blob = header(**kwargs) + b'\x00' * 64
    with pytest.raises(cs.CryptshieldError):
        cs._DecryptingReader(io.BytesIO(blob), PASSWORD)


def test_largest_accepted_parameters_are_within_memory_budget():
    cs._check_kdf_params(20, 4, 8)
    cs._check_kdf_params(18, 16, 1)


@pytest.mark.parametrize('blob', [b'', b'CSHD', b'CSHD\x02', header()[:-1], header()])
def test_truncated_or_empty_body_is_rejected(blob):
    with pytest.raises(cs.CryptshieldError):
        cs._DecryptingReader(io.BytesIO(blob), PASSWORD)


# --- authentication ------------------------------------------------------------

@pytest.fixture
def cached_kdf(monkeypatch):
    """Exhaustive tamper loops would spend minutes in scrypt; cache identical derivations."""
    real = cs._derive_key
    cache = {}

    def cached(password, salt, log_n, r, p):
        key = (password, salt, log_n, r, p)
        if key not in cache:
            cache[key] = real(password, salt, log_n, r, p)
        return cache[key]
    monkeypatch.setattr(cs, '_derive_key', cached)


def test_wrong_password():
    blob = encrypt_bytes(b'secret')
    with pytest.raises(cs.CryptshieldError, match='Invalid password'):
        decrypt_bytes(blob, 'not the password')
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt_text(cs.encrypt_text('x', PASSWORD), 'nope')


@pytest.mark.parametrize('empty', ['', None])
def test_encrypt_requires_a_password_and_never_falls_back_to_machine_key(monkeypatch, empty):
    def boom():
        raise AssertionError('machine derived key must not be used to encrypt')
    monkeypatch.setattr(cs, 'get_default_key', boom)
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt_text('data', empty)
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt('whatever', empty)
    # and an empty password cannot open v2 data either
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt_text(cs.encrypt_text('data', PASSWORD), empty)


def test_every_flipped_byte_is_detected(small_chunks, cached_kdf):
    blob = encrypt_bytes(os.urandom(150))
    for i in range(len(blob)):
        tampered = bytearray(blob)
        tampered[i] ^= 0x01
        with pytest.raises(cs.CryptshieldError):
            decrypt_bytes(bytes(tampered))


def test_truncation_at_every_length_is_detected(small_chunks, cached_kdf):
    blob = encrypt_bytes(os.urandom(200))
    full = 64 + cs.TAG_SIZE
    for length in range(len(blob)):
        with pytest.raises(cs.CryptshieldError):
            decrypt_bytes(blob[:length])
    # truncation exactly at a chunk boundary is the classic STREAM attack
    boundary = cs.HEADER_SIZE + 2 * full
    with pytest.raises(cs.CryptshieldError):
        decrypt_bytes(blob[:boundary])


def test_appended_data_and_reordered_chunks_are_detected(small_chunks):
    blob = encrypt_bytes(os.urandom(200))
    with pytest.raises(cs.CryptshieldError):
        decrypt_bytes(blob + b'extra')
    with pytest.raises(cs.CryptshieldError):
        decrypt_bytes(blob + blob[cs.HEADER_SIZE:cs.HEADER_SIZE + 64 + cs.TAG_SIZE])
    full = 64 + cs.TAG_SIZE
    body = [blob[cs.HEADER_SIZE + i * full: cs.HEADER_SIZE + (i + 1) * full] for i in range(4)]
    swapped = blob[:cs.HEADER_SIZE] + body[1] + body[0] + body[2] + body[3]
    with pytest.raises(cs.CryptshieldError):
        decrypt_bytes(swapped)


def test_corrupted_middle_chunk_fails_streaming_read(small_chunks):
    blob = bytearray(encrypt_bytes(os.urandom(300)))
    blob[cs.HEADER_SIZE + 80 + 5] ^= 1  # second chunk
    reader = cs._DecryptingReader(io.BytesIO(bytes(blob)), PASSWORD)  # last chunk still fine
    with pytest.raises(cs.CryptshieldError):
        reader.read()


@pytest.mark.parametrize('token', ['', 'not base64 !!!', 'aGVsbG8=', 'gAAAAAnotatoken'])
def test_garbage_text_tokens_are_rejected(token):
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt_text(token, PASSWORD)


# --- legacy compatibility -----------------------------------------------------------

LEGACY = 'legacy-pass'


def test_legacy_text_token():
    token = open(os.path.join(FIXTURES, 'legacy_text.token')).read()
    assert cs.decrypt_text(token, LEGACY) == 'texto heredado'
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt_text(token, 'wrong')


def test_legacy_file_fixture_decrypts_and_is_recoverable(work):
    shutil.copy(os.path.join(FIXTURES, 'legacy_file.txt.encrypted'), 'legacy_file.txt.encrypted')
    assert cs.decrypt('legacy_file.txt.encrypted', LEGACY, delete=False) == ['legacy_file.txt']
    assert open('legacy_file.txt', 'rb').read() == b'legacy secret\n'
    assert os.path.exists('legacy_file.txt.encrypted')


def test_legacy_wrong_password_on_file_preserves_input(work):
    shutil.copy(os.path.join(FIXTURES, 'legacy_file.txt.encrypted'), 'f.txt.encrypted')
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt('f.txt.encrypted', 'wrong')  # delete=True by default
    assert os.listdir('.') == ['f.txt.encrypted']


def test_legacy_directory_archive_fixture(work):
    shutil.copy(os.path.join(FIXTURES, 'legacy_dir.zipencrypted'), 'legacy_dir.zipencrypted')
    cs.decrypt('legacy_dir.zipencrypted', LEGACY)
    assert open('legacydir/a.txt').read() == 'alpha\n'
    assert open('legacydir/sub/b.txt').read() == 'beta\n'
    assert sorted(os.listdir('.')) == ['legacydir']


def test_legacy_default_machine_key_data_remains_recoverable():
    token = cs.Fernet(cs.get_fernet_key(cs.get_default_key())).encrypt(b'old default-key data')
    assert cs.decrypt_text(token, None) == 'old default-key data'
    assert cs.decrypt_text(token, '') == 'old default-key data'


def test_legacy_key_derivation_is_unchanged():
    assert cs.get_fernet_key('abc') == b'OTAwMTUwOTgzY2QyNGZiMGQ2OTYzZjdkMjhlMTdmNzI='
