"""
CryptShield: password-based encryption, verified file/directory encryption and
best-effort secure deletion.

Encrypted data formats
----------------------
* **Version 2 (written by this version)**: a 25-byte header (magic ``CSHD``,
  format version, KDF id, scrypt ``log2(N)``/``r``/``p`` and a 16-byte random
  salt) followed by a STREAM-style sequence of ChaCha20-Poly1305 chunks
  (64 KiB of plaintext each). The chunk nonce is an 11-byte big-endian counter
  plus a "last chunk" flag byte and the header is authenticated as associated
  data of every chunk, so reordering, truncation and header tampering are
  detected. This is the construction used by age/Tink; it is *not* a custom
  protocol and keeps memory use constant for arbitrarily large files.
* **Legacy (read-only)**: a Fernet token whose key was the MD5 of the password.
  It is still decrypted so older data stays recoverable, but is never written.

Secure deletion is best effort only: see :func:`secure_delete`.
"""
import argparse
import base64
import binascii
import ctypes
import errno
import fnmatch
import getpass
import glob
import hashlib
import io
import logging
import os
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import zipfile
from dataclasses import dataclass
from typing import List, Optional, Tuple

from cryptography.exceptions import InvalidTag
from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives.ciphers.aead import ChaCha20Poly1305
from cryptography.hazmat.primitives.kdf.scrypt import Scrypt

try:
    from .metadata_cleaner import clean_metadata, MetadataCleaner
except ImportError:
    # For direct script execution
    from metadata_cleaner import clean_metadata, MetadataCleaner

sys.path.append(os.path.abspath(os.path.join(os.path.dirname(__file__), 'src')))


ENCRYPTED = 'encrypted'
ZIPENCRYPTED = 'zipencrypted'

# --- Format v2 -------------------------------------------------------------
MAGIC = b'CSHD'
FORMAT_VERSION = 2
KDF_SCRYPT = 1
SALT_SIZE = 16
KEY_SIZE = 32
TAG_SIZE = 16
CHUNK_SIZE = 64 * 1024
_HEADER_STRUCT = struct.Struct('>4sBBBBB16s')
HEADER_SIZE = _HEADER_STRUCT.size  # 25

# Defaults used when encrypting (128 MiB of memory, a few hundred ms).
SCRYPT_LOG_N = 17
SCRYPT_R = 8
SCRYPT_P = 1

# Bounds enforced both when writing and when reading (untrusted) headers.
SCRYPT_MIN_LOG_N = 14
SCRYPT_MAX_LOG_N = 20
SCRYPT_MAX_R = 16
SCRYPT_MAX_P = 8
SCRYPT_MAX_MEMORY = 512 * 1024 * 1024  # 128 * N * r bytes

MAX_ARCHIVE_ENTRIES = 1_000_000

# Process exit statuses of the command line interface.
EXIT_OK = 0
EXIT_ERROR = 1
EXIT_CLEANUP_FAILED = 3  # output is complete and safe, deleting the source failed


class CryptshieldError(Exception):
    pass


class DeletionError(CryptshieldError):
    """
    Raised when (some of) the requested deletions failed.

    For encrypt/decrypt operations ``output`` is the path of the recoverable
    result, which is complete, verified and has NOT been touched.
    """

    def __init__(self, message, failures=None, deleted=None, output=None):
        super().__init__(message)
        self.failures = list(failures or [])
        self.deleted = list(deleted or [])
        self.output = output


def get_logger(
    name='cryptshield',
    level=logging.INFO,
    filename=None,
    formatter='%(levelname)s - %(message)s',
):
    logger = logging.getLogger(name)
    logger.setLevel(level)

    # Create console handler and set level to INFO
    console_handler = logging.StreamHandler()
    console_handler.setLevel(level)
    console_formatter = logging.Formatter('%(message)s')
    console_handler.setFormatter(console_formatter)
    logger.addHandler(console_handler)

    if filename:
        # Create file handler and set level to INFO
        file_info_handler = logging.FileHandler(filename, mode='w')
        file_info_handler.setLevel(logging.INFO)
        file_formatter = logging.Formatter(formatter)
        file_info_handler.setFormatter(file_formatter)
        logger.addHandler(file_info_handler)

    return logger


logger = get_logger()


# ===========================================================================
# Key derivation and the v2 streaming format
# ===========================================================================

def _check_kdf_params(log_n: int, r: int, p: int):
    if not (SCRYPT_MIN_LOG_N <= log_n <= SCRYPT_MAX_LOG_N):
        raise CryptshieldError(f'Unsupported KDF cost parameter (log2 N = {log_n}).')
    if not (1 <= r <= SCRYPT_MAX_R) or not (1 <= p <= SCRYPT_MAX_P):
        raise CryptshieldError(f'Unsupported KDF parameters (r = {r}, p = {p}).')
    if 128 * (1 << log_n) * r > SCRYPT_MAX_MEMORY:
        raise CryptshieldError('KDF parameters require too much memory.')


def _password_bytes(password) -> bytes:
    if isinstance(password, bytes):
        data = password
    elif isinstance(password, str):
        try:
            data = password.encode('utf-8')
        except UnicodeEncodeError:
            raise CryptshieldError('The password is not valid UTF-8 text.')
    else:
        raise CryptshieldError('The password must be text.')
    if not data:
        raise CryptshieldError('A non-empty password is required.')
    return data


def _derive_key(password, salt: bytes, log_n: int, r: int, p: int) -> bytes:
    _check_kdf_params(log_n, r, p)
    kdf = Scrypt(salt=salt, length=KEY_SIZE, n=1 << log_n, r=r, p=p)
    return kdf.derive(_password_bytes(password))


def _pack_header(log_n: int, r: int, p: int, salt: bytes) -> bytes:
    return _HEADER_STRUCT.pack(MAGIC, FORMAT_VERSION, KDF_SCRYPT, log_n, r, p, salt)


def _parse_header(data: bytes) -> Tuple[int, int, int, bytes]:
    """Validate an untrusted header and return ``(log_n, r, p, salt)``."""
    if len(data) != HEADER_SIZE:
        raise CryptshieldError('Truncated or corrupted encrypted data (incomplete header).')
    magic, version, kdf, log_n, r, p, salt = _HEADER_STRUCT.unpack(data)
    if magic != MAGIC:
        raise CryptshieldError('Unrecognized encrypted data format.')
    if version != FORMAT_VERSION:
        raise CryptshieldError(
            f'Unsupported encryption format version {version}; '
            'a newer version of CryptShield is required.'
        )
    if kdf != KDF_SCRYPT:
        raise CryptshieldError(f'Unsupported key derivation function id {kdf}.')
    _check_kdf_params(log_n, r, p)
    return log_n, r, p, salt


def _nonce(counter: int, final: bool) -> bytes:
    return counter.to_bytes(11, 'big') + (b'\x01' if final else b'\x00')


_AUTH_FAILED = 'Invalid password, or the encrypted data is corrupted or truncated.'


class _StreamEncryptor:
    """File-like writer that encrypts everything written to it into ``out``."""

    def __init__(self, out, password):
        log_n, r, p = SCRYPT_LOG_N, SCRYPT_R, SCRYPT_P
        _check_kdf_params(log_n, r, p)
        self._header = _pack_header(log_n, r, p, os.urandom(SALT_SIZE))
        _, _, _, salt = _parse_header(self._header)
        # The salt is random per file, so this key is unique per file and the
        # (key, nonce) pair can never repeat.
        self._aead = ChaCha20Poly1305(_derive_key(password, salt, log_n, r, p))
        self._out = out
        self._buffer = bytearray()
        self._counter = 0
        self._finished = False
        out.write(self._header)

    def _emit(self, plaintext: bytes, final: bool):
        self._out.write(
            self._aead.encrypt(_nonce(self._counter, final), plaintext, self._header)
        )
        self._counter += 1

    def write(self, data) -> int:
        if self._finished:
            raise ValueError('write to a finished encryptor')
        self._buffer.extend(data)
        # Keep strictly more than one chunk buffered so the last chunk is
        # never empty (unless the whole plaintext is empty).
        while len(self._buffer) > CHUNK_SIZE:
            self._emit(bytes(self._buffer[:CHUNK_SIZE]), final=False)
            del self._buffer[:CHUNK_SIZE]
        return len(data)

    def flush(self):
        pass

    def finish(self):
        if not self._finished:
            self._emit(bytes(self._buffer), final=True)
            self._buffer.clear()
            self._finished = True


class _DecryptingReader(io.RawIOBase):
    """
    Seekable, read-only view of the plaintext of a v2 stream.

    The last chunk is authenticated when the reader is opened, which detects
    wrong passwords and truncation immediately; every other chunk is
    authenticated when it is read.
    """

    def __init__(self, fileobj, password):
        super().__init__()
        self._f = fileobj
        header = fileobj.read(HEADER_SIZE)
        log_n, r, p, salt = _parse_header(header)
        self._header = header
        size = fileobj.seek(0, os.SEEK_END)
        body = size - HEADER_SIZE
        full = CHUNK_SIZE + TAG_SIZE
        if body < TAG_SIZE:
            raise CryptshieldError('Truncated or corrupted encrypted data.')
        self._chunks = -(-body // full)
        last = body - (self._chunks - 1) * full
        if last < TAG_SIZE or (self._chunks > 1 and last == TAG_SIZE):
            raise CryptshieldError('Truncated or corrupted encrypted data.')
        self._size = (self._chunks - 1) * CHUNK_SIZE + (last - TAG_SIZE)
        self._aead = ChaCha20Poly1305(_derive_key(password, salt, log_n, r, p))
        self._pos = 0
        self._cache_index = -1
        self._cache = b''
        self._load(self._chunks - 1)

    def _load(self, index: int) -> bytes:
        if index != self._cache_index:
            full = CHUNK_SIZE + TAG_SIZE
            self._f.seek(HEADER_SIZE + index * full)
            data = self._f.read(full)
            try:
                plain = self._aead.decrypt(
                    _nonce(index, index == self._chunks - 1), data, self._header
                )
            except InvalidTag:
                raise CryptshieldError(_AUTH_FAILED)
            self._cache_index, self._cache = index, plain
        return self._cache

    def readable(self):
        return True

    def seekable(self):
        return True

    def tell(self):
        return self._pos

    def seek(self, offset, whence=os.SEEK_SET):
        if whence == os.SEEK_SET:
            pos = offset
        elif whence == os.SEEK_CUR:
            pos = self._pos + offset
        elif whence == os.SEEK_END:
            pos = self._size + offset
        else:
            raise ValueError('invalid whence')
        if pos < 0:
            raise ValueError('negative seek position')
        self._pos = pos
        return pos

    def readinto(self, buffer):
        view = memoryview(buffer).cast('B')
        done = 0
        while done < len(view) and self._pos < self._size:
            index, offset = divmod(self._pos, CHUNK_SIZE)
            chunk = self._load(index)
            piece = chunk[offset:offset + len(view) - done]
            view[done:done + len(piece)] = piece
            done += len(piece)
            self._pos += len(piece)
        return done

    def close(self):
        if not self.closed:
            self._f.close()
        super().close()


def get_default_key() -> str:
    """
    LEGACY ONLY. Machine/user derived key that old versions used when no key
    was given. It is predictable and is never used to encrypt anymore; it is
    only used to recover data that was encrypted that way.
    """
    try:
        with open('/etc/machine-id', 'r') as f:
            machine_id = f.read().strip()
    except OSError:
        machine_id = ''
    combined = f"{machine_id}-{os.getuid()}"
    return hashlib.sha256(combined.encode()).hexdigest()


def get_fernet_key(key: str) -> bytes:
    """
    LEGACY ONLY. Derives the Fernet key old versions used (MD5 of the key).
    It is weak and kept exclusively to decrypt previously encrypted data.
    """
    hlib = hashlib.md5()
    hlib.update(key.encode())
    return base64.urlsafe_b64encode(hlib.hexdigest().encode())


def _legacy_decrypt(token: bytes, key: Optional[str]) -> bytes:
    if not key:
        key = get_default_key()
    try:
        return Fernet(get_fernet_key(key)).decrypt(token)
    except (InvalidToken, ValueError, binascii.Error):
        raise CryptshieldError(
            'Invalid password, or the data is not a valid CryptShield file.'
        )


def _open_plain(fileobj, password):
    """Open encrypted data (v2 or legacy) and return a seekable plaintext stream."""
    head = fileobj.read(len(MAGIC))
    fileobj.seek(0)
    try:
        if head == MAGIC:
            return _DecryptingReader(fileobj, password)
        return io.BytesIO(_legacy_decrypt(fileobj.read(), password))
    except BaseException:
        fileobj.close()
        raise


def encrypt_text(text: str | bytes, key: str = None) -> bytes:
    """
    Encrypts a text or bytes using a password.

    Returns the format v2 binary stream, URL-safe base64 encoded so it can be
    pasted as text. A password is mandatory: nothing is ever encrypted with a
    predictable machine-derived key.

    Example:
        ```
        encrypted = encrypt_text('This is a confidential message.', 'secret_key')
        ```
    """
    if not key:
        raise CryptshieldError('A non-empty password is required to encrypt.')
    data = text if isinstance(text, bytes) else text.encode()
    buffer = io.BytesIO()
    encryptor = _StreamEncryptor(buffer, key)
    encryptor.write(data)
    encryptor.finish()
    return base64.urlsafe_b64encode(buffer.getvalue())


def decrypt_text(encrypted_text: str | bytes, key: str, to_str: bool = True) -> str | bytes:
    """
    Decrypts text produced by :func:`encrypt_text` (or by older versions).

    Raises CryptshieldError if the password is wrong or the data was modified.
    """
    token = encrypted_text.encode() if isinstance(encrypted_text, str) else bytes(encrypted_text)
    token = token.strip()

    if token.startswith(b'gAAAA'):
        decrypted_bytes = _legacy_decrypt(token, key)
    else:
        try:
            raw = base64.urlsafe_b64decode(token)
        except (binascii.Error, ValueError):
            raise CryptshieldError('Unrecognized encrypted text format.')
        if not raw.startswith(MAGIC):
            raise CryptshieldError('Unrecognized encrypted text format.')
        with _DecryptingReader(io.BytesIO(raw), key) as reader:
            decrypted_bytes = reader.read()

    if to_str:
        return decrypted_bytes.decode('utf-8', errors='ignore')

    return decrypted_bytes


# ===========================================================================
# Filesystem helpers: stat signatures, snapshots, atomic publication
# ===========================================================================

def _sig(st: os.stat_result) -> tuple:
    """Everything that changes when a file or directory is modified."""
    return (st.st_mode, st.st_ino, st.st_dev, st.st_size,
            st.st_mtime_ns, st.st_ctime_ns, st.st_nlink)


def _lstat_regular(path: str) -> os.stat_result:
    try:
        st = os.lstat(path)
    except OSError as e:
        raise CryptshieldError(f'Cannot access "{path}": {e.strerror}.')
    if stat.S_ISLNK(st.st_mode):
        raise CryptshieldError(
            f'"{path}" is a symbolic link; refusing to process it. '
            'Use the path of the real file.'
        )
    if not stat.S_ISREG(st.st_mode):
        raise CryptshieldError(f'"{path}" is not a regular file.')
    return st


def _open_regular(path: str):
    """Open a regular file for reading, never following a symbolic link."""
    flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK
    try:
        fd = os.open(path, flags)
    except OSError as e:
        raise CryptshieldError(f'Cannot open "{path}": {e.strerror}.')
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise CryptshieldError(f'"{path}" is not a regular file.')
        return os.fdopen(fd, 'rb'), st
    except BaseException:
        os.close(fd)
        raise


def _refuse_link_ancestors(path: str):
    """
    Refuse a path that passes through a symbolic link before its last component.

    Only the components written in ``path`` are examined, each with ``lstat`` so
    that nothing is followed or resolved: ``a/b/c`` checks ``a`` and ``a/b``
    (``/a`` and ``/a/b`` for an absolute path); the directories that lead to the
    current directory are not part of the path and are not checked. The last
    component may be a link: ``delete`` removes the link itself. A component
    that does not exist ends the check (the caller reports the missing path);
    any other error is refused rather than guessed. This is a check made before
    the operation, not a guarantee against a link being swapped in afterwards.
    """
    parts = path.split(os.sep)
    for index, part in enumerate(parts[:-1]):
        if part in ('', '.'):
            continue
        candidate = os.sep.join(parts[:index + 1])
        try:
            mode = os.lstat(candidate).st_mode
        except (FileNotFoundError, NotADirectoryError):
            return
        except OSError as e:
            raise CryptshieldError(f'Cannot examine "{candidate}" in "{path}": {e.strerror}.')
        if stat.S_ISLNK(mode):
            raise CryptshieldError(
                f'"{path}" passes through the symbolic link "{candidate}"; refusing to follow it. '
                'Use the real path.'
            )


def _literal(path) -> str:
    """
    Validate a path given by the user and return it without trailing separators.

    Trailing separators are dropped so that ``link/`` is the symbolic link itself
    and never the directory it points to (lstat would otherwise follow it).
    Refused before anything is traversed or modified: empty paths, paths whose
    last component is ``.`` or ``..`` (they name a directory indirectly, e.g.
    ``/.`` or ``dir/..``) and the filesystem root, including any other directory
    entry that is the root itself (a bind mount, for instance). A symbolic link
    to the root is fine: it is only ever removed or refused, never followed.
    A symbolic link in any directory component *before* the last one is refused
    too (see :func:`_refuse_link_ancestors`), so ``outlink/secret.txt`` cannot
    reach a file outside the tree through ``outlink``.
    """
    path = str(path)
    if not path:
        raise CryptshieldError('An empty path is not allowed.')
    if '\0' in path:
        raise CryptshieldError('A path cannot contain a NUL character.')
    path = path.rstrip(os.sep)
    if not path:
        raise CryptshieldError('Refusing to operate on the filesystem root.')
    if os.path.basename(path) in ('.', '..'):
        raise CryptshieldError(
            f'"{path}" ends in "." or ".."; refusing to guess what it means. '
            'Use the real name of the file or directory.'
        )
    _refuse_link_ancestors(path)
    try:
        st, root = os.lstat(path), os.lstat(os.sep)
    except OSError:
        return path  # missing or unreadable: the caller reports it, nothing is touched here
    if not stat.S_ISLNK(st.st_mode) and (st.st_dev, st.st_ino) == (root.st_dev, root.st_ino):
        raise CryptshieldError('Refusing to operate on the filesystem root.')
    return path


def _ensure_absent(dest: str):
    if os.path.lexists(dest):
        raise CryptshieldError(f'"{dest}" already exists; refusing to overwrite it.')


def _default_file_mode() -> int:
    mask = os.umask(0)
    os.umask(mask)
    return 0o666 & ~mask


def _fsync_file(fileobj):
    fileobj.flush()
    os.fsync(fileobj.fileno())


def _fsync_dir(path: str):
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


class _NoReplaceUnsupported(Exception):
    pass


def _renameat2_noreplace(src: str, dst: str):
    try:
        libc = ctypes.CDLL(None, use_errno=True)
        func = libc.renameat2
    except (OSError, AttributeError):
        raise _NoReplaceUnsupported()
    at_fdcwd = -100
    rename_noreplace = 1
    ctypes.set_errno(0)
    if func(at_fdcwd, os.fsencode(src), at_fdcwd, os.fsencode(dst), rename_noreplace) == 0:
        return
    err = ctypes.get_errno()
    if err == errno.EEXIST:
        raise FileExistsError(err, os.strerror(err), dst)
    if err in (errno.ENOSYS, errno.EINVAL, errno.ENOTSUP, errno.EOPNOTSUPP):
        raise _NoReplaceUnsupported()
    raise OSError(err, os.strerror(err), dst)


def _publish(src: str, dst: str):
    """
    Move ``src`` to ``dst`` atomically and WITHOUT ever replacing ``dst``.

    Raises CryptshieldError if ``dst`` exists, including when it was created
    after any earlier check (publication race).
    """
    try:
        _publish_noreplace(src, dst)
    except FileExistsError:
        raise CryptshieldError(f'"{dst}" already exists; refusing to overwrite it.')


def _publish_noreplace(src: str, dst: str):
    try:
        return _renameat2_noreplace(src, dst)
    except _NoReplaceUnsupported:
        pass

    if os.path.isdir(src) and not os.path.islink(src):
        os.mkdir(dst)  # exclusive reservation; fails if dst exists
        try:
            os.rename(src, dst)  # only replaces our own empty directory
        except BaseException:
            os.rmdir(dst)
            raise
        return

    try:
        os.link(src, dst)  # fails with FileExistsError if dst exists
    except FileExistsError:
        raise
    except OSError:
        # Hard links unsupported on this filesystem: reserve then replace.
        fd = os.open(dst, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        os.close(fd)
        try:
            os.replace(src, dst)
        except BaseException:
            os.unlink(dst)
            raise
        return
    os.unlink(src)


class _TempOutput:
    """
    Private temporary file created next to ``dest``. It is removed unless
    published, so a failure never leaves partial output behind.
    """

    def __init__(self, dest: str):
        self.dest = dest
        self.directory = os.path.dirname(os.path.abspath(dest))
        self.path = None
        self.file = None
        self.published = False

    def __enter__(self):
        fd, self.path = tempfile.mkstemp(prefix='.cryptshield-', suffix='.tmp', dir=self.directory)
        self.file = os.fdopen(fd, 'wb')
        return self

    def sync(self):
        """
        Flush the content to persistent storage. The file stays private (0600, as
        created by mkstemp) and open: it may hold plaintext, so it only receives
        its final mode once it is published (see ``publish``).
        """
        _fsync_file(self.file)

    def publish(self):
        _publish(self.path, self.dest)
        self.published = True
        try:
            # Through the descriptor, so it is always the published file that changes,
            # whatever happens to the name meanwhile. Until now it was 0600.
            os.fchmod(self.file.fileno(), _default_file_mode())
        except OSError as e:
            raise CryptshieldError(
                f'"{self.dest}" was published but its permissions could not be set '
                f'({e.strerror}); it keeps the private mode 0600 and the original was NOT deleted.'
            )
        finally:
            self.file.close()
        try:
            _fsync_dir(self.directory)
        except OSError as e:
            raise CryptshieldError(
                f'"{self.dest}" was published but the directory could not be '
                f'synchronized ({e.strerror}); the original was NOT deleted.'
            )

    def __exit__(self, *exc):
        try:
            if self.file and not self.file.closed:
                self.file.close()
        finally:
            if not self.published and self.path:
                try:
                    os.unlink(self.path)
                except OSError:
                    pass
        return False


@dataclass(frozen=True)
class _Entry:
    rel: str  # '' for the root directory, otherwise '/'-separated path
    is_dir: bool
    sig: tuple


def _snapshot_tree(root: str) -> List[_Entry]:
    """
    Record every entry below ``root`` (pre-order, sorted). Fails on anything
    that cannot be archived and deleted faithfully: symbolic links and special
    files.
    """
    entries: List[_Entry] = []

    def visit(path: str, rel: str):
        try:
            st = os.lstat(path)
        except OSError as e:
            raise CryptshieldError(f'Cannot access "{path}": {e.strerror}.')
        if stat.S_ISLNK(st.st_mode):
            raise CryptshieldError(
                f'"{path}" is a symbolic link; directories containing symbolic '
                'links are not supported.'
            )
        if stat.S_ISDIR(st.st_mode):
            entries.append(_Entry(rel, True, _sig(st)))
            try:
                names = sorted(os.listdir(path))
            except OSError as e:
                raise CryptshieldError(f'Cannot read directory "{path}": {e.strerror}.')
            for name in names:
                visit(os.path.join(path, name), f'{rel}/{name}' if rel else name)
        elif stat.S_ISREG(st.st_mode):
            entries.append(_Entry(rel, False, _sig(st)))
        else:
            raise CryptshieldError(f'"{path}" is a special file (not a regular file or directory).')

    visit(root, '')
    return entries


# ===========================================================================
# Secure deletion
# ===========================================================================

def _shred_file(path: str):
    """Overwrite (best effort) and remove a single regular file. Raises on failure."""
    st = os.lstat(path)
    if stat.S_ISLNK(st.st_mode):
        os.unlink(path)  # never follow: only the link itself is removed
        return
    if not stat.S_ISREG(st.st_mode):
        raise CryptshieldError(f'"{path}" is not a regular file or directory; refusing to delete it.')
    if st.st_nlink > 1:
        raise CryptshieldError(
            f'"{path}" has {st.st_nlink} hard links; overwriting it would destroy '
            'the data of the other links, so it was not deleted.'
        )
    try:
        result = subprocess.run(
            ['shred', '-f', '-u', '-n', '3', '-z', '--', path],
            capture_output=True, text=True,
        )
    except OSError as e:
        raise CryptshieldError(f'Could not run shred: {e.strerror}.')
    if result.returncode != 0:
        detail = result.stderr.strip() or f'exit status {result.returncode}'
        raise CryptshieldError(f'shred failed on "{path}": {detail}')
    if os.path.lexists(path):
        raise CryptshieldError(f'"{path}" still exists after shred.')


def _scandir_children(directory: str):
    try:
        with os.scandir(directory or '.') as it:
            return sorted(it, key=lambda entry: entry.name)
    except OSError as e:
        raise CryptshieldError(f'Cannot list "{directory or "."}" while expanding a pattern: {e.strerror}.')


def _is_real_dir(entry_or_path) -> bool:
    """True for a directory that is not a symbolic link (never follows links)."""
    try:
        if isinstance(entry_or_path, os.DirEntry):
            return entry_or_path.is_dir(follow_symlinks=False)
        return stat.S_ISDIR(os.lstat(entry_or_path).st_mode)
    except OSError:
        return False


def _glob_pattern(pattern: str) -> List[str]:
    """
    Expand ONE wildcard pattern without ever descending into a symbolic link.

    Directories are read one level at a time with ``os.scandir`` and only real
    directories are entered, so ``**`` cannot leave the tree, loop through a
    link to an ancestor or enumerate a linked filesystem. Symbolic links are
    still returned as matches (``delete`` removes the link itself), and
    wildcards keep the usual rules: ``*``, ``?`` and ``[...]`` match inside one
    path component, ``**`` as a whole component matches any number of
    directories, and names starting with ``.`` only match a pattern component
    that also starts with ``.``. A symbolic link among the literal leading
    components of the pattern (those before the first wildcard) is refused
    rather than silently followed.
    """
    if '\0' in pattern:
        raise CryptshieldError('A path cannot contain a NUL character.')
    must_be_dir = pattern.endswith(os.sep)
    parts = [part for part in pattern.split(os.sep) if part]
    base = os.sep if pattern.startswith(os.sep) else ''
    if not parts:
        return []
    results: List[str] = []

    def join(directory: str, name: str) -> str:
        return os.path.join(directory, name) if directory else name

    def accept(path: str, last: bool) -> bool:
        return not (last and must_be_dir) or _is_real_dir(path)

    def emit(path: str):
        results.append(path + os.sep if must_be_dir else path)

    def everything_below(directory: str):
        for entry in _scandir_children(directory):
            if entry.name.startswith('.'):
                continue
            path = join(directory, entry.name)
            if accept(path, True):
                emit(path)
            if _is_real_dir(entry):
                everything_below(path)

    def descend(directory: str, index: int, wild: bool):
        part, last = parts[index], index == len(parts) - 1
        if part == '**':
            if last:
                # same as glob: the directory itself, then everything below it
                if directory and accept(directory, True):
                    results.append(directory + os.sep)
                everything_below(directory)
                return
            descend(directory, index + 1, True)  # "**" matching no directory
            for entry in _scandir_children(directory):
                if not entry.name.startswith('.') and _is_real_dir(entry):
                    descend(join(directory, entry.name), index, True)
            return

        if not glob.has_magic(part):
            path = join(directory, part)
            if last:
                if os.path.lexists(path) and accept(path, True):
                    emit(path)
            elif os.path.islink(path):
                if not wild:
                    raise CryptshieldError(
                        f'The pattern "{pattern}" passes through the symbolic link "{path}"; '
                        'refusing to follow it. Use the real path.'
                    )
            elif _is_real_dir(path):
                descend(path, index + 1, wild)
            return

        for entry in _scandir_children(directory):
            name = entry.name
            if name.startswith('.') and not part.startswith('.'):
                continue
            if not fnmatch.fnmatchcase(name, part):
                continue
            path = join(directory, name)
            if last:
                if accept(path, True):
                    emit(path)
            elif _is_real_dir(entry):
                descend(path, index + 1, True)

    descend(base, 0, False)
    return sorted(results)


def expand_glob(patterns) -> List[str]:
    """
    Expand explicit wildcard patterns (only used when requested).

    Unlike :func:`glob.glob` this never follows symbolic links below the
    literal prefix of a pattern (see :func:`_glob_pattern`), so a link to a
    directory elsewhere can never bring outside files into the result. Every
    pattern is expanded completely, before anything is deleted, and a pattern
    without matches, or one whose directories cannot be read, is an error.
    """
    matches: List[str] = []
    for pattern in patterns:
        found = _glob_pattern(os.path.expanduser(str(pattern)))
        if not found:
            raise CryptshieldError(f'No path matches "{pattern}".')
        matches.extend(found)
    return matches


def secure_delete(*paths, glob_patterns: bool = False) -> List[str]:
    """
    Best-effort secure deletion of files and directories.

    Paths are taken LITERALLY (a file called ``a*[1].txt`` is just that file);
    pass ``glob_patterns=True`` (CLI: ``--glob``) to expand wildcards instead.
    Symbolic links are removed, never followed. Files with several hard links
    and special files are refused. Every path is attempted; if any deletion
    fails a :class:`DeletionError` is raised afterwards, listing what was and
    was not deleted.

    LIMITATIONS: overwriting with ``shred`` is NOT guaranteed to make data
    unrecoverable on SSDs/flash (wear levelling), copy-on-write or
    log-structured filesystems (btrfs, ZFS, APFS), journaling filesystems in
    data-journal mode, snapshots, RAID, network/cloud storage or backups.
    For such storage rely on full-disk encryption and treat deletion as
    unlinking plus a best-effort overwrite.
    """
    targets = [_literal(p) for p in (expand_glob(paths) if glob_patterns else paths)]
    total = count_files_and_dirs(targets)
    deleted: List[str] = []
    failures: List[Tuple[str, str]] = []

    def fail(path, error):
        text = error.strerror if isinstance(error, OSError) and error.strerror else str(error)
        logger.error(f"Error deleting '{path}': {text}")
        failures.append((path, text))

    def leaf(path):
        logger.info(f"({len(deleted) + 1}/{total}) Deleting '{path}'...")
        try:
            _shred_file(path)
            deleted.append(path)
        except (OSError, CryptshieldError) as e:
            fail(path, e)

    def remove_dir(path):
        logger.info(f"({len(deleted) + 1}/{total}) Deleting '{path}'...")
        try:
            os.rmdir(path)
            deleted.append(path)
        except OSError as e:
            fail(path, e)

    for path in targets:
        try:
            st = os.lstat(path)
        except OSError:
            fail(path, CryptshieldError('path does not exist'))
            continue

        if stat.S_ISDIR(st.st_mode):
            for root, dirs, files in os.walk(path, topdown=False, onerror=lambda e: fail(e.filename, e)):
                for name in files:
                    leaf(os.path.join(root, name))
                for name in dirs:
                    dir_path = os.path.join(root, name)
                    if os.path.islink(dir_path):
                        leaf(dir_path)
                    else:
                        remove_dir(dir_path)
            remove_dir(path)
        else:
            leaf(path)

    if failures:
        raise DeletionError(
            f'{len(failures)} deletion(s) failed ({len(deleted)} deleted): '
            + '; '.join(f'{p}: {m}' for p, m in failures),
            failures=failures, deleted=deleted,
        )
    logger.info(f"Deleted {len(deleted)} files and directories.")
    return deleted


def _delete_after(path: str, sig: tuple, output: str, entries: Optional[List[_Entry]] = None):
    """
    Delete the source of an operation whose output is already published and
    synchronized. Any problem raises DeletionError carrying ``output``; the
    output is never touched.
    """
    def refuse(reason):
        raise DeletionError(
            f'Output "{output}" is complete and verified, but the original '
            f'"{path}" was NOT deleted: {reason}',
            output=output,
        )

    try:
        if entries is None:
            try:
                current = _sig(os.lstat(path))
            except OSError as e:
                refuse(f'it could not be re-checked ({e.strerror})')
            if current != sig:
                refuse('it was modified after it was encrypted/verified')
            if stat.S_ISREG(sig[0]) and sig[6] > 1:
                refuse(f'it has {sig[6]} hard links')
            secure_delete(path)
            return

        # Directory: it must still match the verified snapshot exactly.
        try:
            current_entries = _snapshot_tree(path)
        except CryptshieldError as e:
            refuse(f'it changed during processing ({e})')
        if current_entries != entries:
            refuse('its contents changed during processing (files added, removed or modified)')
        if any(not e.is_dir and e.sig[6] > 1 for e in entries):
            refuse('it contains files with several hard links')
        _delete_listed(path, entries)
    except DeletionError as e:
        if e.output is None:
            raise DeletionError(
                f'Output "{output}" is complete and verified, but deleting the '
                f'original failed: {e}',
                failures=e.failures, deleted=e.deleted, output=output,
            )
        raise


def _delete_listed(root: str, entries: List[_Entry]):
    """Delete exactly the verified entries; never anything else."""
    failures: List[Tuple[str, str]] = []
    deleted: List[str] = []
    total = len(entries)
    for entry in entries:
        if entry.is_dir:
            continue
        path = os.path.join(root, *entry.rel.split('/'))
        logger.info(f"({len(deleted) + 1}/{total}) Deleting '{path}'...")
        try:
            _shred_file(path)
            deleted.append(path)
        except (OSError, CryptshieldError) as e:
            text = e.strerror if isinstance(e, OSError) and e.strerror else str(e)
            logger.error(f"Error deleting '{path}': {text}")
            failures.append((path, text))
    for entry in reversed(entries):
        if not entry.is_dir:
            continue
        path = os.path.join(root, *entry.rel.split('/')) if entry.rel else root
        logger.info(f"({len(deleted) + 1}/{total}) Deleting '{path}'...")
        try:
            os.rmdir(path)  # fails if anything unlisted is still inside
            deleted.append(path)
        except OSError as e:
            logger.error(f"Error deleting '{path}': {e.strerror}")
            failures.append((path, e.strerror or str(e)))
    if failures:
        raise DeletionError(
            f'{len(failures)} deletion(s) failed ({len(deleted)} deleted): '
            + '; '.join(f'{p}: {m}' for p, m in failures),
            failures=failures, deleted=deleted,
        )
    logger.info(f"Deleted {len(deleted)} files and directories.")


# ===========================================================================
# Encryption
# ===========================================================================

def _hash_stream(stream) -> Tuple[str, int]:
    digest, total = hashlib.sha256(), 0
    while True:
        chunk = stream.read(CHUNK_SIZE)
        if not chunk:
            return digest.hexdigest(), total
        digest.update(chunk)
        total += len(chunk)


def _verify_file_output(path: str, password, digest: str, size: int):
    """Decrypt ``path`` from scratch with the password and compare to the source."""
    f, _ = _open_regular(path)
    with _open_plain(f, password) as plain:
        got = _hash_stream(plain)
    if got != (digest, size):
        raise CryptshieldError('Verification failed: the encrypted output does not match the original data.')


def _verify_archive_output(path: str, password, name: str, entries: List[_Entry], hashes: dict):
    f, _ = _open_regular(path)
    with _open_plain(f, password) as plain, zipfile.ZipFile(plain) as zf:
        infos = zf.infolist()
        expected = {_arcname(name, e): e for e in entries}
        if len(infos) != len(expected) or {i.filename for i in infos} != set(expected):
            raise CryptshieldError('Verification failed: the archive does not list the original contents.')
        for info in infos:
            if info.is_dir():
                continue
            with zf.open(info) as member:  # CRC-32 is checked at end of stream
                got = _hash_stream(member)
            if got != hashes[info.filename]:
                raise CryptshieldError(
                    f'Verification failed: "{info.filename}" does not match the original data.'
                )


def _arcname(name: str, entry: _Entry) -> str:
    base = f'{name}/{entry.rel}' if entry.rel else name
    return base + '/' if entry.is_dir else base


def _changed(path: str):
    raise CryptshieldError(f'"{path}" was modified while it was being processed; nothing was deleted.')


def _encrypt_file(path: str, password, delete: bool) -> str:
    _lstat_regular(path)
    dest = f'{path}.{ENCRYPTED}'
    _ensure_absent(dest)

    source, st = _open_regular(path)
    sig = _sig(st)
    with source, _TempOutput(dest) as out:
        encryptor = _StreamEncryptor(out.file, password)
        digest, total = hashlib.sha256(), 0
        while True:
            chunk = source.read(CHUNK_SIZE)
            if not chunk:
                break
            digest.update(chunk)
            total += len(chunk)
            encryptor.write(chunk)
        encryptor.finish()
        if _sig(os.fstat(source.fileno())) != sig:
            _changed(path)
        out.sync()
        _verify_file_output(out.path, password, digest.hexdigest(), total)
        out.publish()

    if delete:
        logger.info(f'Deleting "{path}"...')
        _delete_after(path, sig, dest)
    return dest


def _write_tree(zf: zipfile.ZipFile, root: str, name: str, entries: List[_Entry]) -> dict:
    hashes = {}
    for entry in entries:
        full = os.path.join(root, *entry.rel.split('/')) if entry.rel else root
        arcname = _arcname(name, entry)
        info = zipfile.ZipInfo.from_file(full, arcname.rstrip('/'), strict_timestamps=False)
        if entry.is_dir:
            if _sig(os.lstat(full)) != entry.sig:
                _changed(full)
            zf.writestr(info, b'')
            continue

        source, st = _open_regular(full)
        with source:
            if _sig(st) != entry.sig:
                _changed(full)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.file_size = st.st_size
            digest, total = hashlib.sha256(), 0
            with zf.open(info, 'w') as member:
                while True:
                    chunk = source.read(CHUNK_SIZE)
                    if not chunk:
                        break
                    digest.update(chunk)
                    total += len(chunk)
                    member.write(chunk)
            if _sig(os.fstat(source.fileno())) != entry.sig:
                _changed(full)
        hashes[arcname] = (digest.hexdigest(), total)
    return hashes


def _encrypt_directory(path: str, password, delete: bool) -> str:
    root = os.path.abspath(path)
    name = os.path.basename(root)
    if not name:
        raise CryptshieldError(f'Cannot encrypt the directory "{path}".')
    entries = _snapshot_tree(root)
    dest = f'{root}.{ZIPENCRYPTED}'
    _ensure_absent(dest)

    logger.info(f'Compressing directory "{path}"...')
    with _TempOutput(dest) as out:
        encryptor = _StreamEncryptor(out.file, password)
        # The archive is streamed straight into the encryptor: no plaintext
        # archive is ever written to disk.
        with zipfile.ZipFile(encryptor, 'w', zipfile.ZIP_DEFLATED) as zf:
            hashes = _write_tree(zf, root, name, entries)
        encryptor.finish()
        out.sync()
        _verify_archive_output(out.path, password, name, entries, hashes)
        out.publish()

    if delete:
        logger.info(f'Deleting "{path}"...')
        _delete_after(root, entries[0].sig, dest, entries=entries)
    return dest


def encrypt(path: str, key: str, delete: bool = True) -> str:
    """
    Encrypts a file or directory with a password and returns the output path.

    Files become ``<path>.encrypted`` and directories (stored as a ZIP archive)
    ``<path>.zipencrypted``. The output is written to a private temporary file,
    synchronized to disk, decrypted again with the password and compared with
    the original, and only then published without ever overwriting an
    existing file. The original is deleted only afterwards, and only if it is
    unchanged; if deleting fails a :class:`DeletionError` is raised while the
    verified output stays in place.

    Example:
        ```
        encrypt('/path/to/file_or_directory', 'secret_key')
        ```
    """
    _password_bytes(key)
    path = _literal(path)
    try:
        st = os.lstat(path)
    except OSError:
        raise CryptshieldError(f'"{path}" is not a valid file or directory.')
    if stat.S_ISLNK(st.st_mode):
        raise CryptshieldError(
            f'"{path}" is a symbolic link; refusing to process it. Use the path of the real file.'
        )

    if delete and has_non_writable(path):
        if not confirm(f'At least one file in "{path}" is not writable. Continue? [y/N] '):
            raise CryptshieldError('Operation cancelled; nothing was changed.')

    if stat.S_ISDIR(st.st_mode):
        logger.info(f'Encrypting directory "{path}"...')
        return _encrypt_directory(path, key, delete)
    if stat.S_ISREG(st.st_mode):
        logger.info(f'Encrypting "{path}"...')
        return _encrypt_file(path, key, delete)
    raise CryptshieldError(f'"{path}" is not a valid file or directory.')


# ===========================================================================
# Decryption
# ===========================================================================

def _decrypt_file(path: str, password, delete: bool) -> str:
    dest = path[:-len(f'.{ENCRYPTED}')]
    if not os.path.basename(dest):
        raise CryptshieldError(f'Cannot derive an output name from "{path}".')
    _ensure_absent(dest)

    source, st = _open_regular(path)
    sig = _sig(st)
    with source:
        with _open_plain(source, password) as plain, _TempOutput(dest) as out:
            digest, total = hashlib.sha256(), 0
            while True:
                chunk = plain.read(CHUNK_SIZE)
                if not chunk:
                    break
                digest.update(chunk)
                total += len(chunk)
                out.file.write(chunk)
            out.sync()
            written = open(out.path, 'rb')
            with written:
                if _hash_stream(written) != (digest.hexdigest(), total):
                    raise CryptshieldError('Verification failed: the decrypted output could not be read back correctly.')
            out.publish()

    if delete:
        logger.info(f'Deleting "{path}"...')
        _delete_after(path, sig, dest)
    return dest


@dataclass
class _Member:
    info: zipfile.ZipInfo
    parts: List[str]
    is_dir: bool


def _validate_archive(zf: zipfile.ZipFile) -> Tuple[str, List[_Member]]:
    """Reject anything that is not a plain, self-contained single-directory archive."""
    infos = zf.infolist()
    if not infos:
        raise CryptshieldError('The archive is empty.')
    if len(infos) > MAX_ARCHIVE_ENTRIES:
        raise CryptshieldError('The archive has too many entries.')

    members, seen, top = [], set(), None
    for info in infos:
        name = info.filename
        if '\x00' in name or name.startswith('/'):
            raise CryptshieldError(f'Unsafe path in archive: {name!r}')
        is_dir = name.endswith('/')
        parts = name[:-1].split('/') if is_dir else name.split('/')
        if any(part in ('', '.', '..') for part in parts):
            raise CryptshieldError(f'Unsafe path in archive: {name!r}')
        if info.flag_bits & 0x1:
            raise CryptshieldError(f'Encrypted entry in archive: {name!r}')
        kind = stat.S_IFMT(info.external_attr >> 16)
        if (kind not in (0, stat.S_IFREG, stat.S_IFDIR)
                or (kind == stat.S_IFDIR and not is_dir)
                or (kind == stat.S_IFREG and is_dir)):
            raise CryptshieldError(f'Unsupported entry type in archive (links and special files are refused): {name!r}')
        key = tuple(parts)
        if key in seen:
            raise CryptshieldError(f'Duplicate entry in archive: {name!r}')
        seen.add(key)
        if top is None:
            top = parts[0]
        elif parts[0] != top:
            raise CryptshieldError('Unexpected archive layout: more than one top-level entry.')
        members.append(_Member(info, parts, is_dir))

    if any(len(m.parts) == 1 and not m.is_dir for m in members):
        raise CryptshieldError('Unexpected archive layout: the top-level entry is not a directory.')
    return top, members


def _info_mtime(info: zipfile.ZipInfo) -> Optional[float]:
    try:
        return time.mktime(tuple(info.date_time) + (0, 0, -1))
    except (OverflowError, ValueError):
        return None


def _extract_members(zf: zipfile.ZipFile, members: List[_Member], out_root: str):
    """
    Extract into a fresh private directory. Entries were validated, nothing
    here creates links, and every file is created exclusively without
    following links, so nothing can land outside ``out_root``.
    """
    dir_mode = _default_file_mode() | 0o111
    dirs = {}  # path -> (mode, mtime) for explicit directory entries
    implicit = []
    os.mkdir(out_root, 0o700)
    implicit.append(out_root)

    def make_dirs(path):
        missing = []
        while not os.path.isdir(path):
            missing.append(path)
            path = os.path.dirname(path)
        for p in reversed(missing):
            os.mkdir(p, 0o700)
            implicit.append(p)

    files = []
    for member in members:
        target = os.path.join(out_root, *member.parts[1:]) if len(member.parts) > 1 else out_root
        mode = (member.info.external_attr >> 16) & 0o777
        if member.is_dir:
            if target != out_root:
                make_dirs(target)
            dirs[target] = (mode, _info_mtime(member.info))
            continue
        make_dirs(os.path.dirname(target))
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
        with os.fdopen(fd, 'wb') as out, zf.open(member.info) as src:
            written = 0
            while True:
                chunk = src.read(CHUNK_SIZE)
                if not chunk:
                    break
                written += len(chunk)
                out.write(chunk)
            _fsync_file(out)
            if written != member.info.file_size:
                raise CryptshieldError(f'Archive entry "{member.info.filename}" has an inconsistent size.')
        files.append((target, mode or 0o644, _info_mtime(member.info)))

    for target, mode, mtime in files:
        os.chmod(target, (mode & 0o777) | 0o400)
        if mtime is not None:
            os.utime(target, (mtime, mtime))
    for path in sorted(set(implicit) | set(dirs), key=len, reverse=True):
        mode, mtime = dirs.get(path, (0, None))
        _fsync_dir(path)
        os.chmod(path, ((mode or dir_mode) & 0o777) | 0o700)
        if mtime is not None:
            os.utime(path, (mtime, mtime))


def _decrypt_archive(path: str, password, delete: bool) -> str:
    parent = os.path.dirname(os.path.abspath(path))
    source, st = _open_regular(path)
    sig = _sig(st)
    with source:
        with _open_plain(source, password) as plain:
            try:
                zf = zipfile.ZipFile(plain)
            except zipfile.BadZipFile:
                raise CryptshieldError('The decrypted data is not a valid archive.')
            with zf:
                top, members = _validate_archive(zf)
                dest = os.path.join(parent, top)
                _ensure_absent(dest)
                logger.info(f'Extracting to "{dest}"...')
                staging = tempfile.mkdtemp(prefix='.cryptshield-', suffix='.tmp', dir=parent)
                try:
                    try:
                        _extract_members(zf, members, os.path.join(staging, top))
                    except (zipfile.BadZipFile, zipfile.LargeZipFile, NotADirectoryError, FileExistsError) as e:
                        raise CryptshieldError(f'Invalid archive: {e}')
                    _publish(os.path.join(staging, top), dest)
                    try:
                        _fsync_dir(parent)
                    except OSError as e:
                        raise CryptshieldError(
                            f'"{dest}" was extracted but the directory could not be synchronized '
                            f'({e.strerror}); the encrypted file was NOT deleted.'
                        )
                finally:
                    shutil.rmtree(staging, ignore_errors=True)

    if delete:
        logger.info(f'Deleting "{path}"...')
        _delete_after(path, sig, dest)
    return dest


def _decrypt_one(path: str, password, delete: bool) -> str:
    if path.endswith(f'.{ZIPENCRYPTED}'):
        logger.info(f'Decrypting "{path}"...')
        return _decrypt_archive(path, password, delete)
    if path.endswith(f'.{ENCRYPTED}'):
        logger.info(f'Decrypting "{path}"...')
        return _decrypt_file(path, password, delete)
    raise CryptshieldError(
        f'"{path}" does not end in ".{ENCRYPTED}" or ".{ZIPENCRYPTED}"; '
        'refusing to guess an output name.'
    )


def _decrypt_tree(path: str, password, delete: bool, outputs: list, errors: list):
    try:
        names = sorted(os.listdir(path))
    except OSError as e:
        errors.append((path, CryptshieldError(f'Cannot read directory "{path}": {e.strerror}.')))
        return
    for name in names:
        child = os.path.join(path, name)
        if os.path.islink(child):
            logger.info(f'Skipping symbolic link "{child}".')
        elif os.path.isdir(child):
            _decrypt_tree(child, password, delete, outputs, errors)
        elif child.endswith((f'.{ENCRYPTED}', f'.{ZIPENCRYPTED}')):
            try:
                outputs.append(_decrypt_one(child, password, delete))
            except CryptshieldError as e:
                logger.error(f'Error decrypting "{child}": {e}')
                errors.append((child, e))
        else:
            logger.info(f'Skipping "{child}" (not an encrypted file).')


def decrypt(path: str, key: str, delete: bool = True) -> List[str]:
    """
    Decrypts an encrypted file, or every encrypted file below a directory,
    and returns the list of outputs.

    ``<name>.encrypted`` becomes ``<name>`` and ``<name>.zipencrypted`` is
    extracted next to the encrypted file. Existing files are never
    overwritten; archives are validated (no absolute paths, ``..``, links or
    duplicate entries) and extracted into a private staging directory before
    being published. The encrypted file is deleted afterwards only if
    ``delete`` is true and the output was verified and synchronized.

    Example:
        ```
        decrypt('/path/to/file.encrypted', 'secret_key')
        ```
    """
    path = _literal(path)
    try:
        st = os.lstat(path)
    except OSError:
        raise CryptshieldError(f'"{path}" is not a valid file or directory.')
    if stat.S_ISLNK(st.st_mode):
        raise CryptshieldError(
            f'"{path}" is a symbolic link; refusing to process it. Use the path of the real file.'
        )
    if not (stat.S_ISREG(st.st_mode) or stat.S_ISDIR(st.st_mode)):
        raise CryptshieldError(f'"{path}" is not a valid file or directory.')

    if delete and has_non_writable(path):
        if not confirm(f'At least one file in "{path}" is not writable. Continue? [y/N] '):
            raise CryptshieldError('Operation cancelled; nothing was changed.')

    if stat.S_ISREG(st.st_mode):
        return [_decrypt_one(path, key, delete)]

    outputs: List[str] = []
    errors: List[Tuple[str, CryptshieldError]] = []
    _decrypt_tree(path, key, delete, outputs, errors)
    if errors:
        summary = '; '.join(f'{p}: {e}' for p, e in errors)
        if all(isinstance(e, DeletionError) for _, e in errors):
            raise DeletionError(summary, output=None)
        raise CryptshieldError(f'{len(errors)} file(s) failed: {summary}')
    return outputs


def has_non_writable(path: str) -> bool:
    """
    Checks whether a file or directory (including its contents if it's a directory)
    contains at least one file or subdirectory without write permissions.
    Symbolic links are not followed.

    Raises:
        FileNotFoundError: If the specified path does not exist.
    """
    if not os.path.lexists(path):
        raise FileNotFoundError(f"Path '{path}' does not exist.")

    if not os.path.isdir(path) or os.path.islink(path):
        return not os.path.islink(path) and not os.access(path, os.W_OK)

    for root, dirs, files in os.walk(path):
        for name in dirs + files:
            full = os.path.join(root, name)
            if not os.path.islink(full) and not os.access(full, os.W_OK):
                return True

    return False


def expand_path(pattern: str | List[str]) -> List[str]:
    """
    Expands a path pattern into a list of matching file paths (wildcards are
    interpreted). Used by commands that explicitly accept patterns.
    """
    if isinstance(pattern, str):
        pattern = [pattern]

    matches = []
    for p in pattern:
        expanded = os.path.expanduser(p)
        # Include hidden files and directories
        _matches = glob.glob(expanded, recursive=True) + glob.glob(os.path.join(expanded, '.*'), recursive=True)
        matches.extend(_matches)
    return matches


def count_files_and_dirs(paths):
    """
    Counts the number of files and directories in the specified literal paths.
    """
    total = 0
    for path in paths:
        if os.path.islink(path):
            total += 1
        elif os.path.isdir(path):
            for _, dirs, files in os.walk(path):
                total += len(files) + len(dirs)
            total += 1
        elif os.path.exists(path):
            total += 1
    return total


def confirm(prompt: str) -> bool:
    try:
        answer = input(prompt)
    except EOFError:
        return False
    return answer.lower() in ('y', 'yes')


def clean_file_metadata(*args):
    """
    Clean metadata from files while preserving primary functionality.

    This function removes metadata from various file formats including:
    - Images: EXIF, GPS, camera info, comments
    - Documents: Author, creation date, edit history, comments
    - Multimedia: ID3 tags, artist, album, etc.
    - PDFs: Document properties, metadata, annotations
    """

    # Parse command line arguments
    file_paths = []
    preserve_essential = False
    backup = True
    verify = True

    for arg in args:
        # Check if it's a boolean-like argument
        if isinstance(arg, str):
            if arg.lower() in ('true', 'yes', '1', 'on'):
                if not file_paths:  # First non-file argument is preserve_essential
                    preserve_essential = True
                elif preserve_essential is not None:  # Second is backup
                    backup = True
                else:  # Third is verify
                    verify = True
                continue
            elif arg.lower() in ('false', 'no', '0', 'off'):
                if not file_paths:  # First non-file argument is preserve_essential
                    preserve_essential = False
                elif preserve_essential is not None:  # Second is backup
                    backup = False
                else:  # Third is verify
                    verify = False
                continue

        # Otherwise, treat as file path
        file_paths.append(arg)

    # If we got boolean arguments, we need to re-parse correctly
    # Arguments order: file_paths... preserve_essential backup verify
    if len(args) > 1:
        # Check if last few arguments are booleans
        bool_args = []
        file_args = list(args)

        # Process from the end to find boolean arguments
        while file_args and isinstance(file_args[-1], str) and file_args[-1].lower() in ('true', 'false', 'yes', 'no', '1', '0', 'on', 'off'):
            bool_args.insert(0, file_args.pop())

        file_paths = file_args

        # Parse boolean arguments
        if len(bool_args) >= 1:
            preserve_essential = bool_args[0].lower() in ('true', 'yes', '1', 'on')
        if len(bool_args) >= 2:
            backup = bool_args[1].lower() in ('true', 'yes', '1', 'on')
        if len(bool_args) >= 3:
            verify = bool_args[2].lower() in ('true', 'yes', '1', 'on')

    expanded_paths = expand_path(file_paths)

    if not expanded_paths:
        logger.error("No valid files found to process.")
        return

    logger.info(f"Starting metadata cleaning for {len(expanded_paths)} files...")
    logger.info(f"Settings: preserve_essential={preserve_essential}, backup={backup}, verify={verify}")

    results = clean_metadata(
        *expanded_paths,
        preserve_essential=preserve_essential,
        backup=backup,
        verify=verify,
        logger=logger
    )

    # Summary statistics
    successful = sum(1 for r in results if r.success)
    verified = sum(1 for r in results if r.verified)
    failed = len(results) - successful

    logger.info(f"Metadata cleaning completed:")
    logger.info(f"  Successful: {successful}/{len(results)}")
    if verify:
        logger.info(f"  Verified: {verified}/{successful}")
    if failed > 0:
        logger.info(f"  Failed: {failed}")

    # List failed files
    failed_files = [r for r in results if not r.success]
    if failed_files:
        logger.error("Failed to clean metadata from:")
        for result in failed_files:
            logger.error(f"  {result.file_path}: {result.error}")

    # Audit summary
    total_metadata_removed = sum(len(r.metadata_removed) for r in results if r.success)
    logger.info(f"AUDIT SUMMARY: Removed {total_metadata_removed} metadata entries from {successful} files")


# ===========================================================================
# Command line interface
# ===========================================================================

# Longest first line (including its line terminator) accepted from --password-file.
# A longer one is refused: silently using only its beginning would encrypt data
# under a password nobody typed.
MAX_PASSWORD_FILE_LINE = 64 * 1024


def _decode_password(raw: bytes) -> str:
    try:
        return raw.decode('utf-8').rstrip('\r\n')
    except UnicodeDecodeError:
        raise CryptshieldError('The password is not valid UTF-8 text.')


def read_password(
    password_stdin: bool = False,
    password_file: Optional[str] = None,
    prompt: str = 'Password: ',
    confirm_prompt: Optional[str] = None,
) -> str:
    """
    Obtain a password without it ever appearing in a command line:
    from a file, from standard input, or interactively without echo.
    """
    if password_stdin and password_file:
        raise CryptshieldError('Use only one of --password-stdin and --password-file.')

    if password_file:
        try:
            with open(password_file, 'rb') as f:
                st = os.fstat(f.fileno())
                if not stat.S_ISREG(st.st_mode):
                    raise CryptshieldError(f'"{password_file}" is not a regular file.')
                if st.st_mode & 0o077:
                    print(f'Warning: "{password_file}" is accessible by other users.', file=sys.stderr)
                line = f.readline(MAX_PASSWORD_FILE_LINE + 1)
        except OSError as e:
            raise CryptshieldError(f'Cannot read password file "{password_file}": {e.strerror}.')
        if len(line) > MAX_PASSWORD_FILE_LINE:
            raise CryptshieldError(
                f'The first line of "{password_file}" is longer than {MAX_PASSWORD_FILE_LINE} bytes; '
                'refusing to use a truncated password.'
            )
        password = _decode_password(line)
    elif password_stdin:
        password = sys.stdin.readline().rstrip('\r\n')
    elif sys.stdin.isatty():
        password = getpass.getpass(prompt)
        if confirm_prompt and getpass.getpass(confirm_prompt) != password:
            raise CryptshieldError('The passwords do not match.')
    else:
        raise CryptshieldError(
            'No password provided. Use --password-stdin, --password-file FILE, '
            'or run interactively.'
        )

    if not password:
        raise CryptshieldError('The password must not be empty.')
    return password


def _build_parser(command: str, usage: str) -> argparse.ArgumentParser:
    return argparse.ArgumentParser(prog=f'cryptshield {command}', usage=usage, add_help=True)


def _add_password_options(parser: argparse.ArgumentParser):
    group = parser.add_mutually_exclusive_group()
    group.add_argument('--password-stdin', action='store_true',
                       help='read the password from the first line of standard input')
    group.add_argument('--password-file', metavar='FILE',
                       help='read the password from the first line of FILE')


def _positional_key(args, parser) -> Optional[str]:
    if args.key is None:
        return None
    if args.password_stdin or args.password_file:
        parser.error('a key argument cannot be combined with --password-stdin/--password-file')
    print(
        'Warning: passing the password as a command line argument exposes it in '
        'shell history and process listings. Prefer the prompt, --password-stdin '
        'or --password-file.',
        file=sys.stderr,
    )
    return args.key


def _cli_encrypt(argv: List[str]) -> int:
    parser = _build_parser('encrypt', 'cryptshield encrypt [--keep] [--password-stdin | --password-file FILE] [--] PATH [KEY]')
    parser.add_argument('path')
    parser.add_argument('key', nargs='?', help='(insecure) password; prefer the options below')
    parser.add_argument('--delete', dest='delete', action='store_true', default=True,
                        help='delete the original after it was verified (default)')
    parser.add_argument('--keep', '--no-delete', dest='delete', action='store_false',
                        help='keep the original')
    _add_password_options(parser)
    args = parser.parse_args(argv)

    password = _positional_key(args, parser) or read_password(
        args.password_stdin, args.password_file, 'Password: ', 'Confirm password: ')
    try:
        output = encrypt(args.path, password, delete=args.delete)
    except DeletionError as e:
        print(f'Encrypted output created and verified: "{e.output}"', file=sys.stderr)
        print(f'WARNING: the original was not (fully) deleted: {e}', file=sys.stderr)
        return EXIT_CLEANUP_FAILED
    print(f'Encrypted "{args.path}" -> "{output}" (verified).')
    if args.delete:
        print('The original was deleted on a best-effort basis; see the documentation about '
              'the limits of secure deletion on SSD/copy-on-write storage.')
    return EXIT_OK


def _cli_decrypt(argv: List[str]) -> int:
    parser = _build_parser('decrypt', 'cryptshield decrypt [--keep] [--password-stdin | --password-file FILE] [--] PATH [KEY]')
    parser.add_argument('path')
    parser.add_argument('key', nargs='?', help='(insecure) password; prefer the options below')
    parser.add_argument('--delete', dest='delete', action='store_true', default=True,
                        help='delete the encrypted file after decryption was verified (default)')
    parser.add_argument('--keep', '--no-delete', dest='delete', action='store_false',
                        help='keep the encrypted file')
    _add_password_options(parser)
    args = parser.parse_args(argv)

    password = _positional_key(args, parser) or read_password(
        args.password_stdin, args.password_file, 'Password: ')
    try:
        outputs = decrypt(args.path, password, delete=args.delete)
    except DeletionError as e:
        print(f'WARNING: decryption succeeded but the encrypted file was not (fully) deleted: {e}', file=sys.stderr)
        return EXIT_CLEANUP_FAILED
    for output in outputs:
        print(f'Decrypted -> "{output}" (verified).')
    if not outputs:
        print('No encrypted files found.')
    return EXIT_OK


def _cli_encrypt_text(argv: List[str]) -> int:
    parser = _build_parser('encrypt_text', 'cryptshield encrypt_text [--password-stdin | --password-file FILE] [--] TEXT [KEY]')
    parser.add_argument('text')
    parser.add_argument('key', nargs='?', help='(insecure) password; prefer the options below')
    _add_password_options(parser)
    args = parser.parse_args(argv)
    password = _positional_key(args, parser) or read_password(
        args.password_stdin, args.password_file, 'Password: ', 'Confirm password: ')
    print(encrypt_text(args.text, password).decode())
    return EXIT_OK


def _cli_decrypt_text(argv: List[str]) -> int:
    parser = _build_parser('decrypt_text', 'cryptshield decrypt_text [--password-stdin | --password-file FILE] [--] TEXT [KEY]')
    parser.add_argument('text')
    parser.add_argument('key', nargs='?', help='(insecure) password; prefer the options below')
    _add_password_options(parser)
    args = parser.parse_args(argv)
    password = _positional_key(args, parser) or read_password(
        args.password_stdin, args.password_file, 'Password: ')
    print(decrypt_text(args.text, password))
    return EXIT_OK


def _cli_delete(argv: List[str]) -> int:
    parser = _build_parser('delete', 'cryptshield delete [--glob] [--] PATH...')
    parser.add_argument('paths', nargs='+', metavar='PATH')
    parser.add_argument('--glob', action='store_true',
                        help='interpret wildcards in PATH (otherwise paths are literal)')
    args = parser.parse_args(argv)
    try:
        secure_delete(*args.paths, glob_patterns=args.glob)
    except DeletionError as e:
        print(f'WARNING: not everything was deleted: {e}', file=sys.stderr)
        return EXIT_CLEANUP_FAILED
    return EXIT_OK


def _cli_clean_metadata(argv: List[str]) -> int:
    clean_file_metadata(*argv)
    return EXIT_OK


# Mapping commands to their respective handlers (each takes the argument list
# and returns the exit status)
COMMAND_MAP = {
    "delete": _cli_delete,
    "encrypt": _cli_encrypt,
    "decrypt": _cli_decrypt,
    "encrypt_text": _cli_encrypt_text,
    "decrypt_text": _cli_decrypt_text,
    "clean_metadata": _cli_clean_metadata,
}


def show_help():
    """
    Displays usage instructions.
    """
    print(
        """
        Usage: cryptshield <command> [options]

        Commands:
            delete [--glob] [--] <path>...: Securely delete (best effort) files or directories.
                Paths are literal; use --glob to expand wildcards.
            encrypt [--keep] [--password-stdin | --password-file FILE] [--] <path> [key]:
                Encrypt a file or directory. The original is deleted only after the
                encrypted output was verified (default; --keep preserves it).
            decrypt [--keep] [--password-stdin | --password-file FILE] [--] <path> [key]:
                Decrypt encrypted files or directories. Never overwrites existing files.
            encrypt_text [--password-stdin | --password-file FILE] [--] <text> [key]
            decrypt_text [--password-stdin | --password-file FILE] [--] <text> [key]
            clean_metadata <path>... [preserve_essential] [backup] [verify]: Clean metadata from files.
            help: Show this help message.

        The password is requested interactively when no key is given. Passing it as
        an argument is supported for compatibility but exposes it to other users.

        Exit status: 0 success, 1 error, 2 invalid usage, 3 the output is complete
        and verified but deleting the original (or the encrypted file) failed.

        Examples:
            cryptshield encrypt report.pdf
            printf '%s\\n' "$PASSWORD" | cryptshield decrypt --password-stdin report.pdf.encrypted
            cryptshield delete -- '-odd name*.txt'
            cryptshield delete --glob '/tmp/old/*.log'

            # Clean metadata from files
            cryptshield clean_metadata /path/to/image.jpg /path/to/document.pdf

            # Clean metadata with essential preservation
            cryptshield clean_metadata /path/to/file.jpg true true true

            # Clean without backup (not recommended)
            cryptshield clean_metadata /path/to/file.pdf false false true
        """
    )


def main(argv: Optional[List[str]] = None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if len(argv) < 1:
        print(f"Missing arguments. {sys.argv=}")
        show_help()
        sys.exit(1)

    command_name = argv[0]
    options = argv[1:]

    if command_name in ("help", "h"):
        print("Showing help:")
        show_help()
        sys.exit(0)

    if command_name not in COMMAND_MAP:
        print(f'Invalid command: "{command_name}".')
        show_help()
        sys.exit(1)

    # Closing the terminal (SIGHUP) or `kill` (SIGTERM) must unwind the stack so
    # temporary files, which may hold partial plaintext when decrypting, are removed.
    def _terminate(signum, frame):
        raise KeyboardInterrupt()

    for name in ('SIGHUP', 'SIGTERM'):
        if hasattr(signal, name):
            signal.signal(getattr(signal, name), _terminate)

    try:
        status = COMMAND_MAP[command_name](options)
    except CryptshieldError as e:
        print(f'Error executing command "{command_name}": {str(e)}', file=sys.stderr)
        sys.exit(EXIT_ERROR)
    except KeyboardInterrupt:
        print('Interrupted; temporary files were removed. An original is only deleted after its output was verified '
              'and published; if that stage had been reached, check which of the two still exists.', file=sys.stderr)
        sys.exit(130)
    except (OSError, zipfile.BadZipFile, zipfile.LargeZipFile, ValueError, FileNotFoundError) as e:
        print(f'Error executing command "{command_name}": {type(e).__name__}: {e}', file=sys.stderr)
        sys.exit(EXIT_ERROR)

    sys.exit(status)


if __name__ == "__main__":
    main()
