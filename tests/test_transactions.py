"""Encrypt/decrypt as transactions: nothing is lost, overwritten or half-written."""
import errno
import os
import signal
import stat

import pytest

from cryptshield import cryptshield as cs
from conftest import PASSWORD, leftovers, make_tree

SECRET = b'SECRET-MARKER ' * 50


@pytest.fixture
def plain(work):
    (work / 'doc.txt').write_bytes(SECRET)
    return work / 'doc.txt'


def assert_untouched(work, extra=()):
    """Original is intact and nothing else (no output, no temp file) exists."""
    assert sorted(os.listdir(work)) == sorted(['doc.txt', *extra])
    assert (work / 'doc.txt').read_bytes() == SECRET


# --- happy path ---------------------------------------------------------------

def test_file_round_trip_with_verified_deletion(plain, work):
    out = cs.encrypt(str(plain), PASSWORD)
    assert out == str(plain) + '.encrypted'
    assert sorted(os.listdir(work)) == ['doc.txt.encrypted']
    assert SECRET not in (work / 'doc.txt.encrypted').read_bytes()
    assert cs.decrypt(out, PASSWORD) == [str(plain)]
    assert sorted(os.listdir(work)) == ['doc.txt']
    assert plain.read_bytes() == SECRET


def test_keep_originals(plain, work):
    cs.encrypt(str(plain), PASSWORD, delete=False)
    assert sorted(os.listdir(work)) == ['doc.txt', 'doc.txt.encrypted']
    plain.unlink()
    cs.decrypt(str(plain) + '.encrypted', PASSWORD, delete=False)
    assert sorted(os.listdir(work)) == ['doc.txt', 'doc.txt.encrypted']


def test_empty_and_large_files(work):
    (work / 'empty').write_bytes(b'')
    big = os.urandom(cs.CHUNK_SIZE * 3 + 17)
    (work / 'big').write_bytes(big)
    for name, data in (('empty', b''), ('big', big)):
        cs.encrypt(str(work / name), PASSWORD)
        cs.decrypt(str(work / (name + '.encrypted')), PASSWORD)
        assert (work / name).read_bytes() == data


def test_output_modes_follow_the_umask(plain, work):
    old = os.umask(0o027)
    try:
        cs.encrypt(str(plain), PASSWORD, delete=False)
    finally:
        os.umask(old)
    assert stat.S_IMODE(os.stat(str(plain) + '.encrypted').st_mode) == 0o640


# --- temporary files stay private until they are published ------------------------------

def _mode(path):
    return stat.S_IMODE(os.stat(path).st_mode)


@pytest.fixture
def loose_umask():
    """The loosest case: a file created with the default mode would be 0666."""
    old = os.umask(0)
    yield
    os.umask(old)


def _watch(monkeypatch):
    """Record the mode (and content) of the temporary file at every point where it is used."""
    seen = []
    real_publish, real_hash, real_verify = cs._publish, cs._hash_stream, cs._verify_file_output

    def hashing(stream):  # decryption reads its own output back through a real file
        if hasattr(stream, 'name') and isinstance(stream.name, str):
            seen.append(('verify', _mode(stream.name), None))
        return real_hash(stream)

    def verifying(path, *args):  # encryption decrypts its own output from the path
        seen.append(('verify', _mode(path), None))
        return real_verify(path, *args)

    def publishing(src, dst):
        with open(src, 'rb') as f:
            seen.append(('publish', _mode(src), f.read()))
        return real_publish(src, dst)

    monkeypatch.setattr(cs, '_hash_stream', hashing)
    monkeypatch.setattr(cs, '_verify_file_output', verifying)
    monkeypatch.setattr(cs, '_publish', publishing)
    return seen


def test_plaintext_temporary_file_is_0600_until_published(plain, work, monkeypatch, loose_umask):
    out = cs.encrypt(str(plain), PASSWORD)
    seen = _watch(monkeypatch)
    cs.decrypt(out, PASSWORD)
    assert [kind for kind, _, _ in seen] == ['verify', 'publish']  # both points were observed
    assert [mode for _, mode, _ in seen] == [0o600, 0o600]  # even though the umask allows 0666
    assert seen[-1][2] == SECRET  # and what was protected really is the plaintext
    assert _mode(plain) == 0o666  # the final mode (the umask default) applies only once published


def test_ciphertext_temporary_file_is_0600_until_published(plain, work, monkeypatch, loose_umask):
    seen = _watch(monkeypatch)
    cs.encrypt(str(plain), PASSWORD, delete=False)
    assert seen and all(mode == 0o600 for _, mode, _ in seen)
    assert _mode(str(plain) + '.encrypted') == 0o666


def test_decrypted_file_gets_the_umask_default_after_publication(plain, work):
    out = cs.encrypt(str(plain), PASSWORD)
    old = os.umask(0o027)
    try:
        cs.decrypt(out, PASSWORD)
    finally:
        os.umask(old)
    assert _mode(plain) == 0o640


@pytest.mark.parametrize('direction', ['encrypt', 'decrypt'])
def test_failing_to_set_the_final_mode_keeps_the_file_private_and_the_source(plain, work, monkeypatch, direction):
    if direction == 'encrypt':
        source, produced = plain, work / 'doc.txt.encrypted'
        action = lambda: cs.encrypt(str(plain), PASSWORD)  # noqa: E731
    else:
        cs.encrypt(str(plain), PASSWORD)
        source, produced = work / 'doc.txt.encrypted', plain
        action = lambda: cs.decrypt(str(source), PASSWORD)  # noqa: E731
    before = source.read_bytes()

    def failing(fd, mode):
        raise OSError(errno.EPERM, 'Operation not permitted')
    monkeypatch.setattr(cs.os, 'fchmod', failing)
    with pytest.raises(cs.CryptshieldError, match='permissions could not be set.*0600.*NOT deleted'):
        action()
    assert source.read_bytes() == before  # nothing was deleted
    assert _mode(produced) == 0o600  # what was published is still private
    assert not leftovers(work)


# --- never overwrite --------------------------------------------------------------

def test_existing_encrypted_destination_is_not_overwritten(plain, work):
    (work / 'doc.txt.encrypted').write_bytes(b'precious')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.encrypt(str(plain), PASSWORD)
    assert (work / 'doc.txt.encrypted').read_bytes() == b'precious'
    assert_untouched(work, ['doc.txt.encrypted'])


def test_existing_decrypted_destination_is_not_overwritten(plain, work):
    cs.encrypt(str(plain), PASSWORD, delete=False)
    (work / 'doc.txt').write_bytes(b'newer work')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.decrypt(str(work / 'doc.txt.encrypted'), PASSWORD)
    assert (work / 'doc.txt').read_bytes() == b'newer work'
    assert (work / 'doc.txt.encrypted').exists()
    assert not leftovers(work)


def test_dangling_symlink_destination_counts_as_existing(plain, work):
    os.symlink('/nonexistent/target', work / 'doc.txt.encrypted')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.encrypt(str(plain), PASSWORD)
    assert os.path.islink(work / 'doc.txt.encrypted')
    assert not os.path.exists('/nonexistent')


def hook_create_destination(monkeypatch, name, content=b'created by someone else'):
    """Create the destination right before publication (a publication race)."""
    real = cs._publish

    def racing(src, dst):
        with open(dst, 'wb') as f:
            f.write(content)
        return real(src, dst)
    monkeypatch.setattr(cs, '_publish', racing)


def test_publication_race_never_overwrites(plain, work, monkeypatch):
    hook_create_destination(monkeypatch, 'doc.txt.encrypted')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.encrypt(str(plain), PASSWORD)
    assert (work / 'doc.txt.encrypted').read_bytes() == b'created by someone else'
    assert_untouched(work, ['doc.txt.encrypted'])


def test_publication_race_without_renameat2_or_hardlinks(plain, work, monkeypatch):
    """Fallback paths (old kernels / filesystems without links) are race-safe too."""
    def unsupported(src, dst):
        raise cs._NoReplaceUnsupported()
    monkeypatch.setattr(cs, '_renameat2_noreplace', unsupported)
    hook_create_destination(monkeypatch, 'doc.txt.encrypted')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.encrypt(str(plain), PASSWORD)
    assert (work / 'doc.txt.encrypted').read_bytes() == b'created by someone else'

    def no_links(src, dst):
        raise OSError(errno.EPERM, 'not permitted')
    monkeypatch.setattr(os, 'link', no_links)
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.encrypt(str(plain), PASSWORD)
    assert (work / 'doc.txt.encrypted').read_bytes() == b'created by someone else'
    assert not leftovers(work)


@pytest.mark.parametrize('mode', ['renameat2', 'link', 'reserve'])
def test_publication_succeeds_through_every_strategy(plain, work, monkeypatch, mode):
    if mode != 'renameat2':
        monkeypatch.setattr(cs, '_renameat2_noreplace',
                            lambda s, d: (_ for _ in ()).throw(cs._NoReplaceUnsupported()))
    if mode == 'reserve':
        monkeypatch.setattr(os, 'link', lambda s, d: (_ for _ in ()).throw(OSError(errno.EPERM, 'x')))
    cs.encrypt(str(plain), PASSWORD)
    cs.decrypt(str(plain) + '.encrypted', PASSWORD)
    assert plain.read_bytes() == SECRET
    assert not leftovers(work)


# --- failures before publication keep the original ----------------------------------

def test_write_failure_preserves_original(plain, work, monkeypatch):
    def full_disk(self, data):
        raise OSError(errno.ENOSPC, 'No space left on device')
    monkeypatch.setattr(cs._StreamEncryptor, 'write', full_disk)
    with pytest.raises(OSError):
        cs.encrypt(str(plain), PASSWORD)
    assert_untouched(work)


def test_sync_failure_preserves_original(plain, work, monkeypatch):
    def failing(fileobj):
        raise OSError(errno.EIO, 'I/O error')
    monkeypatch.setattr(cs, '_fsync_file', failing)
    with pytest.raises(OSError):
        cs.encrypt(str(plain), PASSWORD)
    assert_untouched(work)


def test_verification_failure_preserves_original(plain, work, monkeypatch):
    real = cs._StreamEncryptor._emit

    def corrupting(self, plaintext, final):
        if final:  # silently damage what is written to disk
            self._aead = _BrokenAEAD(self._aead)
        return real(self, plaintext, final)
    monkeypatch.setattr(cs._StreamEncryptor, '_emit', corrupting)
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt(str(plain), PASSWORD)
    assert_untouched(work)


class _BrokenAEAD:
    def __init__(self, real):
        self.real = real

    def encrypt(self, nonce, data, aad):
        out = bytearray(self.real.encrypt(nonce, data, aad))
        out[0] ^= 0xFF
        return bytes(out)


def test_verification_detects_content_mismatch(plain, work, monkeypatch):
    real = cs._hash_stream

    def lying(stream):
        digest, size = real(stream)
        return digest[::-1], size
    monkeypatch.setattr(cs, '_hash_stream', lying)
    with pytest.raises(cs.CryptshieldError, match='Verification failed'):
        cs.encrypt(str(plain), PASSWORD)
    assert_untouched(work)


@pytest.mark.parametrize('exc', [KeyboardInterrupt, SystemExit])
def test_interruption_preserves_original_and_removes_temp(plain, work, monkeypatch, exc):
    calls = {'n': 0}
    real = cs._StreamEncryptor.write

    def interrupted(self, data):
        calls['n'] += 1
        real(self, data)
        raise exc()
    monkeypatch.setattr(cs._StreamEncryptor, 'write', interrupted)
    with pytest.raises(exc):
        cs.encrypt(str(plain), PASSWORD)
    assert calls['n'] == 1
    assert_untouched(work)


def test_failed_decrypt_leaves_no_partial_output_and_keeps_encrypted_file(plain, work):
    cs.encrypt(str(plain), PASSWORD)
    enc = work / 'doc.txt.encrypted'
    data = bytearray(enc.read_bytes())
    data[-1] ^= 1
    enc.write_bytes(bytes(data))
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt(str(enc), PASSWORD)
    assert os.listdir(work) == ['doc.txt.encrypted']
    assert enc.read_bytes() == bytes(data)


def test_decrypt_wrong_password_keeps_encrypted_file(plain, work):
    cs.encrypt(str(plain), PASSWORD)
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt(str(work / 'doc.txt.encrypted'), 'wrong')
    assert os.listdir(work) == ['doc.txt.encrypted']


def test_no_plaintext_ever_reaches_disk_beside_the_output(work, monkeypatch):
    """Only the final result may hold plaintext; every temporary file is ciphertext."""
    make_tree(work / 'proj', {'a.txt': SECRET, 'sub/b.txt': SECRET})
    seen = []
    real = cs._verify_archive_output

    def inspect(path, *args):
        for name in os.listdir(work):
            full = work / name
            if full.is_file():
                seen.append(name)
                assert SECRET not in full.read_bytes(), name
        return real(path, *args)
    monkeypatch.setattr(cs, '_verify_archive_output', inspect)
    cs.encrypt(str(work / 'proj'), PASSWORD, delete=False)
    assert seen and all(n.startswith('.cryptshield-') for n in seen)


# --- failures after publication ---------------------------------------------------------

def test_directory_sync_failure_after_publication_does_not_delete(plain, work, monkeypatch):
    def failing(path):
        raise OSError(errno.EINVAL, 'Invalid argument')
    monkeypatch.setattr(cs, '_fsync_dir', failing)
    with pytest.raises(cs.CryptshieldError, match='NOT deleted'):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET
    assert (work / 'doc.txt.encrypted').exists()
    assert not leftovers(work)


def test_deletion_failure_is_reported_and_output_is_preserved(plain, work, monkeypatch):
    def failing(path):
        raise cs.CryptshieldError('shred exploded')
    monkeypatch.setattr(cs, '_shred_file', failing)
    with pytest.raises(cs.DeletionError) as info:
        cs.encrypt(str(plain), PASSWORD)
    assert info.value.output == str(plain) + '.encrypted'
    assert plain.read_bytes() == SECRET
    # the preserved output is complete and recoverable
    plain.rename(work / 'moved')
    assert cs.decrypt(info.value.output, PASSWORD, delete=False) == [str(plain)]
    assert plain.read_bytes() == SECRET


def test_shred_exit_status_is_not_ignored(plain, work, monkeypatch):
    class Result:
        returncode = 1
        stderr = 'shred: cannot remove'
    monkeypatch.setattr(cs.subprocess, 'run', lambda *a, **k: Result())
    with pytest.raises(cs.DeletionError, match='shred failed'):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET
    assert (work / 'doc.txt.encrypted').exists()


def test_missing_shred_binary_is_a_reported_failure(plain, work, monkeypatch):
    def missing(*a, **k):
        raise FileNotFoundError(errno.ENOENT, 'No such file', 'shred')
    monkeypatch.setattr(cs.subprocess, 'run', missing)
    with pytest.raises(cs.DeletionError):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET


# --- the source changes while we work ----------------------------------------------------

def test_source_modified_during_encryption_aborts(plain, work, monkeypatch):
    real = cs._StreamEncryptor.finish

    def modify_then_finish(self):
        with open(plain, 'ab') as f:
            f.write(b'late edit')
        real(self)
    monkeypatch.setattr(cs._StreamEncryptor, 'finish', modify_then_finish)
    with pytest.raises(cs.CryptshieldError, match='modified while'):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET + b'late edit'
    assert os.listdir(work) == ['doc.txt']


def test_source_modified_after_verification_is_not_deleted(plain, work, monkeypatch):
    real = cs._publish

    def publish_then_edit(src, dst):
        real(src, dst)
        with open(plain, 'ab') as f:
            f.write(b'edited after verification')
    monkeypatch.setattr(cs, '_publish', publish_then_edit)
    with pytest.raises(cs.DeletionError, match='modified'):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET + b'edited after verification'
    assert (work / 'doc.txt.encrypted').exists()


def test_source_replaced_after_verification_is_not_deleted(plain, work, monkeypatch):
    real = cs._publish

    def publish_then_swap(src, dst):
        real(src, dst)
        os.unlink(plain)
        plain.write_bytes(b'a different file with the same name')
    monkeypatch.setattr(cs, '_publish', publish_then_swap)
    with pytest.raises(cs.DeletionError):
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == b'a different file with the same name'


def test_encrypted_file_changed_before_cleanup_is_not_deleted_after_decrypt(plain, work, monkeypatch):
    cs.encrypt(str(plain), PASSWORD)
    enc = work / 'doc.txt.encrypted'
    real = cs._publish

    def publish_then_touch(src, dst):
        real(src, dst)
        with open(enc, 'ab') as f:
            f.write(b'x')
    monkeypatch.setattr(cs, '_publish', publish_then_touch)
    with pytest.raises(cs.DeletionError):
        cs.decrypt(str(enc), PASSWORD)
    assert enc.exists() and plain.read_bytes() == SECRET


# --- symbolic and hard links ------------------------------------------------------------------

def test_symlink_inputs_are_refused_and_targets_untouched(work):
    (work / 'target.txt').write_bytes(b'outside scope')
    os.symlink('target.txt', work / 'link')
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.encrypt(str(work / 'link'), PASSWORD)
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.decrypt(str(work / 'link'), PASSWORD)
    assert sorted(os.listdir(work)) == ['link', 'target.txt']
    assert (work / 'target.txt').read_bytes() == b'outside scope'


def test_directory_containing_symlink_is_refused_before_any_work(work):
    make_tree(work / 'proj', {'a.txt': b'a'})
    (work / 'outside.txt').write_bytes(b'outside')
    os.symlink('../outside.txt', work / 'proj' / 'evil')
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.encrypt(str(work / 'proj'), PASSWORD)
    assert sorted(os.listdir(work)) == ['outside.txt', 'proj']
    assert sorted(os.listdir(work / 'proj')) == ['a.txt', 'evil']
    assert (work / 'outside.txt').read_bytes() == b'outside'


def test_hard_linked_original_is_encrypted_but_not_shredded(plain, work):
    os.link(plain, work / 'other-name')
    with pytest.raises(cs.DeletionError, match='hard link') as info:
        cs.encrypt(str(plain), PASSWORD)
    assert plain.read_bytes() == SECRET
    assert (work / 'other-name').read_bytes() == SECRET
    assert os.path.exists(info.value.output)


def test_special_files_are_refused(work):
    os.mkfifo(work / 'fifo')
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt(str(work / 'fifo'), PASSWORD)
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt(str(work / 'missing'), PASSWORD)
    assert os.listdir(work) == ['fifo']


# --- read-only confirmation ---------------------------------------------------------------------

def test_declining_the_read_only_prompt_changes_nothing(plain, work, monkeypatch):
    os.chmod(plain, 0o444)
    monkeypatch.setattr(cs, 'confirm', lambda prompt: False)
    with pytest.raises(cs.CryptshieldError, match='cancelled'):
        cs.encrypt(str(plain), PASSWORD)
    assert os.listdir(work) == ['doc.txt']


def test_read_only_file_can_be_processed_after_confirmation(plain, work, monkeypatch):
    os.chmod(plain, 0o444)
    monkeypatch.setattr(cs, 'confirm', lambda prompt: True)
    cs.encrypt(str(plain), PASSWORD)
    assert os.listdir(work) == ['doc.txt.encrypted']


def test_confirm_without_a_terminal_declines(monkeypatch):
    def eof(prompt):
        raise EOFError
    monkeypatch.setattr('builtins.input', eof)
    assert cs.confirm('?') is False


def test_output_is_synced_before_publication_and_directory_after(plain, work, monkeypatch):
    events = []
    real_fsync = os.fsync

    def recording_fsync(fd):
        events.append(('fsync', os.readlink(f'/proc/self/fd/{fd}')))
        return real_fsync(fd)
    real_publish = cs._publish

    def recording_publish(src, dst):
        events.append(('publish', dst))
        return real_publish(src, dst)
    real_shred = cs._shred_file

    def recording_shred(path):
        events.append(('delete', path))
        return real_shred(path)
    monkeypatch.setattr(os, 'fsync', recording_fsync)
    monkeypatch.setattr(cs, '_publish', recording_publish)
    monkeypatch.setattr(cs, '_shred_file', recording_shred)

    cs.encrypt(str(plain), PASSWORD)

    kinds = [e[0] for e in events]
    published, deleted = kinds.index('publish'), kinds.index('delete')
    assert published < deleted
    assert any('.cryptshield-' in e[1] for e in events[:published] if e[0] == 'fsync'), 'temp file synced before publication'
    assert any(e[1] == str(work) for e in events[published:deleted] if e[0] == 'fsync'), 'directory synced before deleting'


@pytest.mark.parametrize('sig', [signal.SIGHUP, signal.SIGTERM])
def test_termination_signal_removes_partial_plaintext(plain, work, monkeypatch, sig):
    # closing the terminal (SIGHUP) or `kill` must not leave partial plaintext behind
    cs.encrypt(str(plain), PASSWORD, delete=False)
    os.unlink(plain)
    enc = f'{plain}.encrypted'
    before = sorted(os.listdir(work))

    def killed(stream):
        os.kill(os.getpid(), sig)
        raise AssertionError('the signal handler must have unwound the stack')
    monkeypatch.setattr(cs, '_hash_stream', killed)
    saved = {s: signal.getsignal(s) for s in (signal.SIGHUP, signal.SIGTERM)}
    try:
        with pytest.raises(SystemExit) as info:
            cs.main(['decrypt', '--password-file', _pwfile(work), enc])
    finally:
        for s, handler in saved.items():
            signal.signal(s, handler)
    assert info.value.code == 130
    assert not leftovers(work)
    assert sorted(os.listdir(work)) == sorted(before + ['pw'])
    assert os.path.exists(enc)


def _pwfile(work):
    path = os.path.join(str(work), 'pw')
    with open(path, 'w') as f:
        f.write(PASSWORD + '\n')
    os.chmod(path, 0o600)
    return path
