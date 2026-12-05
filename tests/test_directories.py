"""Directory encryption/decryption, archive hardening and exact-scope deletion."""
import os
import stat
import time

import pytest

from cryptshield import cryptshield as cs
from conftest import PASSWORD, leftovers, make_tree, tree, write_archive

CONTENT = {
    'a.txt': b'alpha',
    'sub/b.txt': b'beta' * 1000,
    'sub/deeper/c.bin': os.urandom(3000),
    'empty/': None,
    'ünï cødé/file with spaces.txt': b'unicode',
    '-leading hyphen': b'dash',
}


@pytest.fixture
def proj(work):
    make_tree(work / 'proj', CONTENT)
    return work / 'proj'


def expected_tree():
    snap = {}
    for rel, data in CONTENT.items():
        rel = rel.rstrip('/')
        parts = rel.split('/')
        for i in range(1, len(parts)):
            snap['/'.join(parts[:i])] = None
        snap[rel] = data
    return snap


# --- round trip ------------------------------------------------------------------------

def test_directory_round_trip(proj, work):
    before = tree(proj)
    out = cs.encrypt(str(proj), PASSWORD)
    assert out == str(proj) + '.zipencrypted'
    assert os.listdir(work) == ['proj.zipencrypted']
    assert cs.decrypt(out, PASSWORD) == [str(proj)]
    assert os.listdir(work) == ['proj']
    assert tree(proj) == before == expected_tree()


def test_modes_and_mtimes_survive(work, monkeypatch):
    monkeypatch.setattr(cs, 'confirm', lambda prompt: True)  # contains a read-only file
    make_tree(work / 'proj', {'run.sh': b'#!/bin/sh', 'ro.txt': b'x', 'priv.txt': b'x', 'd/': None})
    os.chmod(work / 'proj' / 'run.sh', 0o755)
    os.chmod(work / 'proj' / 'ro.txt', 0o444)
    os.chmod(work / 'proj' / 'priv.txt', 0o600)
    os.chmod(work / 'proj' / 'd', 0o750)
    old = time.time() - 86400 * 400
    os.utime(work / 'proj' / 'ro.txt', (old, old))
    cs.encrypt(str(work / 'proj'), PASSWORD)
    cs.decrypt(str(work / 'proj.zipencrypted'), PASSWORD)
    modes = {n: stat.S_IMODE(os.stat(work / 'proj' / n).st_mode) for n in ('run.sh', 'ro.txt', 'priv.txt', 'd')}
    assert modes == {'run.sh': 0o755, 'ro.txt': 0o444, 'priv.txt': 0o600, 'd': 0o750}
    assert abs(os.stat(work / 'proj' / 'ro.txt').st_mtime - old) <= 2


def test_trailing_slash_and_relative_paths(proj, work):
    out = cs.encrypt('proj/', PASSWORD, delete=False)
    assert os.path.basename(out) == 'proj.zipencrypted'
    assert os.path.dirname(out) == str(work)


def test_encrypting_current_directory_by_dot_is_refused(proj, work, monkeypatch):
    # "." names the directory indirectly (and would delete the working directory)
    monkeypatch.chdir(proj)
    before = tree(proj)
    with pytest.raises(cs.CryptshieldError, match=r'ends in "\."'):
        cs.encrypt('.', PASSWORD, delete=False)
    assert not os.path.exists(work / 'proj.zipencrypted')
    assert tree(proj) == before


def test_existing_zip_is_never_reused_or_modified(proj, work):
    (work / 'proj.zip').write_bytes(b'someone elses archive')
    cs.encrypt(str(proj), PASSWORD)
    assert (work / 'proj.zip').read_bytes() == b'someone elses archive'
    assert sorted(os.listdir(work)) == ['proj.zip', 'proj.zipencrypted']


def test_existing_directory_destination_is_never_overwritten(proj, work):
    cs.encrypt(str(proj), PASSWORD)
    make_tree(work / 'proj', {'mine.txt': b'keep me'})
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.decrypt(str(work / 'proj.zipencrypted'), PASSWORD)
    assert tree(work / 'proj') == {'mine.txt': b'keep me'}
    assert sorted(os.listdir(work)) == ['proj', 'proj.zipencrypted']


def test_existing_empty_directory_destination_is_never_replaced(proj, work):
    cs.encrypt(str(proj), PASSWORD)
    os.mkdir(work / 'proj')
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.decrypt(str(work / 'proj.zipencrypted'), PASSWORD)
    assert os.listdir(work / 'proj') == []


@pytest.mark.parametrize('renameat2', [True, False])
def test_directory_publication_race(proj, work, monkeypatch, renameat2):
    cs.encrypt(str(proj), PASSWORD)
    if not renameat2:
        monkeypatch.setattr(cs, '_renameat2_noreplace',
                            lambda s, d: (_ for _ in ()).throw(cs._NoReplaceUnsupported()))
    real = cs._publish

    def racing(src, dst):
        os.mkdir(dst)  # someone creates an empty directory at the last moment
        return real(src, dst)
    monkeypatch.setattr(cs, '_publish', racing)
    with pytest.raises(cs.CryptshieldError, match='already exists'):
        cs.decrypt(str(work / 'proj.zipencrypted'), PASSWORD)
    assert os.listdir(work / 'proj') == []
    assert (work / 'proj.zipencrypted').exists()
    assert not leftovers(work)


def test_extraction_goes_next_to_the_encrypted_file_not_cwd(proj, work, tmp_path, monkeypatch):
    cs.encrypt(str(proj), PASSWORD)
    elsewhere = tmp_path / 'elsewhere'
    elsewhere.mkdir()
    monkeypatch.chdir(elsewhere)
    cs.decrypt(str(work / 'proj.zipencrypted'), PASSWORD)
    assert os.listdir(elsewhere) == []
    assert tree(work / 'proj') == expected_tree()


# --- failures keep the directory --------------------------------------------------------

def test_compression_failure_never_touches_the_directory(proj, work, monkeypatch):
    before = tree(proj)

    def failing(*a, **k):
        raise OSError(28, 'No space left on device')
    monkeypatch.setattr(cs, '_write_tree', failing)
    with pytest.raises(OSError):
        cs.encrypt(str(proj), PASSWORD)
    assert os.listdir(work) == ['proj'] and tree(proj) == before


def test_archive_verification_failure_never_deletes(proj, work, monkeypatch):
    before = tree(proj)

    def failing(*a, **k):
        raise cs.CryptshieldError('Verification failed: forced')
    monkeypatch.setattr(cs, '_verify_archive_output', failing)
    with pytest.raises(cs.CryptshieldError):
        cs.encrypt(str(proj), PASSWORD)
    assert os.listdir(work) == ['proj'] and tree(proj) == before


def test_file_modified_while_being_read_aborts_without_output(proj, work, monkeypatch):
    real = cs._open_regular

    def edit_after_open(path):
        handle = real(path)
        if path.endswith('a.txt'):
            with open(path, 'ab') as f:
                f.write(b' changed during compression')
        return handle
    monkeypatch.setattr(cs, '_open_regular', edit_after_open)
    with pytest.raises(cs.CryptshieldError, match='modified while'):
        cs.encrypt(str(proj), PASSWORD)
    assert os.listdir(work) == ['proj']
    assert (proj / 'a.txt').read_bytes() == b'alpha changed during compression'
    assert (proj / 'sub' / 'b.txt').exists()


def hook_after_publish(monkeypatch, action):
    real = cs._publish

    def wrapper(src, dst):
        real(src, dst)
        action()
    monkeypatch.setattr(cs, '_publish', wrapper)


@pytest.mark.parametrize('change', ['add', 'modify', 'remove', 'replace_with_symlink'])
def test_directory_changed_after_archiving_is_not_deleted_at_all(proj, work, monkeypatch, change):
    def action():
        if change == 'add':
            (proj / 'new.txt').write_bytes(b'added later, not in the archive')
        elif change == 'modify':
            (proj / 'a.txt').write_bytes(b'modified later')
        elif change == 'remove':
            os.unlink(proj / 'a.txt')
        else:
            os.unlink(proj / 'a.txt')
            target = work.parent / 'link-target.txt'  # a disposable file, never a real system file
            target.write_bytes(b'target')
            os.symlink(target, proj / 'a.txt')
    hook_after_publish(monkeypatch, action)
    with pytest.raises(cs.DeletionError) as info:
        cs.encrypt(str(proj), PASSWORD)
    assert os.path.exists(info.value.output)
    after = tree(proj)
    for rel in expected_tree():  # nothing that existed was removed or shredded
        if rel == 'a.txt' and change in ('remove', 'replace_with_symlink'):
            continue
        assert rel in after


def test_file_added_while_deleting_survives(proj, work, monkeypatch):
    real = cs._shred_file
    state = {'done': False}

    def add_extra(path):
        if not state['done']:
            state['done'] = True
            (proj / 'sub' / 'late.txt').write_bytes(b'added mid-deletion')
        return real(path)
    monkeypatch.setattr(cs, '_shred_file', add_extra)
    with pytest.raises(cs.DeletionError) as info:
        cs.encrypt(str(proj), PASSWORD)
    assert (proj / 'sub' / 'late.txt').read_bytes() == b'added mid-deletion'
    assert os.path.exists(info.value.output)


def test_partial_deletion_failure_is_reported_and_output_covers_everything(proj, work, monkeypatch):
    real = cs._shred_file

    def flaky(path):
        if path.endswith('b.txt'):
            raise cs.CryptshieldError('cannot shred b.txt')
        return real(path)
    monkeypatch.setattr(cs, '_shred_file', flaky)
    with pytest.raises(cs.DeletionError) as info:
        cs.encrypt(str(proj), PASSWORD)
    err = info.value
    assert any(p.endswith('b.txt') for p, _ in err.failures)
    assert (proj / 'sub' / 'b.txt').exists()
    assert not (proj / 'a.txt').exists()
    # the published archive is complete regardless of the partial deletion
    work_out = work / 'restore'
    work_out.mkdir()
    os.rename(err.output, work_out / 'proj.zipencrypted')
    os.rename(proj, work / 'orig')
    cs.decrypt(str(work_out / 'proj.zipencrypted'), PASSWORD, delete=False)
    assert tree(work_out / 'proj') == expected_tree()


def test_directory_with_hard_linked_file_is_not_deleted(proj, work):
    os.link(proj / 'a.txt', work / 'a-second-name')
    with pytest.raises(cs.DeletionError, match='hard links'):
        cs.encrypt(str(proj), PASSWORD)
    assert tree(proj) == expected_tree()
    assert (work / 'a-second-name').read_bytes() == b'alpha'


def test_fifo_inside_directory_is_refused(proj, work):
    os.mkfifo(proj / 'pipe')
    with pytest.raises(cs.CryptshieldError, match='special file'):
        cs.encrypt(str(proj), PASSWORD)
    assert 'proj.zipencrypted' not in os.listdir(work)


# --- recursive decrypt ------------------------------------------------------------------

def test_decrypting_a_directory_handles_only_encrypted_files(work):
    make_tree(work / 'box', {'keep.txt': b'plain', 'one.txt': b'1', 'inner/two.txt': b'2'})
    cs.encrypt(str(work / 'box' / 'one.txt'), PASSWORD)
    cs.encrypt(str(work / 'box' / 'inner' / 'two.txt'), PASSWORD)
    result = cs.decrypt(str(work / 'box'), PASSWORD)
    assert sorted(os.path.basename(p) for p in result) == ['one.txt', 'two.txt']
    assert tree(work / 'box') == {'keep.txt': b'plain', 'one.txt': b'1', 'inner': None, 'inner/two.txt': b'2'}


def test_recursive_decrypt_reports_failures_but_continues(work):
    make_tree(work / 'box', {'good.txt': b'g', 'bad.txt': b'b'})
    cs.encrypt(str(work / 'box' / 'good.txt'), PASSWORD)
    cs.encrypt(str(work / 'box' / 'bad.txt'), 'another password')
    with pytest.raises(cs.CryptshieldError, match='1 file'):
        cs.decrypt(str(work / 'box'), PASSWORD)
    assert tree(work / 'box') == {'good.txt': b'g', 'bad.txt.encrypted': (work / 'box' / 'bad.txt.encrypted').read_bytes()}


def test_file_without_known_suffix_is_not_guessed(work):
    (work / 'blob').write_bytes(cs.encrypt_text('x', PASSWORD))
    with pytest.raises(cs.CryptshieldError, match='refusing to guess'):
        cs.decrypt(str(work / 'blob'), PASSWORD)
    assert os.listdir(work) == ['blob']


def test_suffix_is_removed_only_at_the_end(work):
    make_tree(work / 'x.encrypted.d', {'f.txt': b'1'})
    (work / 'x.encrypted.d' / 'f.txt').rename(work / 'x.encrypted.d' / 'a.encrypted.txt')
    cs.encrypt(str(work / 'x.encrypted.d' / 'a.encrypted.txt'), PASSWORD)
    cs.decrypt(str(work / 'x.encrypted.d' / 'a.encrypted.txt.encrypted'), PASSWORD)
    assert os.listdir(work / 'x.encrypted.d') == ['a.encrypted.txt']


# --- malicious archives --------------------------------------------------------------------

LNK = stat.S_IFLNK << 16 | 0o777 << 16 & 0xFFFF0000
DEV = stat.S_IFCHR << 16
DIR = stat.S_IFDIR << 16 | 0o755 << 16
GOOD = ('top/ok.txt', b'fine')

BAD_ARCHIVES = {
    'parent traversal': [('top/', b'', DIR), ('top/../../evil.txt', b'pwned')],
    'traversal from top': [('../evil.txt', b'pwned')],
    'absolute path': [('/tmp/evil.txt', b'pwned')],
    'absolute top': [('/top/ok.txt', b'pwned')],
    'dot component': [('top/./x.txt', b'x')],
    'empty component': [('top//x.txt', b'x')],
    'symlink entry': [('top/', b'', DIR), ('top/link', b'/etc/passwd', LNK)],
    'device entry': [('top/', b'', DIR), ('top/dev', b'', DEV)],
    'duplicate entries': [('top/', b'', DIR), ('top/a.txt', b'1'), ('top/a.txt', b'2')],
    'two top-level entries': [('top/a.txt', b'1'), ('other/b.txt', b'2')],
    'top-level file': [('single.txt', b'x')],
    'file and directory clash': [('top/a', b'file'), ('top/a/b.txt', b'under file')],
    'directory then file clash': [('top/a/b.txt', b'under'), ('top/a', b'file')],
}


@pytest.mark.filterwarnings('ignore:Duplicate name')
@pytest.mark.parametrize('v2', [True, False], ids=['v2', 'legacy'])
@pytest.mark.parametrize('name', list(BAD_ARCHIVES))
def test_malicious_archives_are_rejected_without_side_effects(work, name, v2):
    arch = work / 'bad.zipencrypted'
    write_archive(arch, BAD_ARCHIVES[name], v2=v2)
    snapshot = arch.read_bytes()
    victim = work.parent / 'evil.txt'
    with pytest.raises(cs.CryptshieldError):
        cs.decrypt(str(arch), PASSWORD)  # delete=True by default
    assert os.listdir(work) == ['bad.zipencrypted']  # nothing extracted, no staging left
    assert arch.read_bytes() == snapshot  # the encrypted file is preserved
    assert not victim.exists() and not os.path.exists('/tmp/evil.txt') and not os.path.exists('/evil.txt')


def test_extracted_plaintext_is_only_reachable_through_a_private_staging_directory(work, monkeypatch):
    # Extracted members get the modes recorded in the archive (here a loose 0666 file) inside the
    # staging directory, so what keeps the plaintext private until publication is that directory: 0700.
    old = os.umask(0)  # the loosest case
    try:
        write_archive(work / 'p.zipencrypted', [('top/open.txt', b'PLAINTEXT', 0o100666 << 16)])
        seen = []
        real = cs._publish

        def publishing(src, dst):
            staging = os.path.dirname(src)
            seen.append((os.path.basename(staging), stat.S_IMODE(os.stat(staging).st_mode),
                         stat.S_IMODE(os.stat(os.path.join(src, 'open.txt')).st_mode)))
            return real(src, dst)
        monkeypatch.setattr(cs, '_publish', publishing)
        cs.decrypt(str(work / 'p.zipencrypted'), PASSWORD)
    finally:
        os.umask(old)
    (name, staging_mode, member_mode), = seen
    assert name.startswith('.cryptshield-') and staging_mode == 0o700  # the container is private
    assert member_mode == 0o666  # the member itself is not what protects it...
    # ...and after publication it keeps the archive's mode: the umask is not applied to archive members
    assert stat.S_IMODE(os.stat(work / 'top' / 'open.txt').st_mode) == 0o666
    assert not leftovers(work)


def test_too_many_entries_is_rejected(work, monkeypatch):
    monkeypatch.setattr(cs, 'MAX_ARCHIVE_ENTRIES', 2)
    write_archive(work / 'a.zipencrypted', [('t/1', b'1'), ('t/2', b'2'), ('t/3', b'3')])
    with pytest.raises(cs.CryptshieldError, match='too many'):
        cs.decrypt(str(work / 'a.zipencrypted'), PASSWORD)
    assert os.listdir(work) == ['a.zipencrypted']


def test_archive_that_is_not_a_zip_is_rejected(work):
    import io
    out = io.BytesIO()
    enc = cs._StreamEncryptor(out, PASSWORD)
    enc.write(b'this is not a zip file')
    enc.finish()
    (work / 'n.zipencrypted').write_bytes(out.getvalue())
    with pytest.raises(cs.CryptshieldError, match='not a valid archive'):
        cs.decrypt(str(work / 'n.zipencrypted'), PASSWORD)
    assert os.listdir(work) == ['n.zipencrypted']


def test_well_formed_foreign_archive_without_directory_entries_is_accepted(work):
    write_archive(work / 'ok.zipencrypted', [('top/x/y.txt', b'deep'), GOOD])
    cs.decrypt(str(work / 'ok.zipencrypted'), PASSWORD)
    assert tree(work / 'top') == {'x': None, 'x/y.txt': b'deep', 'ok.txt': b'fine'}


def test_extraction_failure_midway_leaves_nothing_behind(work, monkeypatch):
    write_archive(work / 'ok.zipencrypted', [('top/a.txt', b'a'), ('top/b.txt', b'b')])
    real = cs._fsync_file
    calls = {'n': 0}

    def failing(fileobj):
        calls['n'] += 1
        if calls['n'] == 2:
            raise OSError(5, 'I/O error')
        return real(fileobj)
    monkeypatch.setattr(cs, '_fsync_file', failing)
    with pytest.raises(OSError):
        cs.decrypt(str(work / 'ok.zipencrypted'), PASSWORD)
    assert os.listdir(work) == ['ok.zipencrypted']


# --- secure_delete on directories ----------------------------------------------------------------

def test_secure_delete_removes_exactly_the_directory(proj, work):
    (work / 'neighbour.txt').write_bytes(b'stay')
    deleted = cs.secure_delete(str(proj))
    assert sorted(os.listdir(work)) == ['neighbour.txt']
    assert str(proj) in deleted
    assert len(deleted) == len(expected_tree()) + 1


def test_symlinked_directory_with_trailing_slash_is_refused(work, tmp_path):
    outside = tmp_path / 'outdir'
    make_tree(outside, {'x.txt.encrypted': b'junk', 'y.txt': b'y'})
    os.symlink(outside, work / 'lnk')
    for func in (lambda: cs.encrypt('lnk/', 'pw'), lambda: cs.decrypt('lnk/', 'pw')):
        with pytest.raises(cs.CryptshieldError, match='symbolic link'):
            func()
    assert tree(outside) == {'x.txt.encrypted': b'junk', 'y.txt': b'y'}
