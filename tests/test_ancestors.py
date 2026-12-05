"""
Literal paths may not pass through a symbolic link before their last component.

Every test runs on disposable data; the autouse containment (conftest) additionally prevents the
code under test from touching anything outside pytest's temporary directory. "Rejected before
anything happens" is proved with spies on the destructive primitives plus a snapshot of the whole
fixture (names, link targets and bytes) taken before and after.
"""
import os

import pytest

from cryptshield import cryptshield as cs
from conftest import forbid_destruction, make_tree

PW = 'pw'
ENTRY_POINTS = {
    'delete': lambda path: cs.secure_delete(path),
    'encrypt': lambda path: cs.encrypt(path, PW),
    'decrypt': lambda path: cs.decrypt(path, PW),
}


def snapshot(root):
    """Everything below root, links recorded as links (never followed)."""
    result = {}
    for directory, dirs, files in os.walk(str(root), followlinks=False):
        for name in dirs + files:
            full = os.path.join(directory, name)
            rel = os.path.relpath(full, str(root))
            if os.path.islink(full):
                result[rel] = ('link', os.readlink(full))
            elif os.path.isdir(full):
                result[rel] = ('dir',)
            else:
                with open(full, 'rb') as f:
                    result[rel] = ('file', f.read())
    return result


@pytest.fixture
def lk(tmp_path, monkeypatch):
    """
    fixture/work:    mine.txt  sub/in.txt  realdir/ordinary.txt  .hid/h.txt
                     outlink -> ../outside   sub/nested -> ../../outside
                     chain -> outlink   dangling -> nowhere
    fixture/outside: top.txt  deep/secret.txt
    """
    root = tmp_path / 'fixture'
    work, outside = root / 'work', root / 'outside'
    make_tree(work, {'mine.txt': b'mine', 'sub/in.txt': b'in', 'realdir/ordinary.txt': b'ord', '.hid/h.txt': b'h'})
    make_tree(outside, {'top.txt': b'TOP', 'deep/secret.txt': b'SECRET'})
    os.symlink('../outside', work / 'outlink')
    os.symlink('../../outside', work / 'sub' / 'nested')
    os.symlink('outlink', work / 'chain')
    os.symlink('nowhere', work / 'dangling')
    monkeypatch.chdir(work)
    return work, outside, root


class Spies:
    """Records every destructive or traversing primitive the code under test reaches."""

    def __init__(self):
        self.calls = []
        self.muted = False

    def wrap(self, label, real):
        def wrapper(*args, **kwargs):
            if not self.muted:
                self.calls.append((label, args))
            return real(*args, **kwargs)
        return wrapper

    def snap(self, root):
        """Snapshot of the fixture that the test's own walking does not count as a call."""
        self.muted = True
        try:
            return snapshot(root)
        finally:
            self.muted = False


@pytest.fixture
def spies(monkeypatch):
    spies = Spies()
    monkeypatch.setattr(cs, '_shred_file', spies.wrap('shred', cs._shred_file))
    for name in ('walk', 'scandir', 'listdir', 'unlink', 'rmdir', 'rename', 'replace', 'link', 'mkdir'):
        # wrap the real function (from the real os module), not the containment guard
        monkeypatch.setattr(cs.os, name, spies.wrap(name, getattr(os, name)))
    return spies


# ---- rejected ------------------------------------------------------------------------------------

THROUGH_LINKS = [
    'outlink/top.txt', 'outlink/deep/secret.txt', './outlink/top.txt', 'outlink//top.txt',
    'sub/nested/deep/secret.txt', 'chain/top.txt', 'chain/deep/secret.txt', 'sub/../outlink/top.txt',
    'outlink/deep/../top.txt', 'dangling/anything', 'outlink/missing.txt',
]


@pytest.mark.parametrize('entry', sorted(ENTRY_POINTS))
@pytest.mark.parametrize('path', THROUGH_LINKS)
def test_path_through_a_link_is_refused_before_anything_happens(lk, spies, entry, path):
    work, outside, root = lk
    before = spies.snap(root)
    with pytest.raises(cs.CryptshieldError, match='passes through the symbolic link'):
        ENTRY_POINTS[entry](path)
    assert spies.snap(root) == before  # nothing written, renamed, created or deleted, inside or outside
    assert spies.calls == []  # and no traversal or destructive primitive was even reached


@pytest.mark.parametrize('entry', sorted(ENTRY_POINTS))
def test_absolute_path_through_a_link_is_refused(lk, spies, entry):
    work, outside, root = lk
    before = spies.snap(root)
    for path in (f'{work}/outlink/top.txt', f'{work}/sub/nested/deep/secret.txt', f'{work}/chain/top.txt'):
        with pytest.raises(cs.CryptshieldError, match='passes through the symbolic link'):
            ENTRY_POINTS[entry](path)
    assert spies.snap(root) == before and spies.calls == []


def test_a_link_to_the_root_cannot_be_used_as_an_ancestor(lk, monkeypatch):
    # the link points at the real "/": every destructive or traversing primitive is a failing stub for
    # the duration, so nothing real can be reached even if the product let the path through
    work, outside, root = lk
    os.symlink('/', work / 'rootlink')
    before = snapshot(root)
    with monkeypatch.context() as stubs:
        forbid_destruction(stubs)
        for entry in ENTRY_POINTS.values():
            with pytest.raises(cs.CryptshieldError, match='passes through the symbolic link'):
                entry('rootlink/etc/hostname')
    assert snapshot(root) == before


def test_batch_with_one_bad_path_deletes_nothing(lk, spies):
    work, outside, root = lk
    before = spies.snap(root)
    with pytest.raises(cs.CryptshieldError, match='passes through'):
        cs.secure_delete('mine.txt', 'sub/in.txt', 'outlink/top.txt')
    assert spies.snap(root) == before and spies.calls == []


def test_glob_targets_get_the_same_check(lk, spies):
    work, outside, root = lk
    before = spies.snap(root)
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.secure_delete('mine.txt', 'outlink/*.txt', glob_patterns=True)
    with pytest.raises(cs.CryptshieldError, match='passes through'):
        cs.secure_delete('mine.txt', 'outlink/top.txt', glob_patterns=True)  # literal pattern, same rule
    assert spies.snap(root) == before and spies.calls == []


@pytest.mark.parametrize('command', ['delete', 'encrypt', 'decrypt'])
def test_cli_reports_the_refusal_with_exit_status_1(lk, spies, capsys, command):
    work, outside, root = lk
    before = spies.snap(root)
    argv = [command, '--', 'outlink/top.txt'] + ([] if command == 'delete' else [PW])
    with pytest.raises(SystemExit) as info:
        cs.main(argv)
    assert info.value.code == 1
    assert 'passes through the symbolic link' in capsys.readouterr().err
    assert spies.snap(root) == before and spies.calls == []


# ---- errors are reported, never guessed ----------------------------------------------------------

def test_missing_paths_are_reported_as_missing(lk):
    with pytest.raises(cs.DeletionError, match='does not exist'):
        cs.secure_delete('nowhere/x.txt')
    with pytest.raises(cs.DeletionError, match='does not exist'):
        cs.secure_delete('mine.txt/x')  # an ordinary file used as a directory
    for entry in ('encrypt', 'decrypt'):
        for path in ('nowhere/x.txt', 'mine.txt/x'):
            with pytest.raises(cs.CryptshieldError, match='not a valid'):
                ENTRY_POINTS[entry](path)


def test_unexaminable_component_is_refused_not_ignored(lk):
    work, outside, root = lk
    if os.geteuid() == 0:
        pytest.skip('root can examine everything')
    (work / 'locked' / 'inner').mkdir(parents=True)
    os.chmod(work / 'locked', 0)
    try:
        for entry in ENTRY_POINTS.values():
            with pytest.raises(cs.CryptshieldError, match='Cannot examine'):
                entry('locked/inner/file.txt')
    finally:
        os.chmod(work / 'locked', 0o700)


# ---- still allowed -------------------------------------------------------------------------------

@pytest.mark.parametrize('name', ['outlink', 'outlink/', 'sub/nested', 'sub/nested/', 'chain', 'dangling', './outlink'])
def test_a_link_itself_can_still_be_deleted_without_touching_its_target(lk, name):
    work, outside, root = lk
    before = snapshot(outside)
    cs.secure_delete(name)
    assert not os.path.lexists(work / name.rstrip('/').removeprefix('./'))
    assert snapshot(outside) == before


def test_absolute_path_of_a_link_itself_can_be_deleted(lk):
    work, outside, root = lk
    before = snapshot(outside)
    cs.secure_delete(f'{work}/outlink', f'{work}/sub/nested')
    assert not os.path.lexists(work / 'outlink') and not os.path.lexists(work / 'sub' / 'nested')
    assert snapshot(outside) == before


@pytest.mark.parametrize('entry', ['encrypt', 'decrypt'])
def test_a_link_itself_is_still_refused_by_encrypt_and_decrypt(lk, entry):
    for name in ('outlink', 'dangling'):
        with pytest.raises(cs.CryptshieldError, match='is a symbolic link'):
            ENTRY_POINTS[entry](name)


@pytest.mark.parametrize('name', [
    'mine.txt', './mine.txt', 'sub/in.txt', './sub/in.txt', 'sub/../mine.txt', 'sub//in.txt',
    '.hid/h.txt', 'realdir/ordinary.txt', 'realdir', 'realdir/', 'sub/', '.hid',
])
def test_ordinary_files_and_directories_are_still_deleted(lk, name):
    work, outside, root = lk
    before = snapshot(outside)
    cs.secure_delete(name)
    assert not os.path.lexists(os.path.normpath(work / name))
    assert snapshot(outside) == before
    assert (work / 'mine.txt').exists() or name.startswith(('mine', './mine', 'sub/../mine'))


def test_absolute_ordinary_paths_still_work(lk):
    work, outside, root = lk
    cs.secure_delete(f'{work}/sub/in.txt', f'{work}/realdir')
    assert not os.path.lexists(work / 'sub' / 'in.txt') and not os.path.lexists(work / 'realdir')


def test_encrypt_and_decrypt_still_work_below_ordinary_directories(lk):
    work, outside, root = lk
    out = cs.encrypt('realdir/ordinary.txt', PW)
    assert out == 'realdir/ordinary.txt.encrypted' and not (work / 'realdir' / 'ordinary.txt').exists()
    assert cs.decrypt('realdir/ordinary.txt.encrypted', PW) == ['realdir/ordinary.txt']
    assert (work / 'realdir' / 'ordinary.txt').read_bytes() == b'ord'
    out = cs.encrypt(f'{work}/realdir', PW)
    assert out.endswith('realdir.zipencrypted')
    assert cs.decrypt(f'{work}/realdir.zipencrypted', PW)
    assert (work / 'realdir' / 'ordinary.txt').read_bytes() == b'ord'


def test_only_written_components_are_examined_not_the_way_to_the_current_directory(lk):
    # the working directory itself was reached through a link: relative names are unaffected,
    # because no component of the path "top.txt" is a link
    work, outside, root = lk
    os.chdir(work / 'outlink')
    cs.secure_delete('top.txt')
    assert not os.path.lexists(outside / 'top.txt')  # it is the physical directory's own file


def test_control_the_spies_and_the_snapshot_do_detect_real_activity(lk, spies):
    """Without this, "nothing was reached / nothing changed" above could be vacuously true."""
    work, outside, root = lk
    before = spies.snap(root)
    cs.secure_delete('realdir/ordinary.txt')  # an ordinary, allowed deletion inside the fixture
    assert ('shred', ('realdir/ordinary.txt',)) in spies.calls
    assert spies.snap(root) != before
    spies.calls.clear()
    cs.secure_delete('sub')  # a directory: traversal primitives are recorded too
    assert {label for label, _ in spies.calls} >= {'walk', 'rmdir'}
