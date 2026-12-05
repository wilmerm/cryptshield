"""secure_delete: literal paths, explicit globs, links, failure propagation."""
import os

import pytest

from cryptshield import cryptshield as cs
from conftest import forbid_destruction, make_tree, tree

TRICKY_NAMES = ['a*.txt', '[ab].txt', '-rf', '-n', 'sp ace.txt', "x'; touch pwned; '.txt", '$(touch pwned2).txt', 'new\nline.txt', '~', '*']


@pytest.fixture
def decoys(work):
    """Files a wildcard would hit if names were interpreted as patterns."""
    for name in ('aXYZ.txt', 'a.txt', 'b.txt', 'other', 'rf'):
        (work / name).write_bytes(b'decoy ' + name.encode())
    return {n: (work / n).read_bytes() for n in os.listdir(work)}


@pytest.mark.parametrize('name', TRICKY_NAMES)
def test_literal_names_delete_exactly_that_file(work, decoys, name):
    (work / name).write_bytes(b'target')
    assert cs.secure_delete(name) == [name]
    assert not os.path.lexists(name)
    assert {n: (work / n).read_bytes() for n in os.listdir(work)} == decoys
    assert not (work / 'pwned').exists() and not (work / 'pwned2').exists()


def test_literal_name_that_looks_like_a_pattern_does_not_match_others(work, decoys):
    with pytest.raises(cs.DeletionError, match='does not exist'):
        cs.secure_delete('a*.txt')  # no such literal file, decoys must survive
    assert {n: (work / n).read_bytes() for n in os.listdir(work)} == decoys


def test_tilde_is_not_expanded(work, monkeypatch):
    home = work / 'home'
    home.mkdir()
    (home / 'precious').write_bytes(b'x')
    monkeypatch.setenv('HOME', str(home))
    with pytest.raises(cs.DeletionError):
        cs.secure_delete('~/precious')
    assert (home / 'precious').exists()


def test_explicit_glob_expands_and_requires_a_match(work, decoys):
    deleted = cs.secure_delete('a*.txt', glob_patterns=True)
    assert sorted(deleted) == ['a.txt', 'aXYZ.txt']
    assert sorted(os.listdir(work)) == ['b.txt', 'other', 'rf']
    with pytest.raises(cs.CryptshieldError, match='No path matches'):
        cs.secure_delete('zzz*', glob_patterns=True)


def test_glob_does_not_match_hidden_files_like_a_shell(work):
    (work / '.hidden').write_bytes(b'x')
    (work / 'shown').write_bytes(b'x')
    cs.secure_delete('*', glob_patterns=True)
    assert os.listdir(work) == ['.hidden']


def test_missing_path_is_an_error_but_others_are_still_deleted(work):
    (work / 'real').write_bytes(b'x')
    with pytest.raises(cs.DeletionError) as info:
        cs.secure_delete('missing', 'real')
    assert not (work / 'real').exists()
    assert info.value.failures[0][0] == 'missing'
    assert info.value.deleted == ['real']


# --- links ---------------------------------------------------------------------------------

def test_symlink_to_file_removes_only_the_link(work, tmp_path):
    outside = tmp_path / 'outside.txt'
    outside.write_bytes(b'outside data')
    os.symlink(outside, work / 'link')
    cs.secure_delete('link')
    assert not os.path.lexists(work / 'link')
    assert outside.read_bytes() == b'outside data'


def test_symlink_to_directory_does_not_follow(work, tmp_path):
    outside = tmp_path / 'outdir'
    make_tree(outside, {'keep.txt': b'keep', 'sub/keep2.txt': b'keep2'})
    os.symlink(outside, work / 'dirlink')
    cs.secure_delete('dirlink')
    assert tree(outside) == {'keep.txt': b'keep', 'sub': None, 'sub/keep2.txt': b'keep2'}
    assert not os.path.lexists(work / 'dirlink')


def test_symlinks_inside_deleted_directory_are_not_followed(work, tmp_path):
    outside = tmp_path / 'outdir'
    make_tree(outside, {'keep.txt': b'keep'})
    (tmp_path / 'outfile').write_bytes(b'out')
    make_tree(work / 'd', {'inner.txt': b'inner'})
    os.symlink(outside, work / 'd' / 'dir-link')
    os.symlink(tmp_path / 'outfile', work / 'd' / 'file-link')
    cs.secure_delete('d')
    assert not os.path.lexists(work / 'd')
    assert (outside / 'keep.txt').read_bytes() == b'keep'
    assert (tmp_path / 'outfile').read_bytes() == b'out'


def test_hard_linked_file_is_refused(work):
    (work / 'one').write_bytes(b'shared data')
    os.link(work / 'one', work / 'two')
    with pytest.raises(cs.DeletionError, match='hard links'):
        cs.secure_delete('one')
    assert (work / 'one').read_bytes() == (work / 'two').read_bytes() == b'shared data'


def test_special_file_is_refused(work):
    os.mkfifo(work / 'pipe')
    with pytest.raises(cs.DeletionError):
        cs.secure_delete('pipe')
    assert os.path.lexists(work / 'pipe')


# --- failure propagation -----------------------------------------------------------------------

def test_failures_are_propagated_with_accurate_accounting(work, monkeypatch):
    make_tree(work / 'd', {'ok1': b'1', 'bad': b'2', 'ok2': b'3'})
    real = cs._shred_file

    def flaky(path):
        if path.endswith('bad'):
            raise cs.CryptshieldError('boom')
        return real(path)
    monkeypatch.setattr(cs, '_shred_file', flaky)
    with pytest.raises(cs.DeletionError) as info:
        cs.secure_delete('d')
    err = info.value
    assert sorted(os.path.basename(p) for p in err.deleted) == ['ok1', 'ok2']
    failed = sorted(os.path.basename(p) for p, _ in err.failures)
    assert failed == ['bad', 'd']  # the directory cannot be removed while 'bad' remains
    assert os.listdir(work / 'd') == ['bad']


def test_unreadable_directory_is_reported(work):
    make_tree(work / 'd', {'f': b'1'})
    os.chmod(work / 'd', 0o000)
    try:
        if os.access(work / 'd', os.R_OK):
            pytest.skip('running with privileges that ignore permissions')
        with pytest.raises(cs.DeletionError):
            cs.secure_delete('d')
    finally:
        os.chmod(work / 'd', 0o755)
    assert (work / 'd' / 'f').exists()


def test_returned_paths_are_exactly_what_was_removed(work):
    make_tree(work / 'd', {'x': b'1', 's/y': b'2'})
    (work / 'single').write_bytes(b'3')
    deleted = cs.secure_delete('single', 'd')
    assert sorted(deleted) == sorted(['single', 'd', os.path.join('d', 'x'), os.path.join('d', 's'), os.path.join('d', 's', 'y')])


def test_docstring_documents_the_limits_of_shred():
    doc = cs.secure_delete.__doc__
    for word in ('SSD', 'copy-on-write', 'snapshots', 'best-effort'):
        assert word in doc


def test_symlink_to_directory_with_trailing_slash_is_not_followed(work, tmp_path):
    # shell tab-completion appends "/" to symlinked directories
    outside = tmp_path / 'outdir'
    make_tree(outside, {'keep.txt': b'keep'})
    os.symlink(outside, work / 'dirlink')
    cs.secure_delete('dirlink/')
    assert (outside / 'keep.txt').read_bytes() == b'keep'
    assert not os.path.lexists(work / 'dirlink')


def test_trailing_slash_on_a_real_directory_still_works(work):
    make_tree(work / 'd', {'a.txt': b'a'})
    cs.secure_delete('d/')
    assert not os.path.lexists(work / 'd')


@pytest.mark.parametrize('func', ['secure_delete', 'encrypt', 'decrypt'])
def test_empty_path_is_refused_and_never_becomes_the_root(work, monkeypatch, func):
    def forbidden(*a, **k):
        raise AssertionError('must not touch the filesystem for an empty path')
    monkeypatch.setattr(cs.os, 'walk', forbidden)
    monkeypatch.setattr(cs, '_shred_file', forbidden)
    args = ('',) if func == 'secure_delete' else ('', 'pw')
    with pytest.raises(cs.CryptshieldError, match='empty path'):
        getattr(cs, func)(*args)


def test_cli_delete_empty_argument_is_an_error(work):
    with pytest.raises(SystemExit) as info:
        cs.main(['delete', ''])
    assert info.value.code == 1


ROOT_ALIASES = ['/', '//', '///', '/.', '/..', '/./', '/../', '/tmp/..', '/bin/.', '/usr/bin/../..']
DOT_PATHS = ['.', '..', './', '../', 'sub/.', 'sub/..', 'sub/./', 'sub/..//']


def _all_entry_points(path):
    return [
        lambda: cs.secure_delete(path),
        lambda: cs.secure_delete(path, 'ignored-because-first-fails'),
        lambda: cs.encrypt(path, 'pw'),
        lambda: cs.decrypt(path, 'pw'),
    ]


@pytest.mark.parametrize('path', ROOT_ALIASES + DOT_PATHS + [''])
def test_root_aliases_dot_paths_and_empty_are_refused_before_any_work(no_destruction, path):
    for call in _all_entry_points(path):
        with pytest.raises(cs.CryptshieldError):
            call()


@pytest.mark.parametrize('path', ROOT_ALIASES + DOT_PATHS)
def test_cli_refuses_them_with_error_status(no_destruction, path):
    with pytest.raises(SystemExit) as info:
        cs.main(['delete', '--', path])
    assert info.value.code == 1


def test_root_alias_by_inode_is_refused(work, monkeypatch, no_destruction):
    # a bind mount of "/" has the same device and inode but any name
    alias = str(work / 'rootmount')
    real = os.lstat

    def lstat(p, *a, **k):
        return real('/') if p == alias else real(p, *a, **k)
    monkeypatch.setattr(cs.os, 'lstat', lstat)
    with pytest.raises(cs.CryptshieldError, match='filesystem root'):
        cs.secure_delete(alias)
    with pytest.raises(cs.CryptshieldError, match='filesystem root'):
        cs.decrypt(alias, 'pw')


def test_glob_expansion_cannot_smuggle_in_a_forbidden_target(work, monkeypatch, no_destruction):
    # whatever the pattern expands to is validated before the first deletion
    monkeypatch.setattr(cs, 'expand_glob', lambda patterns: ['ok.txt', '/.', 'other.txt'])
    with pytest.raises(cs.CryptshieldError, match='ends in'):
        cs.secure_delete('*', glob_patterns=True)


def test_glob_with_a_forbidden_match_deletes_nothing(work):
    (work / 'keep.txt').write_bytes(b'k')
    (work / 'sub').mkdir()
    with pytest.raises(cs.CryptshieldError):
        cs.secure_delete('keep.txt', 'sub/..')
    assert (work / 'keep.txt').read_bytes() == b'k'  # the valid target was not touched either


def test_symlink_to_root_is_only_unlinked_never_followed(work, monkeypatch):
    os.symlink('/', work / 'rootlink')
    # every destructive or traversing primitive is a failing stub; the single permitted call is a recorder,
    # so nothing real can happen to "/" whatever the product decides
    forbid_destruction(monkeypatch)
    shredded = []
    monkeypatch.setattr(cs, '_shred_file', lambda p: shredded.append(p))
    cs.secure_delete('rootlink/')  # trailing slash must still mean the link itself
    assert shredded == ['rootlink']
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.encrypt('rootlink', 'pw')
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.decrypt('rootlink/', 'pw')


def test_missing_and_dangling_paths_are_reported_not_skipped(work):
    os.symlink('nowhere', work / 'dangling')
    with pytest.raises(cs.DeletionError):
        cs.secure_delete('missing.txt')
    cs.secure_delete('dangling')  # a dangling link is removed as a link
    assert not os.path.lexists(work / 'dangling')


@pytest.mark.parametrize('name', ['.hidden', '..hidden', '...', '.a.b', 'x.', 'dir.d'])
def test_ordinary_names_that_resemble_dots_remain_valid(work, name):
    (work / name).write_bytes(b'data')
    (work / 'decoy').write_bytes(b'decoy')
    cs.secure_delete(name)
    assert os.listdir(work) == ['decoy']


def test_hidden_directory_is_deleted_with_or_without_trailing_slash(work):
    for spelling in ('.cache', '.cache/'):
        make_tree(work / '.cache', {'a/.b': b'x'})
        cs.secure_delete(spelling)
        assert not os.path.lexists(work / '.cache')
    make_tree(work / '.cache', {'f': b'x'})
    cs.secure_delete('./.cache')  # a "." in the middle is an ordinary relative path
    assert not os.path.lexists(work / '.cache')


@pytest.mark.parametrize('path', ['a\0b', '\0', '/\0'])
def test_nul_in_a_path_is_a_clean_refusal_not_a_traceback(no_destruction, path):
    for call in _all_entry_points(path):
        with pytest.raises(cs.CryptshieldError, match='NUL'):
            call()


@pytest.mark.parametrize('command', ['encrypt', 'decrypt'])
@pytest.mark.parametrize('path', ['/', '/.', '/..', '/tmp/..', '.', '..', 'sub/..', ''])
def test_cli_encrypt_and_decrypt_refuse_dangerous_paths(no_destruction, command, path, capsys):
    with pytest.raises(SystemExit) as info:
        cs.main([command, '--', path, 'pw'])
    assert info.value.code == 1
    assert 'Error executing command' in capsys.readouterr().err


def test_real_glob_that_expands_to_the_current_directory_deletes_nothing(work):
    # "./**" yields "./" (the directory itself): the whole batch is refused up front
    (work / 'keep.txt').write_bytes(b'k')
    (work / '.hidden').write_bytes(b'h')
    (work / 'sub').mkdir()
    with pytest.raises(cs.CryptshieldError, match='ends in'):
        cs.secure_delete('./**', glob_patterns=True)
    with pytest.raises(cs.CryptshieldError, match='ends in'):
        cs.secure_delete('keep.txt', '*/..', glob_patterns=True)
    assert sorted(os.listdir(work)) == ['.hidden', 'keep.txt', 'sub']
    assert (work / 'keep.txt').read_bytes() == b'k'


def test_real_glob_with_ordinary_matches_still_works_including_hidden(work):
    for name in ('x1.log', 'x2.log', '.x3.log', 'keep.txt'):
        (work / name).write_bytes(b'd')
    cs.secure_delete('x*.log', '.x*.log', glob_patterns=True)
    assert os.listdir(work) == ['keep.txt']


def test_dangling_symlink_and_missing_path_never_reach_traversal(work, monkeypatch):
    os.symlink('nowhere', work / 'dangling')
    monkeypatch.setattr(cs.os, 'walk', lambda *a, **k: (_ for _ in ()).throw(AssertionError('traversed')))
    for name in ('dangling', 'dangling/'):
        with pytest.raises(cs.CryptshieldError, match='symbolic link'):
            cs.encrypt(name, 'pw')
    with pytest.raises(cs.CryptshieldError, match='not a valid'):
        cs.decrypt('missing', 'pw')
    assert os.path.islink(work / 'dangling')
