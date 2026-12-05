"""--glob expansion must never descend into symbolic links (and never leave the tree)."""
import glob as stdlib_glob
import os

import pytest

from cryptshield import cryptshield as cs
from conftest import make_tree


@pytest.fixture
def fx(tmp_path, monkeypatch):
    """
    fixture/
      work/  mine.txt  sub/in.txt  .hid/h.txt
             outlink -> ../outside   sub/nested -> ../../outside
             up -> ..  selflink -> .  dangling -> nowhere
      outside/ top.txt  deep/secret.txt
    """
    root = tmp_path / 'fixture'
    work, outside = root / 'work', root / 'outside'
    make_tree(work, {'mine.txt': b'mine', 'sub/in.txt': b'in', '.hid/h.txt': b'h', 'other.log': b'l'})
    make_tree(outside, {'top.txt': b'TOP', 'deep/secret.txt': b'SECRET'})
    os.symlink('../outside', work / 'outlink')
    os.symlink('../../outside', work / 'sub' / 'nested')
    os.symlink('..', work / 'up')
    os.symlink('.', work / 'selflink')
    os.symlink('nowhere', work / 'dangling')
    monkeypatch.chdir(work)
    return work, outside


def outside_snapshot(outside):
    return {str(p.relative_to(outside)): p.read_bytes() for p in outside.rglob('*') if p.is_file()}


@pytest.fixture
def listed(monkeypatch):
    """Record every directory the expansion reads; fail on any that is reached through a link."""
    seen = []
    real = os.scandir

    def scandir(path='.'):
        shown = os.fspath(path)
        assert os.path.realpath(shown) == os.path.abspath(shown), f'read through a symbolic link: {shown}'
        seen.append(shown)
        return real(path)
    monkeypatch.setattr(cs.os, 'scandir', scandir)
    monkeypatch.setattr(cs.glob, 'glob', lambda *a, **k: pytest.fail('glob.glob follows links'))
    return seen


def test_recursive_pattern_does_not_enter_a_link_to_an_external_directory(fx, listed):
    work, outside = fx
    assert cs.expand_glob(['**/*.txt']) == ['mine.txt', 'sub/in.txt']
    assert 'outlink' not in ' '.join(listed) and 'nested' not in ' '.join(listed)


def test_recursive_pattern_returns_links_as_matches_but_never_their_contents(fx, listed):
    found = cs.expand_glob(['**'])
    for link in ('outlink', 'up', 'selflink', 'dangling', 'sub/nested'):
        assert link in found
    assert not [m for m in found if m.startswith(('outlink/', 'up/', 'selflink/', 'sub/nested/'))]


def test_links_to_an_ancestor_or_to_self_cannot_cause_a_cycle(fx, listed):
    cs.expand_glob(['**/*.txt'])
    assert len(listed) < 10  # work, work/sub, work/.hid is hidden: bounded, finite traversal


@pytest.mark.parametrize('pattern', ['*/*.txt', '*/deep/*.txt', '*/*/*.txt', '*/**', 'out*/*.txt', '*/nested/*.txt'])
def test_non_recursive_patterns_do_not_cross_matched_links(fx, listed, pattern):
    found = []
    try:
        found = cs.expand_glob([pattern])
    except cs.CryptshieldError as e:
        assert 'No path matches' in str(e)
    assert not [m for m in found if 'outlink' in m or 'nested/' in m or m.startswith(('up/', 'selflink/'))]


def test_link_among_the_literal_prefix_of_a_pattern_is_refused(fx, listed):
    work, _ = fx
    for pattern in ('outlink/*.txt', 'outlink/**', 'outlink/deep/*.txt', f'{work}/outlink/*.txt',
                    'up/work/*.txt', 'outlink/top.txt'):
        with pytest.raises(cs.CryptshieldError, match='symbolic link'):
            cs.expand_glob([pattern])
    assert listed == []  # refused before reading anything behind the link


def test_literal_prefix_that_is_a_link_to_root_is_refused(work, no_destruction):
    # no_destruction: listing anything (e.g. the real "/" behind the link) would fail the test
    os.symlink('/', work / 'rootlink')
    with pytest.raises(cs.CryptshieldError, match='symbolic link'):
        cs.expand_glob(['rootlink/*'])


def test_a_link_as_the_last_component_is_matched_as_the_link_itself(fx, listed):
    assert cs.expand_glob(['outlink']) == ['outlink']
    assert cs.expand_glob(['out*']) == ['outlink']
    assert cs.expand_glob(['dangl*', 'dangling']) == ['dangling', 'dangling']
    with pytest.raises(cs.CryptshieldError, match='No path matches'):
        cs.expand_glob(['outlink/'])  # a trailing slash demands a real directory
    with pytest.raises(cs.CryptshieldError, match='No path matches'):
        cs.expand_glob(['out*/'])


def test_absolute_and_relative_patterns_agree(fx, listed):
    work, _ = fx
    assert cs.expand_glob([f'{work}/**/*.txt']) == [f'{work}/mine.txt', f'{work}/sub/in.txt']
    assert cs.expand_glob([f'{work}/*/*.txt']) == [f'{work}/sub/in.txt']
    assert cs.expand_glob(['./**/*.txt']) == ['./mine.txt', './sub/in.txt']
    assert cs.expand_glob(['sub/../*.txt']) == ['sub/../mine.txt']


def test_hidden_names_follow_the_usual_wildcard_rules(fx, listed):
    assert '.hid' not in cs.expand_glob(['*'])
    assert cs.expand_glob(['.h*']) == ['.hid']
    assert cs.expand_glob(['.hid/*.txt']) == ['.hid/h.txt']
    assert cs.expand_glob(['.*/*.txt']) == ['.hid/h.txt']
    assert '.hid/h.txt' not in cs.expand_glob(['**/*.txt'])  # "**" skips hidden directories


def test_nul_in_a_pattern_is_refused(fx):
    with pytest.raises(cs.CryptshieldError, match='NUL'):
        cs.expand_glob(['a\0*'])


def test_unreadable_directory_aborts_the_expansion_and_reports_it(fx):
    work, _ = fx
    if os.geteuid() == 0:
        pytest.skip('root can read everything')
    (work / 'locked').mkdir()
    os.chmod(work / 'locked', 0)
    try:
        with pytest.raises(cs.CryptshieldError, match='Cannot list'):
            cs.expand_glob(['**/*.txt'])
        with pytest.raises(cs.CryptshieldError, match='Cannot list'):
            cs.secure_delete('mine.txt', '**/*.txt', glob_patterns=True)
        assert (work / 'mine.txt').exists()  # nothing was deleted before the failure
    finally:
        os.chmod(work / 'locked', 0o700)


def test_expansion_matches_the_standard_glob_on_a_tree_without_links(work):
    for name in ('a.txt', 'b.log', '.h.txt', 's/c.txt', 's/.d.txt', 's/t/e.txt', 's/t/v/deep.txt', '.hd/x.txt',
                 '.hd/y/z.txt', 'w x/q.txt'):
        os.makedirs(os.path.dirname(name) or '.', exist_ok=True)
        (work / name).write_bytes(b'x')
    patterns = ['*', '*.txt', '.*', '.*.txt', '**', '**/*.txt', 's/**', 's/**/*.txt', '**/e.txt', '*/*.txt',
                '*/*/*.txt', 's/*/', '*/', '?.txt', '[ab].*', 's/t/**/', 'w x/*', 'a.txt', 's/t', '.hd/**',
                '.hd/*/z.txt', './*', './**/*.txt', 's/**/', '**/', str(work / 's' / '*.txt'), str(work / '**/*.txt')]
    for pattern in patterns:
        assert cs._glob_pattern(pattern) == sorted(stdlib_glob.glob(pattern, recursive=True)), pattern
    with pytest.raises(cs.CryptshieldError, match='No path matches'):
        cs.expand_glob(['nomatch*'])


# ---- end to end: what is actually deleted -------------------------------------------------------

def test_delete_glob_removes_only_the_matching_files_inside_the_tree(fx):
    work, outside = fx
    before = outside_snapshot(outside)
    assert cs.secure_delete('**/*.txt', glob_patterns=True) == ['mine.txt', 'sub/in.txt']
    assert not (work / 'mine.txt').exists() and not (work / 'sub' / 'in.txt').exists()
    assert (work / 'other.log').exists() and (work / '.hid' / 'h.txt').exists()
    assert outside_snapshot(outside) == before


def test_cli_delete_glob_leaves_external_files_byte_identical(fx):
    work, outside = fx
    before = outside_snapshot(outside)
    with pytest.raises(SystemExit) as info:
        cs.main(['delete', '--glob', '**/*.txt'])
    assert info.value.code == 0
    assert outside_snapshot(outside) == before == {'top.txt': b'TOP', 'deep/secret.txt': b'SECRET'}
    assert os.path.islink(work / 'outlink')


@pytest.mark.parametrize('pattern', ['outlink/**', 'outlink/*.txt', 'outlink/deep/secret.txt', 'out*/*.txt'])
def test_cli_glob_through_a_link_deletes_nothing_outside(fx, pattern):
    work, outside = fx
    before = outside_snapshot(outside)
    with pytest.raises(SystemExit) as info:
        cs.main(['delete', '--glob', pattern])
    assert info.value.code == 1
    assert outside_snapshot(outside) == before
    assert (work / 'mine.txt').exists()


def test_deleting_links_by_pattern_removes_the_links_and_not_their_targets(fx):
    work, outside = fx
    before = outside_snapshot(outside)
    cs.secure_delete('out*', 'up', 'selflink', 'dangl*', glob_patterns=True)
    for name in ('outlink', 'up', 'selflink', 'dangling'):
        assert not os.path.lexists(work / name)
    assert outside_snapshot(outside) == before
    assert (work / 'mine.txt').read_bytes() == b'mine'


def test_batch_is_validated_before_anything_is_deleted(fx):
    work, outside = fx
    for args in (('mine.txt', 'outlink/*.txt'), ('mine.txt', 'nomatch*')):
        with pytest.raises(cs.CryptshieldError):
            cs.secure_delete(*args, glob_patterns=True)
    assert (work / 'mine.txt').read_bytes() == b'mine'
    assert outside_snapshot(outside) == {'top.txt': b'TOP', 'deep/secret.txt': b'SECRET'}


def test_batch_with_a_root_target_is_refused_before_any_deletion_or_traversal(fx, no_destruction):
    # independent stubs: if the product ever let "/." through, the first traversal or deletion
    # attempt would fail the test instead of touching anything real
    with pytest.raises(cs.CryptshieldError, match='ends in'):
        cs.secure_delete('mine.txt', '/.', glob_patterns=True)  # literal patterns: no listing needed
    with pytest.raises(cs.CryptshieldError, match='ends in'):
        cs.secure_delete('mine.txt', '/.')


def test_deleting_literal_links_only_unlinks_them(fx, monkeypatch):
    """The destructive walk treats a link as a leaf: only the link is passed to shred."""
    work, outside = fx
    shredded = []
    monkeypatch.setattr(cs, '_shred_file', lambda p: shredded.append(p))
    cs.secure_delete('outlink', 'sub/nested', 'up')  # literal links: only the links go
    assert shredded == ['outlink', 'sub/nested', 'up']
    assert outside_snapshot(outside) == {'top.txt': b'TOP', 'deep/secret.txt': b'SECRET'}


def test_literal_paths_with_wildcard_characters_still_work_without_glob(work, monkeypatch):
    monkeypatch.setattr(cs.glob, 'glob', lambda *a, **k: pytest.fail('literal paths are not patterns'))
    for name in ('*.txt', '[ab].txt', 'a?'):
        (work / name).write_bytes(b'x')
    (work / 'keep.txt').write_bytes(b'k')
    cs.secure_delete('*.txt', '[ab].txt', 'a?')
    assert os.listdir(work) == ['keep.txt']
