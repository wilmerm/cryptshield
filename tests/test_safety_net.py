"""
Tests of the containment guard (tests/conftest.py).

SAFETY PROPERTY OF THIS FILE: nothing here can modify or traverse a real path, even if the guard
under test accepted every input.
 * The guard is exercised only on top of RECORDING FAKE backends (``Recorder``): a rejected call
   must leave the fake untouched, a permitted call must reach it. No real unlink, rmtree, shred
   or similar is ever behind the guard here, and the dangerous arguments ("/", "/..", links to
   the root, ...) are only strings handed to a fake.
 * The path check ``_contained`` is a pure computation (realpath reads only) evaluated on
   fixtures built inside pytest's temporary directory; "outside" there is a sibling directory.
 * The shred shim is run against a recording fake in place of the real shred.
 * The only real filesystem operations are the product's own, on files inside the test's working
   directory (``test_installed_guard_...``), which is a disposable directory.
The product's path validation (``_literal``) is never involved and no product code is weakened.
"""
import os
import subprocess

import pytest

from cryptshield import cryptshield as cs
from conftest import _GUARDS, _Guarded, UnsafeTestOperation, _contained, shred_shim


class Recorder:
    """A stand-in for a whole module: every function records its call and does nothing."""

    def __init__(self):
        self.calls = []

    def __getattr__(self, name):
        if name.startswith('__'):
            raise AttributeError(name)

        def record(*args, **kwargs):
            self.calls.append((name, args, kwargs))
        return record


@pytest.fixture
def sandbox(tmp_path, monkeypatch):
    """
    tmp/base/work: real/ (directory)   inlink -> real   L -> tmp/outside   M -> L
                   D -> ../../nowhere (dangling, outside)
    tmp/base:      rootlink -> /       (only ever *resolved*, never operated on)
    tmp/outside:   victim.txt
    cwd is tmp/base/work. ``base`` is the sandbox root handed to the checks.
    """
    base = tmp_path / 'base'
    work, real, outside = base / 'work', base / 'work' / 'real', tmp_path / 'outside'
    real.mkdir(parents=True)
    outside.mkdir()
    (outside / 'victim.txt').write_bytes(b'victim')
    os.symlink('real', work / 'inlink')
    os.symlink(outside, work / 'L')
    os.symlink('L', work / 'M')
    os.symlink('../../nowhere', work / 'D')
    os.symlink('/', base / 'rootlink')
    monkeypatch.chdir(work)
    return {'base': os.path.realpath(base), 'work': os.path.realpath(work), 'outside': os.path.realpath(outside)}


# ---- 1. the path check, as a pure function ------------------------------------------------------------

# (path, full-resolution result, parent-only result); cwd is base/work
RELATIVE = [
    ('f.txt', True, True), ('./f.txt', True, True), ('real/f.txt', True, True), ('real//f.txt', True, True),
    ('inlink/f.txt', True, True),                # a link that stays inside the sandbox
    ('L/x', False, False), ('M/x', False, False),  # through a link / a nested link to outside
    ('L', False, True), ('M', False, True),      # the link itself: acting on it stays inside
    ('L/', False, False), ('M/', False, False),  # a trailing separator follows the link
    ('D', False, True), ('D/x', False, False),   # dangling link pointing outside
    # ".." after a link is the parent of the link's TARGET (what the kernel does), never a lexical pop
    ('L/../x', False, False), ('L//..//x', False, False), ('./L/../../outside/x', False, False),
    ('M/../x', False, False), ('L/..', False, False), ('L/.', False, False),
    ('real/../f.txt', True, True), ('real/..', True, True), ('.', True, True), ('..', True, True),
    ('../..', False, False), ('../../outside/victim.txt', False, False),
]


@pytest.mark.parametrize('path,full,parent_only', RELATIVE)
def test_relative_paths(sandbox, path, full, parent_only):
    assert _contained(sandbox['base'], path) is full
    assert _contained(sandbox['base'], path, parent_only=True) is parent_only


def test_absolute_paths(sandbox):
    base, work, outside = sandbox['base'], sandbox['work'], sandbox['outside']
    cases = [
        (f'{work}/f.txt', True, True), (f'{work}/real/../f.txt', True, True),
        (f'{work}/L/x', False, False), (f'{work}/L', False, True), (f'{work}/L/../x', False, False),
        (f'{work}/M/../x', False, False), (f'{outside}/victim.txt', False, False),
        (f'{base}/rootlink', False, True), (f'{base}/rootlink/etc/hostname', False, False),
        (f'{base}/rootlink/..', False, False),
        ('/', False, False), ('/.', False, False), ('/..', False, False), ('/tmp/..', False, False),
        ('/proc/self/root', False, False), ('//', False, False),
    ]
    for path, full, parent_only in cases:
        assert _contained(base, path) is full, path
        assert _contained(base, path, parent_only=True) is parent_only, path


def test_the_sandbox_itself_is_contained_but_its_parent_is_not(sandbox):
    assert _contained(sandbox['base'], sandbox['base']) is True
    assert _contained(sandbox['base'], os.path.dirname(sandbox['base'])) is False


@pytest.mark.parametrize('value', ['', 'a\0b', None, 5, object()])
def test_unusual_values_never_authorize_anything(sandbox, value):
    assert _contained(sandbox['base'], value) is False
    assert _contained(sandbox['base'], value, parent_only=True) is False


def test_bytes_paths_are_decoded_not_rejected(sandbox):
    assert _contained(sandbox['base'], b'f.txt') is True
    assert _contained(sandbox['base'], b'L/../x') is False


def test_a_resolution_error_authorizes_nothing(sandbox, monkeypatch):
    def broken(*args, **kwargs):
        raise OSError('boom')
    monkeypatch.setattr(os.path, 'realpath', broken)
    assert _contained(sandbox['base'], 'f.txt') is False
    assert _contained(sandbox['base'], 'f.txt', parent_only=True) is False


# ---- 2. the guard on top of fake backends -------------------------------------------------------------

@pytest.fixture
def fakes(sandbox):
    """Guarded stand-ins for os, shutil, subprocess and tempfile, each over its own recorder."""
    recorders = {name: Recorder() for name in _GUARDS}
    guards = {name: _Guarded(recorders[name], sandbox['base'], _GUARDS[name]) for name in _GUARDS}
    return guards, recorders


def calls(recorders):
    return [c for r in recorders.values() for c in r.calls]


# name -> call using the guarded modules, with a path that resolves outside (bad) or inside (ok)
OPERATIONS = {
    'os.unlink': lambda g, p: g['os'].unlink(p),
    'os.remove': lambda g, p: g['os'].remove(p),
    'os.rmdir': lambda g, p: g['os'].rmdir(p),
    'os.mkdir': lambda g, p: g['os'].mkdir(p),
    'os.rename-src': lambda g, p: g['os'].rename(p, 'moved'),
    'os.rename-dst': lambda g, p: g['os'].rename('f.txt', p),
    'os.replace-dst': lambda g, p: g['os'].replace('f.txt', p),
    'os.link-dst': lambda g, p: g['os'].link('f.txt', p),
    'os.symlink-dst': lambda g, p: g['os'].symlink('x', p),
    'os.chmod': lambda g, p: g['os'].chmod(p, 0o600),
    'os.utime': lambda g, p: g['os'].utime(p),
    'os.open-write': lambda g, p: g['os'].open(p, os.O_WRONLY | os.O_TRUNC),
    'os.open-create': lambda g, p: g['os'].open(p, os.O_WRONLY | os.O_CREAT),
    'os.walk': lambda g, p: g['os'].walk(p),
    'os.scandir': lambda g, p: g['os'].scandir(p),
    'os.listdir': lambda g, p: g['os'].listdir(p),
    'shutil.rmtree': lambda g, p: g['shutil'].rmtree(p),
    'subprocess.shred': lambda g, p: g['subprocess'].run(['shred', '-f', '-u', '--', p]),
    'subprocess.shred-second-target': lambda g, p: g['subprocess'].run(['shred', '--', 'f.txt', p]),
    'tempfile.mkdtemp': lambda g, p: g['tempfile'].mkdtemp(dir=p),
    'tempfile.mkstemp': lambda g, p: g['tempfile'].mkstemp(dir=p),
}
# paths that must be refused, each resolving outside the sandbox in a different way
BAD_PATHS = ['{outside}/victim.txt', '{work}/L/victim.txt', 'L/victim.txt', 'M/victim.txt', 'L/../x',
             './L/../../outside/x', '/', '/.', '/..', '/tmp/..', '/proc/self/root', '{base}/rootlink/etc/hostname']


@pytest.mark.parametrize('operation', sorted(OPERATIONS))
def test_rejected_operations_never_reach_the_backend(sandbox, fakes, operation):
    guards, recorders = fakes
    for template in BAD_PATHS:
        with pytest.raises(UnsafeTestOperation):
            OPERATIONS[operation](guards, template.format(**sandbox))
    assert calls(recorders) == []  # the fake backends were never called


@pytest.mark.parametrize('operation', sorted(OPERATIONS))
def test_permitted_operations_do_reach_the_backend(sandbox, fakes, operation):
    # positive control: without it "never reached" above could simply mean "the fake never works"
    guards, recorders = fakes
    for ok in ('real/f.txt', 'inlink/f.txt', '{work}/real/f.txt'.format(**sandbox)):
        before = len(calls(recorders))
        OPERATIONS[operation](guards, ok)
        assert len(calls(recorders)) == before + 1, ok


def test_a_link_itself_may_be_operated_on_but_not_through_it(sandbox, fakes):
    guards, recorders = fakes
    guards['os'].unlink('L')  # the link is inside the sandbox
    assert [c[0] for c in calls(recorders)] == ['unlink']
    for through in ('L/victim.txt', 'L/', 'L/.'):
        with pytest.raises(UnsafeTestOperation):
            guards['os'].unlink(through)
    assert len(calls(recorders)) == 1


SHRED_ARGV = {
    'outside': ['shred', '-f', '--', '{outside}/victim.txt'],
    'without-separator': ['shred', '{work}/real/f.txt'],
    'one-bad-target': ['shred', '--', 'real/f.txt', '{outside}/victim.txt'],
    'through-link': ['shred', '--', 'L/victim.txt'],
    'root': ['shred', '-f', '-u', '--', '/'],
    'other-program': ['rm', '-rf', '{outside}'],
    'empty': [],
}


@pytest.mark.parametrize('name', sorted(SHRED_ARGV))
@pytest.mark.parametrize('function', ['run', 'Popen', 'call', 'check_call', 'check_output'])
def test_only_contained_shred_may_be_started(sandbox, fakes, name, function):
    guards, recorders = fakes
    with pytest.raises(UnsafeTestOperation):
        getattr(guards['subprocess'], function)([a.format(**sandbox) for a in SHRED_ARGV[name]])
    with pytest.raises(UnsafeTestOperation):
        getattr(guards['subprocess'], function)('shred -- real/f.txt', shell=True)  # no strings, no shell
    assert calls(recorders) == []


def test_contained_shred_with_separator_is_permitted(sandbox, fakes):
    guards, recorders = fakes
    guards['subprocess'].run(['shred', '-f', '-u', '-n', '3', '-z', '--', 'real/f.txt', '-rf'])
    assert [c[0] for c in calls(recorders)] == ['run']


def test_positive_control_a_guard_that_accepts_everything_only_reaches_the_recorder(sandbox):
    # why the dangerous-path tests above are safe whatever the guard decides: the backend is a fake
    recorder = Recorder()
    accept_all = _Guarded(recorder, sandbox['base'], {name: (lambda *a: None) for name in ('unlink', 'rmdir')})
    accept_all.unlink('/')
    accept_all.rmdir('/..')
    assert [c[1] for c in recorder.calls] == [('/',), ('/..',)]  # received by the fake; nothing real involved


def test_refusal_cannot_be_swallowed_by_the_code_under_test():
    # product code catches OSError / CryptshieldError; the refusal must derive from neither
    assert issubclass(UnsafeTestOperation, BaseException) and not issubclass(UnsafeTestOperation, Exception)


def test_monkeypatch_on_a_guarded_module_is_restored_exactly(sandbox):
    # a stand-in module, so that no real module is touched
    class Module:
        def walk(self, *args, **kwargs):
            return 'original'
    module = Module()
    original = module.walk
    guard = _Guarded(module, sandbox['base'], {'walk': _GUARDS['os']['walk']})
    patched = pytest.MonkeyPatch()
    try:
        patched.setattr(guard, 'walk', lambda *a, **k: 'patched')
        assert guard.walk('real') == 'patched'  # the guard still runs first and then calls the patch
        with pytest.raises(UnsafeTestOperation):
            guard.walk('L')
    finally:
        patched.undo()
    assert module.walk == original and guard.walk('real') == 'original'


# ---- 3. what is installed in the product namespace ---------------------------------------------------

def test_installed_guard_wraps_the_product_namespace_only_and_allows_ordinary_work(work):
    for name in ('os', 'shutil', 'subprocess', 'tempfile'):
        assert isinstance(getattr(cs, name), _Guarded)
    assert cs.os.path is os.path and cs.os.sep == os.sep  # everything else is the real module
    # ordinary operations on disposable files in this test's own working directory still work
    fd = cs.os.open('f.txt', os.O_WRONLY | os.O_CREAT, 0o600)
    cs.os.close(fd)
    cs.os.mkdir('d')
    cs.os.rename('f.txt', 'd/g.txt')
    assert cs.os.listdir('d') == ['g.txt']
    cs._shred_file('d/g.txt')
    cs.os.rmdir('d')
    assert os.listdir(work) == []


# ---- 4. the shred shim, over a recording fake instead of the real shred ------------------------------

@pytest.fixture
def shim(tmp_path, sandbox):
    log = tmp_path / 'shred.log'
    fake = tmp_path / 'fake-shred'
    fake.write_text('#!/bin/sh\nprintf "%s\\n" "$@" >> "$FAKE_SHRED_LOG"\n')
    fake.chmod(0o755)
    env = shred_shim(tmp_path / 'shim', sandbox['base'], real_shred=str(fake))
    env['FAKE_SHRED_LOG'] = str(log)

    def run(*argv):
        return subprocess.run([str(tmp_path / 'shim' / 'shred'), *argv], env=env, capture_output=True, text=True)

    def logged():
        return log.read_text().split('\n')[:-1] if log.exists() else []
    return run, logged, sandbox


@pytest.mark.parametrize('target', ['{outside}/victim.txt', 'L/victim.txt', 'M/victim.txt', 'L/../x', '/', '/.',
                                    '/..', '{base}/rootlink/etc/hostname'])
def test_shim_refuses_targets_outside_and_the_fake_is_never_called(shim, target):
    run, logged, paths = shim
    result = run('-f', '-u', '--', target.format(**paths))
    assert result.returncode == 99 and logged() == []
    mixed = run('--', 'real/f.txt', target.format(**paths))  # one bad target: nothing at all is handed over
    assert mixed.returncode == 99 and logged() == []


def test_shim_requires_the_separator(shim):
    run, logged, paths = shim
    assert run('real/f.txt').returncode == 98 and logged() == []


def test_shim_hands_permitted_calls_to_the_fake(shim):
    # positive control for the refusals above
    run, logged, paths = shim
    assert run('-f', '-u', '-n', '1', '--', 'real/f.txt', '-rf', 'inlink/g.txt').returncode == 0
    assert logged() == ['-f', '-u', '-n', '1', '--', 'real/f.txt', '-rf', 'inlink/g.txt']
