"""Shared fixtures. Everything destructive happens inside pytest's tmp_path."""
import os
import shutil
import zipfile

import pytest

from cryptshield import cryptshield as cs

FIXTURES = os.path.join(os.path.dirname(__file__), 'fixtures')
DEFAULT_LOG_N = cs.SCRYPT_LOG_N  # production default, captured before patching
PASSWORD = 'correct horse battery staple'


# ---- containment: independent of the product's own path validation --------------------------------
#
# The code under test decides what it deletes, so a test must never rely on that code (or on this
# guard) to keep a dangerous argument ("/.", a link to "/", ...) away from a real destructive
# primitive: tests of dangerous paths use recording fakes (see ``forbid_destruction`` and
# tests/test_safety_net.py), and the guard itself is only ever tested against fake backends.
#
# On top of that, inside the ``cryptshield`` module namespace only, the primitives that modify or
# traverse the filesystem are replaced by checked versions that refuse (with a BaseException, which
# the product cannot catch) anything that does not resolve inside pytest's base temporary directory.
# The check uses ``realpath`` only and shares no code with ``_literal``/``expand_glob``.
#
# WHAT THIS IS NOT. It is a safety net against test and product mistakes, not an operating-system
# security boundary, and it does not provide complete filesystem isolation:
#  * only the explicitly listed primitives are checked (``_GUARDS``); anything else the product
#    starts to use is unguarded until it is added there;
#  * native calls made through ctypes (the ``renameat2`` publication path) are not intercepted;
#  * child processes are only shielded for ``shred`` (``shred_shim``); their unlink/rmdir/rename
#    are not checked, so their paths must be test constants inside the temporary directory;
#  * the sandbox is pytest's shared base directory: tests are not isolated from one another;
#  * every test starts in a disposable working directory, but some tests deliberately pass absolute
#    or ``..`` paths; those rely on recording fakes, not on this guard;
#  * Python, pytest and other modules are not patched.

class UnsafeTestOperation(BaseException):
    """A test (or the code under test) tried to touch the filesystem outside the sandbox."""


def _contained(base, path, parent_only=False):
    """
    True only when ``path`` provably resolves inside ``base`` (a realpath).

    Symbolic links are resolved one component at a time by ``realpath``, so ``link/..`` is the
    parent of the link's *target*, as the kernel resolves it; the path is never normalized
    lexically first. With ``parent_only`` the final component is not followed (an operation on a
    link acts on the link itself) and the directory part is resolved instead, except when the path
    ends in a separator, ``.`` or ``..``: then the whole path is resolved. Anything unusual (empty
    or non-path value, NUL, resolution errors) is "not contained".
    """
    try:
        raw = os.fsdecode(os.fspath(path))
        if raw == '' or '\0' in raw:
            return False
        joined = raw if os.path.isabs(raw) else os.path.join(os.getcwd(), raw)
        head, _, last = joined.rpartition(os.sep)
        if parent_only and last not in ('', '.', '..'):
            target = os.path.join(os.path.realpath(head or os.sep), last)
        else:
            target = os.path.realpath(joined)
        return os.path.commonpath([base, target]) == base
    except (OSError, ValueError, TypeError):
        return False


def _refuse(name, path):
    raise UnsafeTestOperation(f'{name}({path!r}) is outside the test sandbox; refusing')


_WRITE_FLAGS = os.O_WRONLY | os.O_RDWR | os.O_CREAT | os.O_TRUNC | os.O_APPEND


def _path_check(*params, parent_only=False, default=None):
    """params: (position, keyword) of each path argument to verify."""
    def check(base, name, args, kwargs):
        for position, keyword in params:
            if position < len(args):
                path = args[position]
            else:
                path = kwargs.get(keyword, default)
            if path is not None and not _contained(base, path, parent_only):
                _refuse(name, path)
    return check


def _open_check(base, name, args, kwargs):
    flags = args[1] if len(args) > 1 else kwargs.get('flags', 0)
    if flags & _WRITE_FLAGS:
        _path_check((0, 'path'))(base, name, args, kwargs)


def _tempfile_check(base, name, args, kwargs):
    directory = kwargs.get('dir')
    if directory is not None and not _contained(base, directory):
        _refuse(name, directory)


def _subprocess_check(base, name, args, kwargs):
    argv = args[0] if args else kwargs.get('args')
    if isinstance(argv, (str, bytes)) or not argv or os.path.basename(os.fspath(argv[0])) != 'shred':
        raise UnsafeTestOperation(f'{name}({argv!r}): only shred may be started by the code under test')
    rest = [os.fspath(a) for a in argv[1:]]
    if '--' not in rest:
        raise UnsafeTestOperation(f'{name}({argv!r}): shred without "--"; refusing')
    for target in rest[rest.index('--') + 1:]:
        if not _contained(base, target):
            _refuse('shred', target)


_P = (0, 'path')
_GUARDS = {
    'os': {
        'unlink': _path_check(_P, parent_only=True), 'remove': _path_check(_P, parent_only=True),
        'rmdir': _path_check(_P, parent_only=True), 'mkdir': _path_check(_P, parent_only=True),
        'rename': _path_check((0, 'src'), (1, 'dst'), parent_only=True),
        'replace': _path_check((0, 'src'), (1, 'dst'), parent_only=True),
        'link': _path_check((0, 'src'), (1, 'dst'), parent_only=True),
        'symlink': _path_check((1, 'dst'), parent_only=True),
        'chmod': _path_check(_P), 'utime': _path_check(_P),
        'open': _open_check,
        'walk': _path_check((0, 'top')), 'scandir': _path_check(_P, default='.'),
        'listdir': _path_check(_P, default='.'),
    },
    'shutil': {'rmtree': _path_check(_P)},
    'subprocess': {name: _subprocess_check for name in ('run', 'Popen', 'call', 'check_call', 'check_output')},
    'tempfile': {'mkstemp': _tempfile_check, 'mkdtemp': _tempfile_check},
}


class _Guarded:
    """
    Stands in for one module inside the cryptshield namespace. The listed functions are
    checked first; everything else, and attribute assignment (monkeypatch), goes to the real module.
    """

    def __init__(self, real, base, checks):
        object.__setattr__(self, '_real', real)
        object.__setattr__(self, '_orig', {n: getattr(real, n) for n in checks})
        wrappers = {}
        for name, check in checks.items():
            def guarded(*args, _name=name, _check=check, **kwargs):
                _check(base, _name, args, kwargs)
                return getattr(real, _name)(*args, **kwargs)
            wrappers[name] = guarded
        object.__setattr__(self, '_wrap', wrappers)

    @property
    def __dict__(self):  # pytest's monkeypatch records the old value from here, to restore it on undo
        return object.__getattribute__(self, '_real').__dict__

    def __getattr__(self, name):
        wrappers = object.__getattribute__(self, '_wrap')
        return wrappers[name] if name in wrappers else getattr(object.__getattribute__(self, '_real'), name)

    def __setattr__(self, name, value):
        wrappers = object.__getattribute__(self, '_wrap')
        if name in wrappers and value is wrappers[name]:  # monkeypatch restoring what it read
            value = object.__getattribute__(self, '_orig')[name]
        setattr(object.__getattribute__(self, '_real'), name, value)

    def __delattr__(self, name):
        delattr(object.__getattribute__(self, '_real'), name)


@pytest.fixture(autouse=True)
def contain_filesystem(tmp_path_factory, monkeypatch):
    """Every test: the product module can only modify or traverse paths inside pytest's tmp dir."""
    base = os.path.realpath(tmp_path_factory.getbasetemp())
    start = tmp_path_factory.mktemp('cwd') / 'start'  # so "." and ".." never mean the repository
    start.mkdir()
    monkeypatch.chdir(start)
    for module, checks in _GUARDS.items():
        monkeypatch.setattr(cs, module, _Guarded(getattr(cs, module), base, checks))
    return base


SHRED_SHIM = '''#!/bin/sh
# Test shim placed first in PATH of child processes: refuses to shred anything that does not
# resolve inside $CRYPTSHIELD_TEST_BASE, otherwise hands over to the real shred.
after=0
for a in "$@"; do
  if [ "$after" = 0 ]; then
    [ "$a" = "--" ] && after=1
    continue
  fi
  r=$(realpath -m -- "$a")
  case "$r" in
    "$CRYPTSHIELD_TEST_BASE"/*) ;;
    *) echo "shred shim: refusing $a" >&2; exit 99 ;;
  esac
done
[ "$after" = 1 ] || { echo "shred shim: no -- separator" >&2; exit 98; }
exec "$CRYPTSHIELD_REAL_SHRED" "$@"
'''


def shred_shim(directory, base, real_shred=None):
    """
    Create the shim in ``directory``; returns env entries for the child process. ``real_shred`` is
    what the shim hands over to after its check (the real shred by default; the shim's own tests
    pass a recording fake so that nothing is ever shredded).
    """
    directory = str(directory)
    os.makedirs(directory, exist_ok=True)
    path = os.path.join(directory, 'shred')
    with open(path, 'w') as f:
        f.write(SHRED_SHIM)
    os.chmod(path, 0o755)
    return {'CRYPTSHIELD_TEST_BASE': base, 'CRYPTSHIELD_REAL_SHRED': real_shred or shutil.which('shred') or '/usr/bin/shred'}


def forbid_destruction(monkeypatch):
    """
    Replace every destructive or traversing primitive by a stub that fails the test: nothing
    can be traversed, deleted, renamed or shredded, whatever the code under test decides.
    """
    def forbidden(*a, **k):
        raise AssertionError('destructive/traversal call reached')
    for name in ('walk', 'rmdir', 'unlink', 'remove', 'listdir', 'scandir', 'rename', 'replace', 'link'):
        monkeypatch.setattr(cs.os, name, forbidden)
    monkeypatch.setattr(cs.shutil, 'rmtree', forbidden)
    monkeypatch.setattr(cs, '_shred_file', forbidden)
    monkeypatch.setattr(cs.subprocess, 'run', forbidden)


@pytest.fixture
def no_destruction(monkeypatch):
    """Any attempt to traverse or modify the filesystem fails the test (independent stubs)."""
    forbid_destruction(monkeypatch)


@pytest.fixture(autouse=True)
def fast_kdf(monkeypatch):
    """Use the smallest accepted scrypt cost so tests stay fast."""
    monkeypatch.setattr(cs, 'SCRYPT_LOG_N', cs.SCRYPT_MIN_LOG_N)


@pytest.fixture
def small_chunks(monkeypatch):
    """Tiny chunks exercise every chunk-boundary condition with tiny data."""
    monkeypatch.setattr(cs, 'CHUNK_SIZE', 64)


@pytest.fixture
def work(tmp_path, monkeypatch):
    """An isolated working directory."""
    d = tmp_path / 'work'
    d.mkdir()
    monkeypatch.chdir(d)
    return d


def tree(path):
    """Map relative path -> bytes (None for directories) of a directory tree."""
    result = {}
    base = str(path)
    for root, dirs, files in os.walk(base):
        for name in dirs:
            result[os.path.relpath(os.path.join(root, name), base)] = None
        for name in files:
            with open(os.path.join(root, name), 'rb') as f:
                result[os.path.relpath(os.path.join(root, name), base)] = f.read()
    return result


def make_tree(path, spec):
    """spec: {'a/b.txt': b'data', 'emptydir/': None}"""
    os.makedirs(path, exist_ok=True)
    for rel, data in spec.items():
        full = os.path.join(str(path), rel)
        if rel.endswith('/'):
            os.makedirs(full, exist_ok=True)
        else:
            os.makedirs(os.path.dirname(full), exist_ok=True)
            with open(full, 'wb') as f:
                f.write(data)


def leftovers(directory):
    """Temporary files/dirs left by the library."""
    return [n for n in os.listdir(str(directory)) if n.startswith('.cryptshield-')]


def write_archive(path, entries, password=PASSWORD, v2=True, top_attr=None):
    """
    Write ``path`` (a .zipencrypted) holding a hand-built archive.
    entries: list of (name, data[, external_attr]).
    """
    import io
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w') as zf:
        for entry in entries:
            name, data = entry[0], entry[1]
            info = zipfile.ZipInfo(name)
            info.external_attr = entry[2] if len(entry) > 2 else (0o644 << 16)
            zf.writestr(info, data)
    raw = buf.getvalue()
    if v2:
        out = io.BytesIO()
        enc = cs._StreamEncryptor(out, password)
        enc.write(raw)
        enc.finish()
        blob = out.getvalue()
    else:
        blob = cs.Fernet(cs.get_fernet_key(password)).encrypt(raw)
    with open(path, 'wb') as f:
        f.write(blob)
