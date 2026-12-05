"""Nemo scripts: no shell injection, no password in arguments, files left safe."""
import os
import shutil
import subprocess
import sys
import urllib.parse

import pytest

from conftest import shred_shim

ROOT = os.path.dirname(os.path.dirname(__file__))
NEMO = os.path.join(ROOT, 'integrations', 'nemo')
SRC = os.path.join(ROOT, 'src')
PASSWORD = 'nemo-secret-PW-123'

pytestmark = pytest.mark.skipif(shutil.which('bash') is None, reason='bash required')

ZENITY = '''#!/bin/bash
# stub: --question -> yes; --entry -> next scripted answer
for a in "$@"; do [ "$a" = "--question" ] && exit 0; [ "$a" = "--error" ] && exit 0; done
n=$(cat "$STUB_DIR/count" 2>/dev/null || echo 0); n=$((n+1)); echo $n > "$STUB_DIR/count"
if [ "$n" -eq 1 ]; then printf '%s\\n' "$FAKE_KEY"; else printf '%s\\n' "${FAKE_KEY2-$FAKE_KEY}"; fi
'''

TERMINAL = '''#!/bin/bash
# stub: record exactly what gnome-terminal would be asked to execute, then run it
printf '%s\\0' "$@" > "$STUB_DIR/terminal-argv"
shift   # the leading "--"
"$@" < /dev/null
'''


@pytest.fixture
def env(tmp_path, contain_filesystem):
    stub = tmp_path / 'stub'
    stub.mkdir()
    for name, body in (('zenity', ZENITY), ('gnome-terminal', TERMINAL)):
        (stub / name).write_text(body)
        os.chmod(stub / name, 0o755)
    (stub / 'python3').write_text(f'#!/bin/bash\nexec {sys.executable} "$@"\n')
    os.chmod(stub / 'python3', 0o755)
    runtime = tmp_path / 'runtime'
    runtime.mkdir(mode=0o700)
    work = tmp_path / 'work'
    work.mkdir()
    environment = {
        'PATH': f'{stub}:/usr/bin:/bin',
        'PYTHONPATH': SRC,
        'STUB_DIR': str(stub),
        'XDG_RUNTIME_DIR': str(runtime),
        'FAKE_KEY': PASSWORD,
        'HOME': str(tmp_path),
    }
    environment.update(shred_shim(stub, contain_filesystem))  # children can only shred inside the sandbox
    return environment, work, runtime, stub


def run_script(name, env_and_dirs, files, uris=False, **extra):
    environment, work, runtime, stub = env_and_dirs
    full = dict(environment, NEMO_SCRIPT_SELECTED_FILE_PATHS='\n'.join(files) + '\n', **extra)
    if uris:  # what Nemo also provides: percent-encoded, so a newline stays inside one entry
        full['NEMO_SCRIPT_SELECTED_URIS'] = '\n'.join(
            'file://' + urllib.parse.quote(f) for f in files) + '\n'
    (stub / 'count').unlink(missing_ok=True)
    return subprocess.run(['bash', os.path.join(NEMO, name)], env=full, cwd=work,
                          capture_output=True, text=True, timeout=180)


HOSTILE = [
    'plain.txt',
    'sp ace.txt',
    "quote'; touch INJECTED1; '.txt",
    '"; touch INJECTED2; ".txt',
    '$(touch INJECTED3).txt',
    '`touch INJECTED4`.txt',
    '-leading-hyphen.txt',
    'wild*[card]?.txt',
]


def make_files(work, names):
    paths = []
    for n in names:
        p = work / n
        p.write_bytes(('content of ' + n).encode())
        paths.append(str(p))
    return paths


def assert_no_injection(work, tmp_path):
    assert not [n for n in os.listdir(work) if n.startswith('INJECTED')]
    assert not [n for n in os.listdir(tmp_path) if n.startswith('INJECTED')]


def test_encrypt_and_decrypt_scripts_with_hostile_filenames(env, tmp_path):
    environment, work, runtime, stub = env
    paths = make_files(work, HOSTILE)

    result = run_script('encrypt.sh', env, paths)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(os.listdir(work)) == sorted(n + '.encrypted' for n in HOSTILE)
    assert_no_injection(work, tmp_path)
    assert not os.listdir(runtime), 'the private password directory must be removed'

    # the password was never part of anything handed to the terminal or to a process
    recorded = (stub / 'terminal-argv').read_bytes()
    assert PASSWORD.encode() not in recorded
    parts = recorded.split(b'\0')
    assert parts[:3] == [b'--', b'bash', b'-c']
    script = parts[3].decode()
    assert not any(name in script for name in HOSTILE), 'paths must not be spliced into the script text'
    assert [p.decode() for p in parts[6:-1]] == paths  # they arrive as separate arguments

    encrypted = [str(work / (n + '.encrypted')) for n in HOSTILE]
    result = run_script('decrypt.sh', env, encrypted)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(os.listdir(work)) == sorted(HOSTILE)
    for n in HOSTILE:
        assert (work / n).read_text() == 'content of ' + n
    assert_no_injection(work, tmp_path)
    assert not os.listdir(runtime)
    assert PASSWORD.encode() not in (stub / 'terminal-argv').read_bytes()


def test_wrong_password_in_decrypt_script_loses_nothing(env):
    environment, work, runtime, stub = env
    make_files(work, ['a.txt'])
    run_script('encrypt.sh', env, [str(work / 'a.txt')])
    result = run_script('decrypt.sh', env, [str(work / 'a.txt.encrypted')], FAKE_KEY='wrong')
    assert result.returncode != 0
    assert os.listdir(work) == ['a.txt.encrypted']
    assert not os.listdir(runtime)


def test_encrypt_script_aborts_when_confirmation_differs(env):
    environment, work, runtime, stub = env
    make_files(work, ['a.txt'])
    result = run_script('encrypt.sh', env, [str(work / 'a.txt')], FAKE_KEY2='something else')
    assert result.returncode != 0
    assert os.listdir(work) == ['a.txt']
    assert not os.path.exists(stub / 'terminal-argv')


# The password directory is created by the script itself, so a stand-in "mktemp" (first in PATH)
# plants a symbolic link where the password file will be written. /dev/full makes every write fail
# (ENOSPC) and /dev/null silently loses it: two ways a password could be missing or partial.
# Both are harmless character devices; the script only removes the link, never what it points to.
MKTEMP = '''#!/bin/bash
dir=$(/usr/bin/mktemp "$@") || exit
[ -n "$PASSWORD_SINK" ] && ln -s "$PASSWORD_SINK" "$dir/password"
printf '%s\\n' "$dir"
'''


@pytest.fixture
def sinks(env):
    environment, work, runtime, stub = env
    (stub / 'mktemp').write_text(MKTEMP)
    os.chmod(stub / 'mktemp', 0o755)
    for device in ('/dev/full', '/dev/null'):
        if not os.path.exists(device):
            pytest.skip(f'{device} not available')
    return env


@pytest.mark.parametrize('sink', ['/dev/full', '/dev/null'], ids=['write-fails', 'write-is-lost'])
@pytest.mark.parametrize('script', ['encrypt.sh', 'decrypt.sh'])
def test_unsuccessful_password_write_aborts_before_cryptshield_runs(sinks, script, sink):
    environment, work, runtime, stub = sinks
    victim = work / ('a.txt.encrypted' if script == 'decrypt.sh' else 'a.txt')
    victim.write_bytes(b'must survive untouched')
    result = run_script(script, sinks, [str(victim)], PASSWORD_SINK=sink)
    assert result.returncode != 0
    assert 'No se realizó ningún cambio' in result.stdout
    assert PASSWORD not in result.stdout + result.stderr
    assert not os.path.exists(stub / 'terminal-argv'), 'the terminal (and so CryptShield) must never be started'
    assert os.listdir(work) == [victim.name] and victim.read_bytes() == b'must survive untouched'
    assert not os.listdir(runtime), 'the password directory must be removed'


@pytest.mark.parametrize('script', ['encrypt.sh', 'decrypt.sh'])
def test_the_password_write_check_does_not_break_the_normal_flow(sinks, script):
    # control: with the stand-in mktemp but no planted link, the same scripts still work end to end,
    # so the aborts above are caused by the failed write and nothing else
    environment, work, runtime, stub = sinks
    make_files(work, ['a.txt'])
    result = run_script('encrypt.sh', sinks, [str(work / 'a.txt')])
    assert result.returncode == 0, result.stdout + result.stderr
    if script == 'decrypt.sh':
        result = run_script('decrypt.sh', sinks, [str(work / 'a.txt.encrypted')])
        assert result.returncode == 0, result.stdout + result.stderr
        assert os.listdir(work) == ['a.txt']
    else:
        assert os.listdir(work) == ['a.txt.encrypted']
    assert os.path.exists(stub / 'terminal-argv') and not os.listdir(runtime)


def test_missing_file_is_reported_not_executed(env, tmp_path):
    environment, work, runtime, stub = env
    ghost = str(work / "ghost'; touch INJECTED5; '")
    result = run_script('encrypt.sh', env, [ghost])
    assert 'no existe' in result.stdout
    assert_no_injection(work, tmp_path)


def test_secure_delete_script_deletes_literal_names_only(env, tmp_path):
    environment, work, runtime, stub = env
    targets = make_files(work, HOSTILE)
    make_files(work, ['wildXcard.txt', 'plain.txt.bak', 'rf'])  # decoys a wildcard would hit
    result = run_script('secure-delete.sh', env, targets)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(os.listdir(work)) == sorted(['wildXcard.txt', 'plain.txt.bak', 'rf'])
    assert_no_injection(work, tmp_path)


def test_scripts_are_valid_bash_and_shellcheck_clean():
    for name in ('encrypt.sh', 'decrypt.sh', 'secure-delete.sh'):
        assert subprocess.run(['bash', '-n', os.path.join(NEMO, name)]).returncode == 0
    if shutil.which('shellcheck'):
        result = subprocess.run(['shellcheck', '-S', 'warning'] + [os.path.join(NEMO, n) for n in ('encrypt.sh', 'decrypt.sh', 'secure-delete.sh')],
                                capture_output=True, text=True)
        assert result.returncode == 0, result.stdout


def test_filename_containing_a_newline_is_not_split_into_two_paths(env, tmp_path):
    # Without the URI list the newline would turn "a<NL>victim.txt" into the paths
    # ".../a" and "victim.txt", and the latter (a real file) would be deleted.
    environment, work, runtime, stub = env
    (work / 'victim.txt').write_bytes(b'must survive')
    (work / 'a\nvictim.txt').write_bytes(b'selected')
    result = run_script('secure-delete.sh', env, [str(work / 'a\nvictim.txt')], uris=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert os.listdir(work) == ['victim.txt']
    assert (work / 'victim.txt').read_bytes() == b'must survive'

    (work / 'a\nvictim.txt').write_bytes(b'selected')
    result = run_script('encrypt.sh', env, [str(work / 'a\nvictim.txt')], uris=True)
    assert result.returncode == 0, result.stdout + result.stderr
    assert sorted(os.listdir(work)) == ['a\nvictim.txt.encrypted', 'victim.txt']
    assert (work / 'victim.txt').read_bytes() == b'must survive'


def test_unusable_uri_list_with_split_paths_aborts(env):
    # a remote (non-file) URI makes the decoder give up; the path list is then split at the
    # newline inside one name, so the entry counts differ and the script must refuse
    environment, work, runtime, stub = env
    (work / 'victim.txt').write_bytes(b'must survive')
    (work / 'a\nvictim.txt').write_bytes(b'selected')
    full = dict(environment,
                NEMO_SCRIPT_SELECTED_FILE_PATHS=f'{work}/a\nvictim.txt\n',
                NEMO_SCRIPT_SELECTED_URIS='smb://server/share/a%0Avictim.txt\n')
    result = subprocess.run(['bash', os.path.join(NEMO, 'secure-delete.sh')], env=full, cwd=work,
                            capture_output=True, text=True, timeout=60)
    assert result.returncode != 0
    assert sorted(os.listdir(work)) == ['a\nvictim.txt', 'victim.txt']
