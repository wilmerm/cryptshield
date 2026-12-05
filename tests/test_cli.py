"""Command line behaviour: exit statuses, password input, compatibility."""
import io
import logging
import os
import subprocess
import sys

import pytest

from cryptshield import cryptshield as cs
from conftest import PASSWORD, make_tree, shred_shim, tree

SRC = os.path.join(os.path.dirname(os.path.dirname(__file__)), 'src')


class FakeStdin(io.StringIO):
    def __init__(self, text='', tty=False):
        super().__init__(text)
        self._tty = tty

    def isatty(self):
        return self._tty


@pytest.fixture
def cli(monkeypatch, capsys):
    def invoke(*argv, stdin=None, tty=False):
        monkeypatch.setattr(sys, 'stdin', FakeStdin(stdin if stdin is not None else '', tty))
        with pytest.raises(SystemExit) as exit_info:
            cs.main(list(argv))
        out = capsys.readouterr()
        return exit_info.value.code, out.out, out.err
    return invoke


@pytest.fixture
def secret(work):
    (work / 'doc.txt').write_bytes(b'top secret')
    return work / 'doc.txt'


# --- exit statuses ----------------------------------------------------------------------------

def test_help_and_usage_statuses(cli):
    assert cli('help')[0] == 0
    assert cli('h')[0] == 0
    assert cli()[0] == 1
    assert cli('bogus')[0] == 1
    assert cli('encrypt')[0] == 2  # argparse usage error
    assert cli('delete')[0] == 2


def test_encrypt_success_reports_verified_output(cli, secret, work):
    status, out, err = cli('encrypt', '--password-stdin', 'doc.txt', stdin=PASSWORD + '\n')
    assert status == 0
    assert 'doc.txt.encrypted' in out and 'verified' in out
    assert os.listdir(work) == ['doc.txt.encrypted']


def test_failures_have_nonzero_status_and_no_traceback(cli, work):
    for argv in (['encrypt', '--password-stdin', 'missing'], ['decrypt', '--password-stdin', 'missing.encrypted']):
        status, out, err = cli(*argv, stdin='pw\n')
        assert status == 1
        assert 'Traceback' not in out + err and 'not a valid file' in err


def test_wrong_password_status_and_files(cli, secret, work):
    cli('encrypt', '--password-stdin', 'doc.txt', stdin='right\n')
    status, out, err = cli('decrypt', '--password-stdin', 'doc.txt.encrypted', stdin='wrong\n')
    assert status == 1 and 'Invalid password' in err
    assert os.listdir(work) == ['doc.txt.encrypted']


def test_cleanup_failure_has_distinct_status_and_message(cli, secret, work, monkeypatch):
    monkeypatch.setattr(cs, '_shred_file', lambda p: (_ for _ in ()).throw(cs.CryptshieldError('no way')))
    status, out, err = cli('encrypt', '--password-stdin', 'doc.txt', stdin='pw\n')
    assert status == cs.EXIT_CLEANUP_FAILED == 3
    assert 'Encrypted output created and verified' in err and 'not (fully) deleted' in err
    assert 'Encrypted "' not in out  # no success line is printed
    assert sorted(os.listdir(work)) == ['doc.txt', 'doc.txt.encrypted']


def test_decrypt_cleanup_failure_status(cli, secret, work, monkeypatch):
    cli('encrypt', '--password-stdin', '--keep', 'doc.txt', stdin='pw\n')
    os.unlink(secret)
    monkeypatch.setattr(cs, '_shred_file', lambda p: (_ for _ in ()).throw(cs.CryptshieldError('no way')))
    status, out, err = cli('decrypt', '--password-stdin', 'doc.txt.encrypted', stdin='pw\n')
    assert status == 3 and 'decryption succeeded' in err
    assert secret.read_bytes() == b'top secret'


def test_existing_destination_status(cli, secret, work):
    (work / 'doc.txt.encrypted').write_bytes(b'mine')
    status, out, err = cli('encrypt', '--password-stdin', 'doc.txt', stdin='pw\n')
    assert status == 1 and 'already exists' in err
    assert (work / 'doc.txt.encrypted').read_bytes() == b'mine' and secret.exists()


# --- argument handling / compatibility ------------------------------------------------------------

def test_legacy_positional_key_still_works_with_a_warning(cli, secret, work):
    status, out, err = cli('encrypt', 'doc.txt', 'legacy-style-key')
    assert status == 0 and 'Warning' in err and 'legacy-style-key' not in out + err
    status, out, err = cli('decrypt', 'doc.txt.encrypted', 'legacy-style-key', '--delete')
    assert status == 0 and secret.read_bytes() == b'top secret'


def test_keep_and_explicit_delete_flags(cli, secret, work):
    assert cli('encrypt', '--keep', '--password-stdin', 'doc.txt', stdin='pw\n')[0] == 0
    assert sorted(os.listdir(work)) == ['doc.txt', 'doc.txt.encrypted']
    os.unlink(work / 'doc.txt.encrypted')
    assert cli('encrypt', '--delete', '--password-stdin', 'doc.txt', stdin='pw\n')[0] == 0
    assert os.listdir(work) == ['doc.txt.encrypted']


def test_literal_paths_with_leading_hyphen_and_spaces(cli, work):
    (work / '-dash file.txt').write_bytes(b'x')
    assert cli('encrypt', '--password-stdin', '--', '-dash file.txt', stdin='pw\n')[0] == 0
    assert os.listdir(work) == ['-dash file.txt.encrypted']
    assert cli('decrypt', '--password-stdin', '--', '-dash file.txt.encrypted', stdin='pw\n')[0] == 0
    assert os.listdir(work) == ['-dash file.txt']


def test_password_starting_with_hyphen_via_positional_after_double_dash(cli, secret, work):
    assert cli('encrypt', '--', 'doc.txt', '-secret')[0] == 0
    assert cli('decrypt', '--', 'doc.txt.encrypted', '-secret')[0] == 0


def test_delete_command_is_literal_unless_glob(cli, work):
    for n in ('a*', 'abc', '-x'):
        (work / n).write_bytes(b'x')
    assert cli('delete', 'a*')[0] == 0
    assert sorted(os.listdir(work)) == ['-x', 'abc']
    assert cli('delete', '--', '-x')[0] == 0
    assert cli('delete', 'a*')[0] == 3  # literal 'a*' no longer exists
    assert cli('delete', '--glob', 'a*')[0] == 0
    assert os.listdir(work) == []


def test_text_commands_print_their_result(cli):
    status, token, _ = cli('encrypt_text', '--password-stdin', 'hola mundo', stdin='pw\n')
    assert status == 0
    status, text, _ = cli('decrypt_text', '--password-stdin', token.strip(), stdin='pw\n')
    assert (status, text.strip()) == (0, 'hola mundo')
    assert cli('decrypt_text', '--password-stdin', token.strip(), stdin='bad\n')[0] == 1


def test_directory_cli_round_trip(cli, work):
    make_tree(work / 'proj', {'a.txt': b'a', 'sub/b.txt': b'b'})
    assert cli('encrypt', '--password-stdin', 'proj', stdin='pw\n')[0] == 0
    assert os.listdir(work) == ['proj.zipencrypted']
    assert cli('decrypt', '--password-stdin', 'proj.zipencrypted', stdin='pw\n')[0] == 0
    assert tree(work / 'proj') == {'a.txt': b'a', 'sub': None, 'sub/b.txt': b'b'}


# --- password input -------------------------------------------------------------------------------------

def test_password_file(cli, secret, work):
    pw = work.parent / 'pw'
    pw.write_text('from a file\nignored second line\n')
    os.chmod(pw, 0o600)
    status, out, err = cli('encrypt', '--password-file', str(pw), 'doc.txt')
    assert status == 0 and 'Warning' not in err
    assert cs.decrypt_text(cs.encrypt_text('x', 'from a file'), 'from a file') == 'x'
    assert cli('decrypt', '--password-file', str(pw), 'doc.txt.encrypted')[0] == 0


def test_password_file_with_loose_permissions_warns(cli, secret, work):
    pw = work.parent / 'pw'
    pw.write_text('pw\n')
    os.chmod(pw, 0o644)
    status, out, err = cli('encrypt', '--password-file', str(pw), 'doc.txt')
    assert status == 0 and 'accessible by other users' in err


def _password_file(directory, data):
    path = directory / 'pw'
    path.write_bytes(data)
    os.chmod(path, 0o600)
    return str(path)


LIMIT = cs.MAX_PASSWORD_FILE_LINE


@pytest.mark.parametrize('data, expected_length', [
    (b'x' * (LIMIT - 1) + b'\n', LIMIT - 1),  # the whole line, terminator included, is exactly the limit
    (b'x' * LIMIT, LIMIT),  # no terminator at all
    (b'x' * (LIMIT - 2) + b'\r\n', LIMIT - 2),
    (b'short\n' + b'y' * (4 * LIMIT), 5),  # only the first line counts, whatever follows
])
def test_password_file_line_within_the_limit_is_used_completely(work, data, expected_length):
    password = cs.read_password(password_file=_password_file(work.parent, data))
    assert len(password) == expected_length and set(password) <= {'x', 's', 'h', 'o', 'r', 't'}


@pytest.mark.parametrize('data', [
    b'x' * LIMIT + b'\n',  # one byte over
    b'x' * (LIMIT + 1),
    b'x' * (LIMIT + 2) + b'\n',
    b'x' * (4 * LIMIT),
    b'x' * LIMIT + b'\r\r\r' + b'z' * 10,  # carriage returns must not hide the truncation
], ids=['newline-over', 'no-newline-over', 'crlf-over', 'huge', 'cr-padding'])
def test_oversized_password_file_line_is_rejected_not_truncated(cli, secret, work, data):
    pw = _password_file(work.parent, data)
    with pytest.raises(cs.CryptshieldError, match='refusing to use a truncated password'):
        cs.read_password(password_file=pw)
    status, out, err = cli('encrypt', '--password-file', pw, 'doc.txt')
    assert status == 1 and 'truncated password' in err and 'xxxxxxxx' not in err + out
    assert os.listdir(work) == ['doc.txt']  # nothing was encrypted, nothing deleted
    assert secret.read_bytes() == b'top secret'
    status, out, err = cli('decrypt', '--password-file', pw, 'doc.txt.encrypted')
    assert status == 1 and 'truncated password' in err


@pytest.mark.parametrize('stdin', ['', '\n', '\r\n'])
def test_empty_password_is_rejected(cli, secret, work, stdin):
    status, out, err = cli('encrypt', '--password-stdin', 'doc.txt', stdin=stdin)
    assert status == 1 and 'empty' in err
    assert os.listdir(work) == ['doc.txt']


def test_missing_password_source_without_terminal_fails_safely(cli, secret, work):
    status, out, err = cli('encrypt', 'doc.txt')
    assert status == 1 and '--password-stdin' in err
    assert os.listdir(work) == ['doc.txt']


def test_conflicting_password_sources_are_a_usage_error(cli, secret, work):
    assert cli('encrypt', '--password-stdin', '--password-file', 'x', 'doc.txt')[0] == 2
    assert cli('encrypt', '--password-stdin', 'doc.txt', 'extra-key', stdin='pw\n')[0] == 2
    assert os.listdir(work) == ['doc.txt']


def test_interactive_prompt_does_not_echo_and_confirms(cli, secret, work, monkeypatch):
    answers = iter(['typed-pw', 'typed-pw'])
    prompts = []

    def fake_getpass(prompt):
        prompts.append(prompt)
        return next(answers)
    monkeypatch.setattr(cs.getpass, 'getpass', fake_getpass)
    status, out, err = cli('encrypt', 'doc.txt', tty=True)
    assert status == 0 and len(prompts) == 2  # entered twice when encrypting
    assert 'typed-pw' not in out + err
    answers = iter(['typed-pw'])
    assert cli('decrypt', 'doc.txt.encrypted', tty=True)[0] == 0 and len(prompts) == 3


def test_interactive_prompt_mismatch_aborts_without_changes(cli, secret, work, monkeypatch):
    answers = iter(['one', 'two'])
    monkeypatch.setattr(cs.getpass, 'getpass', lambda prompt: next(answers))
    status, out, err = cli('encrypt', 'doc.txt', tty=True)
    assert status == 1 and 'do not match' in err
    assert os.listdir(work) == ['doc.txt']


def test_passwords_never_reach_logs_or_output(cli, secret, work, caplog):
    password = 'S3cr3t-PW-do-not-leak'
    cs.logger.setLevel(logging.DEBUG)
    with caplog.at_level(logging.DEBUG):
        _, out1, err1 = cli('encrypt', '--password-stdin', 'doc.txt', stdin=password + '\n')
        _, out2, err2 = cli('decrypt', '--password-stdin', 'doc.txt.encrypted', stdin='wrong-' + password + '\n')
        cs.encrypt_text('x', password)
        cs.decrypt_text(cs.encrypt_text('x', password), password)
        try:
            cs.decrypt_text(cs.encrypt_text('x', password), 'nope' + password)
        except cs.CryptshieldError as e:
            assert password not in str(e)
    everything = caplog.text + out1 + err1 + out2 + err2
    assert password not in everything and 'wrong-' + password not in everything
    cs.logger.setLevel(logging.INFO)


# --- real processes ---------------------------------------------------------------------------------------

def run_process(args, cwd, stdin=''):
    shim = os.path.join(os.path.dirname(str(cwd)), 'shim')
    base = os.path.realpath(os.path.dirname(str(cwd)))
    env = dict(os.environ, PYTHONPATH=SRC, **shred_shim(shim, base))
    env['PATH'] = shim + os.pathsep + env['PATH']  # children can only shred inside the sandbox
    return subprocess.run([sys.executable, '-m', 'cryptshield', *args], cwd=cwd, env=env,
                          input=stdin, capture_output=True, text=True, timeout=120)


def test_module_entry_point_and_exit_codes(work):
    (work / 'f.txt').write_text('data')
    ok = run_process(['encrypt', '--password-stdin', 'f.txt'], work, 'pw\n')
    assert ok.returncode == 0 and os.listdir(work) == ['f.txt.encrypted']
    bad = run_process(['decrypt', '--password-stdin', 'f.txt.encrypted'], work, 'nope\n')
    assert bad.returncode == 1 and 'Invalid password' in bad.stderr
    assert os.listdir(work) == ['f.txt.encrypted']
    assert run_process(['help'], work).returncode == 0
    assert run_process([], work).returncode == 1


def test_shell_wrapper_runs_the_command_exactly_once_and_forwards_status(work):
    wrapper = os.path.join(SRC, 'cryptshield', 'cryptshield.sh')
    env = dict(os.environ, PATH=os.path.dirname(sys.executable) + os.pathsep + os.environ['PATH'])
    result = subprocess.run(['bash', wrapper, 'help'], cwd=work, env=env, capture_output=True, text=True)
    assert result.returncode == 0 and result.stdout.count('Usage: cryptshield') == 1
    result = subprocess.run(['bash', wrapper, 'nonsense'], cwd=work, env=env, capture_output=True, text=True)
    assert result.returncode == 1 and result.stdout.count('Invalid command') == 1
