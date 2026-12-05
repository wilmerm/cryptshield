# Secure Encryption, Deletion, and Metadata Cleaning Application

This Python application allows you to encrypt files and directories with a password (scrypt key derivation + authenticated streaming encryption), delete them on a best-effort basis with the **shred** command, and clean metadata from various file formats. It is useful for protecting sensitive data. **Secure deletion cannot be guaranteed on every kind of storage; see [Secure deletion limitations](#secure-deletion-limitations).**

## **Main Features**

- **Verified Encryption:** Encrypts files and directories with a password. The output is verified (decrypted again and compared with the original) and synchronized to disk before the original is touched.
- **Best-effort Deletion:** Overwrites and removes files and directories with the **shred** command (see the limitations below).
- **Metadata Cleaning:** Removes metadata from images, documents, PDFs, and multimedia files while preserving file functionality.
- **Recursive Processing:** Supports encrypting and deleting files within directories recursively.
- **User Confirmation Options:** Can be configured to require user confirmation before encrypting or deleting files.

## **Requirements**

- Python 3.10 or newer
- Required libraries (installed automatically by `pip install cryptshield`): `cryptography`, `pillow`
- Optional libraries for metadata cleaning of PDF, DOCX, XLSX and audio/video files: `PyPDF2`, `python-docx`, `openpyxl`, `mutagen` (not installed automatically; see [Installing from PyPI](#installing-from-pypi))
- `shred` (GNU coreutils) for deletion. `zip`/`unzip` are **not** needed anymore.

---

## **Usage**

### **Running `cryptshield`**

#### Basic syntax:

```sh
cryptshield <command> [options] [--] <arguments>
```

#### Examples:

```sh
# Encrypt a file or directory (asks for the password twice, without echo).
# The original is deleted only after the output was verified.
cryptshield encrypt /path/to/file
cryptshield encrypt --keep /path/to/directory      # keep the original

# Decrypt (never overwrites existing files)
cryptshield decrypt /path/to/file.encrypted
cryptshield decrypt /path/to/directory.zipencrypted

# Non-interactive password input (no password on the command line)
printf '%s\n' "$PASSWORD" | cryptshield encrypt --password-stdin /path/to/file
cryptshield decrypt --password-file ~/.secrets/pw /path/to/file.encrypted

# Encrypt / decrypt a text
cryptshield encrypt_text "Sample text"
cryptshield decrypt_text "Q1NIRAIB..."

# Best-effort file deletion (paths are literal)
cryptshield delete /path/to/file
cryptshield delete -- '-file with [odd] *name*'
cryptshield delete --glob '/tmp/old/*.log'          # explicit wildcards

# Clean metadata from files
cryptshield clean_metadata /path/to/image.jpg /path/to/document.pdf

# Clean metadata with essential information preserved
cryptshield clean_metadata /path/to/file.jpg true true true

# Clean metadata without backup (not recommended)
cryptshield clean_metadata /path/to/file.pdf false false true
```

---

## **Encryption, safety guarantees and compatibility**

### Password input

Passwords can be typed at a prompt (no echo; asked twice when encrypting), read from the first line of standard input (`--password-stdin`) or of a file (`--password-file FILE`). The legacy positional form `cryptshield encrypt PATH KEY` still works but prints a warning, because command-line arguments are visible in shell history and process listings. The first line of a password file may be at most 65536 bytes including its line terminator; a longer one is refused instead of being silently cut short, because data must never be encrypted under a password nobody typed. A password is always required: **nothing is ever encrypted with a machine-derived default key anymore.** A password that starts with `-` can be given after `--`.

### Encryption format (version 2)

* Key derivation: **scrypt** (N = 2^17, r = 8, p = 1, about 128 MiB of memory) with a random 16-byte salt per file. Salt and parameters are stored in a 25-byte header together with an explicit format version; the header is authenticated.
* Encryption: **ChaCha20-Poly1305** in the standard STREAM construction (64 KiB chunks, counter + "last chunk" nonce, as used by age and Tink). Wrong passwords, corruption, truncation, reordering and appended data are detected. Memory use is constant regardless of file size (apart from the scrypt memory above). Fernet cannot stream, which is why it is not used for new data.
* KDF parameters read from a file are bounded (2^14 ≤ N ≤ 2^20, r ≤ 16, p ≤ 8, at most 512 MiB of memory) and validated before any key derivation, so a hostile file cannot make the program consume unbounded resources.
* Directories are stored as ZIP archives (`<dir>.zipencrypted`) that are streamed straight into the encryptor and read back through a decrypting reader: **no plaintext archive is ever written to disk**. Symbolic links, special files and unrepresentable names inside a directory make the operation fail before anything is written.
* Legacy files (Fernet with an MD5 derived key, including `.zipencrypted` archives made by `zip`) are still decrypted. They have no streaming, so they are loaded in memory while being decrypted. Legacy data that used the old machine-derived default key can still be opened by passing no key to the library functions `decrypt` and `decrypt_text` (the command line always asks for a password).

### What happens during `encrypt`

1. The output is written to a private temporary file next to the destination, flushed and `fsync`ed.
2. It is decrypted again from the password and compared (SHA-256, size, archive member list) with the original data.
3. It is published **without ever replacing an existing file** (`renameat2(RENAME_NOREPLACE)`, falling back to `link()`/exclusive creation) and the directory is synchronized.
4. Only then is the original removed, and only if it is unchanged (stat signature, link count) since it was read. For a directory the whole tree must match the verified snapshot; only the archived files are deleted, never anything else.

If any step fails the original is left untouched and temporary files are removed. If only the final deletion fails, the verified output is kept and the command reports it explicitly.

`decrypt` follows the same rules in reverse: it decrypts into a temporary file or a private staging directory, verifies and publishes it without overwriting, and only then deletes the encrypted file (`--keep` preserves it). Archives are validated first: absolute paths, `..`, links, special files, duplicate or clashing entries and several top-level entries are rejected. Directories are extracted **next to the encrypted file** (older versions used the current working directory).

While encrypting, temporary files only contain ciphertext. While **decrypting**, the temporary file holds the plaintext. Every temporary file is created with mode `0600` and keeps it through verification and publication; only afterwards, through the still-open file descriptor, does it receive its final mode (below). If that last step fails, the published file keeps the private mode `0600`, the command reports an error and the source is **not** deleted. An archive is extracted into a staging directory created with mode `0700`; the members inside get their final modes there, so what keeps them private until publication is that directory, not their own modes. It is removed on failure, on Ctrl-C, and on `SIGHUP`/`SIGTERM` (for example closing the terminal). If the process is killed hard (`SIGKILL`, power loss), a `.cryptshield-*.tmp` file or directory may remain next to the target and, when decrypting, may contain partial plaintext: delete it yourself (it is not shredded automatically).

Final permissions: a single decrypted file (and every encrypted output) gets the default permissions of your `umask` once it is published, not the mode of the file that was originally encrypted. Members of a decrypted directory archive keep the permission bits recorded in the archive (owner always at least read for files, and read/write/search for directories; no set-uid/set-gid/sticky bits) and the `umask` is **not** applied to them. Restrict decrypted data yourself if it is sensitive.

### Exit status

| Status | Meaning |
| --- | --- |
| 0 | Success |
| 1 | Error (nothing was published, or the operation was refused) |
| 2 | Invalid command line |
| 3 | The output is complete and verified, but deleting the original (or the encrypted file) failed or was refused |

### Secure deletion limitations

`shred` overwrites a file in place and removes it. **That does not guarantee that the data is unrecoverable** on SSDs and other flash storage (wear levelling and remapped blocks), copy-on-write or log-structured filesystems (btrfs, ZFS, APFS, ...), filesystems with data journalling, snapshots, RAID, network or cloud storage, and backups. Treat deletion as a best-effort measure and use full-disk encryption when you need stronger assurance. CryptShield also refuses to overwrite a file that has several hard links (the other names would be destroyed) and to delete special files; symbolic links are removed without being followed. There is an unavoidable window between checking a path and deleting it in which a local attacker able to modify the directory could swap the path.

`cryptshield delete` treats paths literally (a trailing `/` on a symbolic link still refers to the link, which is removed without touching its target); use `--glob` for wildcards.

`--glob` supports `*`, `?`, `[...]` and `**` (any number of directories), and names starting with `.` only match a pattern component that also starts with `.` (so `*` skips hidden files and `**` skips hidden directories). **Wildcards never descend into symbolic links**: a link to a directory matched by `*` or `**` is itself a match (and deleting it removes only the link) but its contents are not listed, so a link can neither bring outside files into the result nor create a traversal loop. A symbolic link among the literal leading components of a pattern (`outlink/*.txt`) is refused instead of being followed; give the real path. Every pattern is expanded completely and validated before the first deletion, and a pattern with no matches, or with a directory that cannot be read, is an error. As with any check-then-act sequence, a local attacker who can modify the directories while the command runs could still swap a component for a link between expansion and deletion.

Before anything is traversed or changed, every target (including those produced by `--glob`) is validated by `delete`, `encrypt` and `decrypt` alike: empty paths, the filesystem root and any alias of it (`/`, `//`, `/.`, `/..`, a bind mount of `/`), and any path whose last component is `.` or `..` (`.`, `..`, `dir/.`, `dir/..`) are refused, and nothing is processed if one of them is present. Use the real name of the file or directory. Names that merely resemble them, such as `.hidden`, `..hidden` or `...`, are ordinary names and remain valid. A missing path, a refused file or a failed `shred` is reported and the exit status is 3 (the other paths are still processed).

### Compatibility changes

* New files use the version 2 format and **cannot be opened by older CryptShield versions** (older files can be opened by this version).
* A password is mandatory for encryption; the machine-derived default key is only accepted for decrypting legacy data.
* `cryptshield delete` no longer expands wildcards unless `--glob` is given (shell globbing still works as usual before CryptShield runs).
* `encrypt`, `decrypt` and `delete` refuse `.`, `..` and the filesystem root (for example `cryptshield encrypt .` no longer works: give the directory's name).
* `encrypt`, `decrypt` and `delete` refuse a path that goes **through a symbolic link before its last component**: with `outlink -> /elsewhere`, `outlink/file.txt` is refused, while `outlink` itself can still be deleted (the link is removed, never its target) and `encrypt`/`decrypt` still refuse a link given as the file. Only the components written in the path are examined, so a relative name is unaffected by how the current directory was reached. **Compatibility:** a path whose directories include a link, for example `/var/run/x` on systems where `/var/run` is a link to `/run`, a symlinked home or `/tmp`, or a file chosen in Nemo below a linked folder, is refused; give the real path (`readlink -f` on the directory shows it). The refusal is made before anything is traversed, written or deleted, and a batch with one such path processes none of them.
* This check is made *before* the operation. It does **not** protect against a local attacker who can replace a directory with a link between the check and the operation, which is the residual race described above; closing that window would need descriptor-based (`openat`/`O_NOFOLLOW`) traversal, which CryptShield does not implement.
* `encrypt`/`decrypt` refuse to overwrite existing files and symbolic links, and `decrypt` only accepts names ending in `.encrypted` or `.zipencrypted`.
* `encrypt_text` returns/prints a URL-safe base64 text (`Q1NIRA...`) instead of a Fernet token. `encrypt_text`/`decrypt_text` now print their result on the command line.
* `--keep` (alias `--no-delete`) keeps the original; `--delete` (the default) is accepted explicitly. Previously any third argument meant "delete".

---

## **Metadata Cleaning Feature**

The metadata cleaning feature provides secure removal of metadata from various file formats while maintaining the primary functionality of files. This feature complies with DoD 5220.22-M standards for secure deletion.

### **Supported File Formats**

- **Images:** JPEG, PNG, TIFF, GIF
  - Removes: EXIF data, GPS coordinates, camera information, comments, timestamps
- **Documents:** PDF, DOCX, XLSX, PPTX
  - Removes: Author information, creation/modification dates, comments, document properties, edit history
- **Multimedia:** MP3, MP4, AVI, MOV, WAV, FLAC
  - Removes: ID3 tags, artist, album, comments, metadata
- **Text Files:** TXT, RTF
  - Removes: File system metadata where applicable

### **Metadata Cleaning Options**

1. **preserve_essential** (true/false): Whether to preserve essential metadata like title and creator
2. **backup** (true/false): Whether to create backups before cleaning (recommended)
3. **verify** (true/false): Whether to verify metadata removal after cleaning

### **Security Features**

- **Secure Backup Management:** Creates temporary backups during processing, removes them after successful verification
- **Verification Process:** Confirms metadata has been successfully removed
- **Audit Logging:** Detailed logs of all metadata cleaning operations
- **DoD 5220.22-M Compliance:** Follows secure deletion standards
- **Forensic Recovery Prevention:** Ensures metadata cannot be recovered

### **Examples**

```sh
# Basic metadata cleaning
cryptshield clean_metadata /path/to/photo.jpg

# Clean multiple files
cryptshield clean_metadata /path/to/photo.jpg /path/to/document.pdf /path/to/music.mp3

# Preserve essential metadata (title, creator)
cryptshield clean_metadata /path/to/document.pdf true

# Clean without backup (faster, but less safe)
cryptshield clean_metadata /path/to/file.jpg false

# Full control: preserve_essential=false, backup=true, verify=true
cryptshield clean_metadata /path/to/file.jpg false true true
```

---

## Release Information

### Release notes: version 2.0.0

Version 2.0.0 is a **major release with breaking changes** (see "Breaking changes and migration" below). It is distributed on **PyPI**; the Debian package is a separate channel (see [Debian package](#debian-package)).

**Highlights**

* **Versioned streaming encryption.** New files use format version 2: scrypt key derivation (N = 2^17, r = 8, p = 1, random 16-byte salt) and ChaCha20-Poly1305 in a chunked STREAM construction. The header is authenticated; wrong passwords, corruption, truncation and reordering are detected. Memory use stays constant for large files and directories are streamed without ever writing a plaintext archive.
* **Backward-compatible decryption.** Legacy data (Fernet with an MD5-derived key, including legacy `.zipencrypted` archives) can still be decrypted. It is never written again.
* **Verified encryption and safer deletion.** The encrypted output is re-read, decrypted and compared with the original, and synchronized to disk, before the original is removed. The original is removed only if it is unchanged. If deletion fails, the verified output is kept and exit status 3 is returned.
* **No-overwrite publication.** Results are published without ever replacing an existing file (`renameat2(RENAME_NOREPLACE)`, falling back to `link()`/exclusive creation). `encrypt` and `decrypt` refuse to overwrite existing files and symbolic links.
* **Password handling and temporary plaintext protection.** Passwords are prompted without echo (twice when encrypting), or read with `--password-stdin` / `--password-file`. Temporary files are created with mode `0600`, decrypted archives are extracted into a `0700` staging directory, and temporary data is removed on failure, Ctrl-C, `SIGHUP` and `SIGTERM`.
* **Filesystem path restrictions.** `encrypt`, `decrypt` and `delete` refuse empty paths, the filesystem root and its aliases, names ending in `.` or `..`, and paths that go through a symbolic link before the last component. `delete` treats paths literally unless `--glob` is given.
* **Nemo integration improvements.** The scripts pass the selected paths as separate arguments (never spliced into a command string, newline-safe through Nemo's URI list), hand the password to the terminal through a private `0600` file instead of the command line, verify that file before running, and report failures and partial results.

**Breaking changes and migration**

* Files encrypted with 2.0.0 **cannot be opened by CryptShield 1.x**. Decrypt them with 2.x. Existing 1.x data keeps working with 2.x; to move it to the new format, decrypt it with `--keep` and encrypt the result again, then remove the old file yourself once you have checked the new one.
* A password is mandatory for encryption. The machine-derived default key is no longer used for new data (it is only accepted by the library functions `decrypt`/`decrypt_text` for reading legacy data). Passing the password as a positional argument still works but prints a warning; prefer the prompt, `--password-stdin` or `--password-file`.
* `encrypt_text` returns a URL-safe base64 text (`Q1NIRA...`) instead of a Fernet token. `decrypt_text` still accepts legacy tokens.
* `encrypt` deletes the original only after verification; use `--keep` (alias `--no-delete`) to keep it. Previously any third argument meant "delete".
* `decrypt` only accepts names ending in `.encrypted` or `.zipencrypted`, never overwrites, and extracts directories next to the encrypted file (not into the current directory).
* `cryptshield delete` no longer expands wildcards unless `--glob` is given.
* `.`, `..`, the filesystem root and paths through a symbolic link directory are refused. Scripts that used `cryptshield encrypt .` or relied on symlinked directories (for example `/var/run/...`, a symlinked home or `/tmp`) must pass the real path.
* New exit status 3: the output is complete and verified, but deleting the original (or the encrypted file) failed. Scripts that treated any non-zero status identically should handle it.

**Documented security limitations**

* Secure deletion is **best effort**: `shred` cannot guarantee unrecoverability on SSDs and flash storage, copy-on-write or journalling filesystems, snapshots, RAID, network/cloud storage or backups ([details](#secure-deletion-limitations)).
* Path checks are made before the operation. A local attacker who can modify directories while the command runs could still swap a component for a link; CryptShield does not implement descriptor-based (`openat`/`O_NOFOLLOW`) traversal.
* If the process is killed hard (`SIGKILL`, power loss) a `.cryptshield-*.tmp` file or directory may remain and, when decrypting, may contain partial plaintext.
* The legacy format (Fernet with an MD5-derived key) is weak and is kept read-only for recovery only; it is loaded in memory while decrypted.
* The test safeguards reduce risk but are not an operating-system security boundary ([details](#test-safeguards-defense-in-depth-not-isolation)).

### Installing from PyPI

```bash
pip install cryptshield==2.0.0
```

This installs the required dependencies (`cryptography`, `pillow`) and the `cryptshield` command (also available as `python -m cryptshield`). Metadata cleaning of PDF, DOCX, XLSX and audio/video files additionally needs optional libraries, which are not installed automatically:

```bash
pip install PyPDF2 python-docx openpyxl mutagen
```

`shred` (GNU coreutils) must be available for deletion.

### Debian package

The Debian package is distributed separately from PyPI. The latest `.deb` published on GitHub is **1.1.1**, which predates the 2.0.0 changes described above (it uses the old format and the old command-line behavior). A 2.0.0 `.deb` has not been published yet.

[Download Cryptshield 1.1.1 (.deb)](https://github.com/wilmerm/cryptshield/releases/download/v1.1.1/cryptshield_1.1.1_all.deb)

#### Installation of the Debian package (1.1.1)

To install the package on your system, run the following command:

```bash
wget https://github.com/wilmerm/cryptshield/releases/download/v1.1.1/cryptshield_1.1.1_all.deb

sudo dpkg -i cryptshield_1.1.1_all.deb
```

After installation, you can run the `cryptshield` command by simply typing:

```bash
cryptshield encrypt [FILE] [KEY]
```

If you encounter any issues with dependencies, you can resolve them using:

```bash
sudo apt-get install -f
```

---

## **Setup**

Ensure the required libraries are installed using the following command:

```sh
pip install -r requirements.txt
```

`shred` (GNU coreutils) must be available for deletion. Administrator privileges are only needed to delete files you do not own.

### Running the tests

```sh
python -m venv .venv && . .venv/bin/activate
pip install -e . -r requirements.txt -r requirements-dev.txt
python -m pytest
```

#### Test safeguards (defense in depth, not isolation)

Tests build their data in pytest's temporary directory and every test starts in a disposable working directory. Tests that pass dangerous arguments (`/`, `/.`, `..`, a link to `/`) never rely on CryptShield, or on the guard below, to keep them away from the real filesystem: they replace the destructive and traversing primitives with failing stubs or recording fakes, and the tests of the guard itself only run it on top of recording fakes. In addition, an autouse fixture in `tests/conftest.py` makes the primitives that the `cryptshield` module uses to modify or traverse the filesystem refuse any path that does not resolve (symbolic links included, using `realpath` only) inside pytest's temporary directory.

These safeguards **do not provide complete filesystem isolation** and are **not an operating-system security boundary**:

* only the explicitly listed primitives are checked (`_GUARDS` in `tests/conftest.py`); a new primitive used by the code is unguarded until it is added;
* native calls made through `ctypes` (the `renameat2` publication path) are not intercepted;
* child processes (the Nemo scripts, `python -m cryptshield`) are only shielded for `shred`; their other file operations are unchecked, so their paths are test constants inside the temporary directory;
* the pytest temporary directory is shared by all tests, which are therefore not isolated from one another;
* some tests deliberately pass absolute or `..` paths, or read real paths such as `/tmp/evil.txt` to prove nothing was written there; they rely on stubs and fakes, not on a temporary working directory;
* mutation testing of the safeguards is not part of the suite.


### Installation and `.deb` Package Creation

Follow these steps to create and install the `.deb` package for *Cryptshield*:

#### 1. Build the Package
Run:
```bash
dpkg-buildpackage -us -uc
```

#### 2. Install and Test
```bash
sudo dpkg -i ../cryptshield_<version>_all.deb
cryptshield
```

If there are dependency issues, fix them with:
```bash
sudo apt-get install -f
```

### Building and Publishing the Library

To compile and upload the library to PyPI, follow these steps:

1. Ensure you have the necessary dependencies:

    ```sh
    pip install build twine
    ```

2. Build the package:

    ```sh
    python -m build
    ```

3. (Optional) Verify the package:

    ```sh
    twine check dist/*
    ```

4. Upload the package to PyPI:

    ```sh
    python -m twine upload dist/*
    ```

---

## **Contributing**

If you'd like to contribute to this project or report an issue, feel free to open an issue or submit a pull request on GitHub.

---

## **License**

This application is distributed under the **MIT License**.

## Contribution 💗

If you find value in this project and would like to show your support, please consider making a donation via PayPal:

[Donate on PayPal](https://paypal.me/martinezwilmer?country.x=DO&locale.x=es_XC)

Your generosity helps us to continue improving and maintaining this project. We appreciate every contribution, however small. Thanks for being part of our community!
