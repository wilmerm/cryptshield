#!/bin/bash

# Get selected files from Nemo environment variable or fallback to command line arguments
if [ -n "$NEMO_SCRIPT_SELECTED_FILE_PATHS" ]; then
    # Use Nemo's multi-selection environment variable
    SELECTED_FILES="$NEMO_SCRIPT_SELECTED_FILE_PATHS"
elif [ -n "$1" ]; then
    # Fallback to command line argument for backward compatibility
    SELECTED_FILES="$1"
else
    echo "Por favor, selecciona uno o más archivos o directorios."
    exit 1
fi

# Collect the selected paths into an array. Paths are only ever passed around as
# separate arguments, never spliced into a shell command string.
FILES=()
# A file name may contain a newline, which would split one selection into several
# paths in NEMO_SCRIPT_SELECTED_FILE_PATHS (one path per line). Nemo's URI list is
# percent-encoded (a newline is %0A), so decode that one into NUL-separated paths.
if [ -n "$NEMO_SCRIPT_SELECTED_URIS" ]; then
    while IFS= read -r -d '' file; do
        FILES+=("$file")
    done < <(python3 -c '
import sys
from urllib.parse import unquote_to_bytes
paths = []
for line in sys.stdin.read().split("\n"):
    if line:
        if not line.startswith("file:///"):
            sys.exit(0)  # not a local selection: use the plain path list instead
        paths.append(unquote_to_bytes(line[7:]) + b"\0")
sys.stdout.buffer.write(b"".join(paths))
' <<< "$NEMO_SCRIPT_SELECTED_URIS" 2>/dev/null)
fi
if [ "${#FILES[@]}" -eq 0 ]; then
    # The URI list could not be used (remote location, decoder failure). The plain
    # path list is only trustworthy if no name was split at a newline, which shows
    # as a different number of entries: refuse rather than act on split paths.
    if [ -n "$NEMO_SCRIPT_SELECTED_URIS" ] &&
        [ "$(grep -c . <<< "$NEMO_SCRIPT_SELECTED_URIS")" -ne "$(grep -c . <<< "$SELECTED_FILES")" ]; then
        echo "No se pudo interpretar la selección de forma segura. No se realizó ningún cambio."
        exit 1
    fi
    while IFS= read -r file; do
        if [ -n "$file" ]; then
            FILES+=("$file")
        fi
    done <<< "$SELECTED_FILES"
fi
FILE_COUNT=${#FILES[@]}

if [ "$FILE_COUNT" -eq 0 ]; then
    echo "No se seleccionaron archivos."
    exit 1
fi

# Create appropriate dialog text based on selection count
if [ "$FILE_COUNT" -eq 1 ]; then
    # Single file selected
    DIALOG_TEXT="Ingresa la clave para cifrar \"$(basename "${FILES[0]}")\":"
else
    # Multiple files selected
    DIALOG_TEXT="Ingresa la clave para cifrar $FILE_COUNT archivos seleccionados:"
fi

# Solicita la clave con zenity (sin mostrarla en pantalla)
KEY=$(zenity --entry --hide-text --text="$DIALOG_TEXT" --title="Clave de cifrado")

# Si el usuario no ingresa la clave, cancela la operación
if [ -z "$KEY" ]; then
    echo "Operación cancelada. No se proporcionó una clave."
    exit 1
fi

# Pide la clave dos veces al cifrar: una errata dejaría los datos irrecuperables
KEY2=$(zenity --entry --hide-text --text="Confirma la clave:" --title="Clave de cifrado")
if [ "$KEY" != "$KEY2" ]; then
    zenity --error --text="Las claves no coinciden. No se realizó ningún cambio." 2>/dev/null
    echo "Las claves no coinciden. Operación cancelada."
    exit 1
fi

# The password is handed over through a private (0600) file inside a private
# (0700) directory, never through command-line arguments, the environment or a
# generated shell command. The terminal session removes it when it finishes.
umask 077
PWDIR=$(mktemp -d "${XDG_RUNTIME_DIR:-${TMPDIR:-/tmp}}/cryptshield.XXXXXX") || exit 1
# printf is a shell builtin: the password never appears in a process listing.
# A failed or partial write must never reach CryptShield: a password file that is
# short, empty or missing would encrypt (and then delete the originals of) data
# under a password the user never typed. So the write is checked, then read back
# and compared; any doubt aborts and removes the directory before anything runs.
if ! printf '%s\n' "$KEY" > "$PWDIR/password" || [ "$(cat -- "$PWDIR/password" 2>/dev/null)" != "$KEY" ]; then
    rm -rf -- "$PWDIR"
    unset KEY KEY2
    zenity --error --text="No se pudo guardar la clave de forma segura. No se realizó ningún cambio." 2>/dev/null
    echo "Error: no se pudo escribir el archivo temporal de la clave. No se realizó ningún cambio."
    exit 1
fi
unset KEY KEY2

# Static script run inside the terminal. It receives the password directory and
# the selected paths as positional parameters.
RUNNER=$(cat <<'EOF'
pwdir=$1
shift
trap 'rm -rf -- "$pwdir"' EXIT HUP INT TERM

run_cryptshield() {
    if command -v cryptshield >/dev/null 2>&1; then
        cryptshield "$@"
    else
        python3 -m cryptshield "$@"
    fi
}

status=0
for file in "$@"; do
    if [ -e "$file" ] || [ -L "$file" ]; then
        echo "Cifrando \"$file\"..."
        run_cryptshield encrypt --password-file "$pwdir/password" -- "$file"
        rc=$?
        if [ "$rc" -eq 3 ]; then
            echo "Aviso: la operación se completó, pero no se pudo eliminar el original/cifrado (ver mensaje anterior)."
            status=1
        elif [ "$rc" -ne 0 ]; then
            echo "Error: no se pudo cifrar \"$file\". No se eliminó ningún dato original."
            status=1
        fi
    else
        echo "Error: El archivo \"$file\" no existe."
        status=1
    fi
done
rm -rf -- "$pwdir"
if [ "$status" -eq 0 ]; then
    echo 'Operación de cifrado completada.'
else
    echo 'Operación de cifrado finalizada con errores.'
fi
echo 'Presiona Enter para cerrar...'
read -r
exit "$status"
EOF
)

# Ejecuta el comando en una nueva terminal
if ! gnome-terminal -- bash -c "$RUNNER" cryptshield-nemo "$PWDIR" "${FILES[@]}"; then
    rm -rf -- "$PWDIR"
    echo "Error: no se pudo abrir la terminal."
    exit 1
fi
