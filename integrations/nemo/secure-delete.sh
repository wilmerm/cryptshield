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
    DIALOG_TEXT="¿Estás seguro de que deseas eliminar \"$(basename "${FILES[0]}")\"?"
else
    # Multiple files selected
    DIALOG_TEXT="¿Estás seguro de que deseas eliminar $FILE_COUNT archivos seleccionados?"
fi

# Muestra una ventana de confirmación con zenity
# Si el usuario acepta, ejecuta el comando
if zenity --question --text="$DIALOG_TEXT" --title="Confirmación de eliminación"; then
    # Static script run inside the terminal; paths arrive as positional
    # parameters (never spliced into a command string) and are deleted literally.
    RUNNER=$(cat <<'EOF'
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
        echo "Eliminando \"$file\"..."
        run_cryptshield delete -- "$file" || status=1
    else
        echo "Error: El archivo \"$file\" no existe."
        status=1
    fi
done
if [ "$status" -eq 0 ]; then
    echo 'Operación de eliminación completada.'
else
    echo 'Operación de eliminación finalizada con errores.'
fi
echo 'Presiona Enter para cerrar...'
read -r
exit "$status"
EOF
)

    # Ejecuta el comando de eliminación en una nueva terminal
    gnome-terminal -- bash -c "$RUNNER" cryptshield-nemo "${FILES[@]}"
else
    echo "Operación cancelada."
fi
