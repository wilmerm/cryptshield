#!/bin/bash

# Thin wrapper: run the cryptshield CLI from a source checkout, forwarding every
# argument unchanged (exactly once) and propagating its exit status.
exec env PYTHONPATH="$(dirname "$(dirname "$(realpath "$0")")")" python3 -m cryptshield "$@"
