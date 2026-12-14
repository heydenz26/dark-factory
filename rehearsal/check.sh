#!/bin/sh
set -eu

script_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
target="$script_dir/hello.txt"

if [ ! -f "$target" ]; then
    printf '%s\n' 'FAIL: rehearsal/hello.txt is missing' >&2
    exit 1
fi

if ! printf '%s\n' 'dark factory rehearsal ok' | cmp -s - "$target"; then
    printf '%s\n' 'FAIL: rehearsal/hello.txt does not match the exact expected bytes' >&2
    exit 1
fi

printf '%s\n' 'PASS: rehearsal/hello.txt matches the exact expected bytes'
