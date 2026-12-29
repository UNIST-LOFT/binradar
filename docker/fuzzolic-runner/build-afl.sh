#!/bin/sh
set -eu

# Build the initialized submodules from the Docker context, not a floating clone.
cd "$AFL_PATH"
test -f qemu_mode/qemuafl/configure || {
    echo 'Initialize the checkout with git submodule update --init --recursive before building.' >&2
    exit 1
}
make -j"$(nproc)" all
cd qemu_mode
/usr/bin/python3 -m venv venv
. venv/bin/activate
python -m pip install --no-cache-dir meson==0.56.2
NO_CHECKOUT=1 ./build_qemu_support.sh
test -x ../afl-qemu-trace
test -f ../libqasan.so
