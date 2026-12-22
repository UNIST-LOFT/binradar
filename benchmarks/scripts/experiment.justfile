# Shared campaign entry points; import from a benchmark's top-level Justfile.

# New campaign with temporary QASAN patches; accepts [WORKDIR [PATCHDIR [PLAN]]] and scheduler options.
[positional-arguments]
experiment-taosc-llm-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp experiment-taosc-llm "$@"

# New paired campaign with temporary QASAN patches; accepts [WORKDIR [PATCHDIR [PLAN]]] and scheduler options.
[positional-arguments]
experiment-taosc-llm-paired-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp experiment-taosc-llm-paired "$@"

[positional-arguments]
_experiment-taosc-llm-tmp recipe *args:
    #!/usr/bin/env bash
    set -euo pipefail
    recipe=$1; shift
    overlay=$(mktemp -d)
    trap 'rm -rf -- "$overlay"' EXIT
    patches=../../agent-docs/resources
    mkdir "$overlay/loftix" "$overlay/patches"
    cp ../../utils/loftix/loftix/{emulation,fuzzing,synthesis}.scm "$overlay/loftix/"
    cp ../../utils/loftix/patches/aflplusplus-optimize-qasan-memset.patch "$overlay/patches/"
    patch --batch --forward -F0 -d "$overlay" -p1 < "$patches/taosc-qasan-minimal.patch"
    cp "$patches/libqasan-allocator-frame-minimal.patch" "$overlay/patches/"
    cp "$patches/taosc-cwe823-maps-minimal.patch" "$overlay/patches/"
    cp "$patches/taosc-init-dest-timeout-minimal.patch" "$overlay/patches/"
    cp "$patches/qemuafl-shadow-stack-pop-minimal.patch" "$overlay/patches/"
    cp "$patches/qemuafl-guest-sigsegv-minimal.patch" "$overlay/patches/"
    cp "$patches/qemuafl-guest-base-null-guard-minimal.patch" "$overlay/patches/"
    cat >> "$overlay/loftix/emulation.scm" <<'SCM'
    (let ((qemu qemu-for-aflplusplus-for-binradar))
      (set! qemu-for-aflplusplus-for-binradar
        (package
          (inherit qemu)
          (source
            (origin
              (inherit (package-source qemu))
              (patches
                (append (origin-patches (package-source qemu))
                        (search-patches "patches/qemuafl-shadow-stack-pop-minimal.patch"
                                        "patches/qemuafl-guest-sigsegv-minimal.patch"
                                        "patches/qemuafl-guest-base-null-guard-minimal.patch"))))))))
    SCM
    cat >> "$overlay/loftix/fuzzing.scm" <<'SCM'
    (set! aflplusplus-for-binradar
      (package
        (inherit aflplusplus-for-binradar)
        (source
          (origin
            (inherit (package-source aflplusplus-for-binradar))
            (patches (search-patches "patches/libqasan-allocator-frame-minimal.patch"))))))
    SCM
    cat >> "$overlay/loftix/synthesis.scm" <<'SCM'
    (set! taosc
      (package
        (inherit taosc)
        (source
          (origin
            (inherit (package-source taosc))
            (patches (search-patches "patches/taosc-cwe823-maps-minimal.patch"
                                     "patches/taosc-init-dest-timeout-minimal.patch"))))))
    SCM
    # Both subject recipes start their own `guix shell taosc`.
    export GUIX_PACKAGE_PATH="$overlay${GUIX_PACKAGE_PATH:+:$GUIX_PACKAGE_PATH}"
    taosc_init=$(guix shell taosc -- sh -c 'readlink -f "$(command -v taosc-init)"')
    echo "$taosc_init"
    taosc_prefix=$(dirname "$(dirname "$taosc_init")")
    afl_qemu=$(sed -n 's/.* \([^ ]*afl-qemu-trace\) -singlestep.*/\1/p' "$taosc_prefix/libexec/taosc/helpers" | head -n 1)
    test -x "$afl_qemu"
    export BINRADAR_QASAN_QEMU="$afl_qemu"
    just --justfile {{quote(justfile())}} "$recipe" "$@"

# New streaming campaign: [WORKDIR [PATCHDIR [PLAN]]] [--from-stage STAGE] [--exp-list PATH] ...
[positional-arguments]
experiment-taosc-llm *args:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(justfile_directory() / "../scripts/experiment.py")}} run "$@"

# New paired campaign: [WORKDIR [PATCHDIR [PLAN]]] [--from-stage STAGE] [--exp-list PATH] ...
[positional-arguments]
experiment-taosc-llm-paired *args:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(justfile_directory() / "../scripts/experiment.py")}} run --paired "$@"

# Read-only campaign views; RUN may be a timestamp or a campaign directory.
[positional-arguments]
experiment-status run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(justfile_directory() / "../scripts/experiment.py")}} status "$@"

[positional-arguments]
experiment-watch run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(justfile_directory() / "../scripts/experiment.py")}} watch "$@"

[positional-arguments]
experiment-log subject stage="" run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(justfile_directory() / "../scripts/experiment.py")}} log "$@"
