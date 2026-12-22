# Shared campaign entry points; import from a benchmark's top-level Justfile.

# New campaign on Loftix + upstream Taosc 0.3.0-alpha.14 (without local Taosc fixes; keeps QEMUAFL low-address guard).
[positional-arguments]
experiment-taosc-llm-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-taosc-llm "$@"

# New paired campaign on Loftix + upstream Taosc 0.3.0-alpha.14 (without local Taosc fixes; keeps QEMUAFL low-address guard).
[positional-arguments]
experiment-taosc-llm-paired-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-taosc-llm-paired "$@"

# New campaign on Loftix + Taosc 0.3.0-alpha.14 with local Taosc and QEMUAFL fixes.
[positional-arguments]
experiment-taosc-llm-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-taosc-llm "$@"

# New paired campaign on Loftix + Taosc 0.3.0-alpha.14 with local Taosc and QEMUAFL fixes.
[positional-arguments]
experiment-taosc-llm-paired-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-taosc-llm-paired "$@"

[positional-arguments]
_experiment-taosc-llm-tmp taosc_mode recipe *args:
    #!/usr/bin/env bash
    set -euo pipefail
    taosc_mode=$1; recipe=$2; shift 2
    case "$taosc_mode" in
        bug|patched) ;;
        *) echo "Expected taosc_mode: bug or patched, got: $taosc_mode" >&2; exit 2 ;;
    esac
    overlay=$(mktemp -d)
    trap 'rm -rf -- "$overlay"' EXIT
    patches=../../agent-docs/resources
    mkdir "$overlay/loftix" "$overlay/patches"
    cp ../../utils/loftix/loftix/{emulation,fuzzing,logging,synthesis}.scm "$overlay/loftix/"
    for p in ../../utils/loftix/patches/*; do
        [[ -f "$p" ]] && cp "$p" "$overlay/patches/"
    done
    cp "$patches/qemuafl-guest-base-null-guard-minimal.patch" "$overlay/patches/"
    cat >> "$overlay/loftix/emulation.scm" <<'SCM'
    (let ((qemu qemu-for-binradar-stacktrace))
      (set! qemu-for-binradar-stacktrace
        (package
          (inherit qemu)
          (source
            (origin
              (inherit (package-source qemu))
              (patches
                (append (origin-patches (package-source qemu))
                        (search-patches "patches/qemuafl-guest-base-null-guard-minimal.patch"))))))))
    SCM
    if [[ "$taosc_mode" == patched ]]; then
        cp "$patches/taosc-stack-measure-guard-minimal.patch" "$overlay/patches/"
        cp "$patches/taosc-alpha14-cwe823-filter-minimal.patch" "$overlay/patches/"
        cp "$patches/taosc-init-dest-timeout-minimal.patch" "$overlay/patches/"
        cat >> "$overlay/loftix/synthesis.scm" <<'SCM'
    (let ((base taosc))
      (set! taosc
        (package
          (inherit base)
          (source
            (origin
              (inherit (package-source base))
              (patches
                (append (origin-patches (package-source base))
                        (search-patches "patches/taosc-stack-measure-guard-minimal.patch"
                                        "patches/taosc-alpha14-cwe823-filter-minimal.patch"
                                        "patches/taosc-init-dest-timeout-minimal.patch"))))))))
    SCM
    fi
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
