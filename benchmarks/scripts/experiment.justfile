# Shared campaign entry points; import from a benchmark's top-level Justfile.

# New campaign on Loftix + upstream Taosc 0.3.0-alpha.16 (without local Taosc fixes; uses Guix-built checkout QASAN peers).
[positional-arguments]
experiment-taosc-llm-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-taosc-llm "$@"

# New paired campaign on Loftix + upstream Taosc 0.3.0-alpha.16 (without local Taosc fixes; uses Guix-built checkout QASAN peers).
[positional-arguments]
experiment-taosc-llm-paired-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-taosc-llm-paired "$@"

# New campaign on Loftix + Taosc 0.3.0-alpha.16 with local Taosc fixes and Guix-built checkout QASAN peers.
[positional-arguments]
experiment-taosc-llm-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-taosc-llm "$@"

# New paired campaign on Loftix + Taosc 0.3.0-alpha.16 with local Taosc fixes and Guix-built checkout QASAN peers.
[positional-arguments]
experiment-taosc-llm-paired-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-taosc-llm-paired "$@"

# Incremental GPE campaign variants using the same Taosc/QEMUAFL overlay as staged campaigns.
[positional-arguments]
experiment-gpe-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-gpe "$@"

[positional-arguments]
experiment-gpe-paired-tmp-bug *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp bug experiment-gpe-paired "$@"

[positional-arguments]
experiment-gpe-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-gpe "$@"

[positional-arguments]
experiment-gpe-paired-tmp *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-taosc-llm-tmp patched experiment-gpe-paired "$@"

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
    repo={{quote(source_directory() / "../..")}}
    patches="$repo/agent-docs/resources/patches/taosc-0.3.0-alpha.16"
    mkdir "$overlay/loftix" "$overlay/patches"
    cp "$repo/utils/loftix/"loftix/{emulation,fuzzing,logging,synthesis}.scm "$overlay/loftix/"
    for p in "$repo/utils/loftix/"patches/*; do
        [[ -f "$p" ]] && cp "$p" "$overlay/patches/"
    done
    engine=${BINRADAR_QASAN_QEMU:-}
    unset BINRADAR_TMP_QASAN_DRV
    if [[ -z "$engine" ]]; then
        echo 'Building checkout QEMUAFL and libqasan with Guix...' >&2
        drv=$(guix build --quiet -L "$overlay" --derivations --root="$overlay/qasan.drv" -f "$repo/benchmarks/scripts/qasan.scm")
        prefix=$(guix build --quiet --root="$overlay/qasan" "$drv")
        export BINRADAR_TMP_QASAN_DRV="$drv"
        engine="$prefix/bin/afl-qemu-trace"
    fi
    peers=$(uv run --project "$repo" python -m binradar.qasan_compat --engine "$engine")
    mapfile -t peers <<< "$peers"
    export BINRADAR_TMP_QASAN_QEMU="${peers[0]}"
    export BINRADAR_TMP_QASAN_LIBRARY="${peers[1]}"
    printf 'Temporary QASAN selected pair: %s / %s\n' "${peers[@]}" >&2
    cat > "$overlay/loftix/qasan.scm" <<'SCM'
    (define-module (loftix qasan)
      #:use-module (guix build-system trivial)
      #:use-module (guix derivations)
      #:use-module (guix gexp)
      #:use-module (guix packages)
      #:use-module (loftix fuzzing)
      #:export (aflplusplus-with-checkout-qasan))
    (define aflplusplus-with-checkout-qasan
      (let* ((base aflplusplus-for-binradar-stacktrace)
             (drv (getenv "BINRADAR_TMP_QASAN_DRV"))
             (native (and drv (not (string-null? drv))
                          (read-derivation-from-file drv)))
             ;; Splice a derivation, not a literal path, so isolated builders
             ;; receive the selected output and its runtime closure.
             (peer (lambda (variable name)
                     (if native
                         #~(string-append #$native "/bin/" #$name)
                         (local-file (getenv variable) name))))
             (qemu (peer "BINRADAR_TMP_QASAN_QEMU" "afl-qemu-trace"))
             (runtime (peer "BINRADAR_TMP_QASAN_LIBRARY" "libqasan.so")))
        (package
          (inherit base)
          (name "aflplusplus-with-checkout-qasan")
          (source #f)
          (build-system trivial-build-system)
          (native-inputs '())
          (inputs (list base))
          (arguments
            (list #:modules '((guix build utils))
                  #:builder
                  #~(begin
                      (use-modules (guix build utils) (ice-9 ftw))
                      ;; Keep every other AFL executable/resource from base.
                      (define (mirror source target)
                        (mkdir-p target)
                        (for-each
                          (lambda (name)
                            (unless (member name '("." ".."))
                              (let ((from (string-append source "/" name))
                                    (to (string-append target "/" name)))
                                (if (eq? 'directory (stat:type (lstat from)))
                                    (mirror from to)
                                    (symlink from to)))))
                          (scandir source)))
                      (define (replace-peer source target)
                        (when (file-exists? target) (delete-file target))
                        (mkdir-p (dirname target))
                        ;; Real files preserve the selected prefix's runtime
                        ;; discovery after readlink -f, unlike store-file links.
                        (copy-file source target)
                        (chmod target #o755))
                      (mirror #$base #$output)
                      (replace-peer #$qemu (string-append #$output "/bin/afl-qemu-trace"))
                      (replace-peer #$runtime (string-append #$output "/bin/libqasan.so"))
                      (replace-peer #$runtime (string-append #$output "/lib/afl/libqasan.so"))))))))
    SCM
    cat >> "$overlay/loftix/synthesis.scm" <<'SCM'
    (use-modules (loftix qasan))
    ;; Guix evaluates inputs lazily, after the module's taosc binding changes.
    (let ((base taosc))
      (set! taosc
        (package
          (inherit base)
          (inputs (modify-inputs (package-inputs base)
                    (replace "aflplusplus-for-binradar-stacktrace"
                             aflplusplus-with-checkout-qasan))))))
    SCM
    if [[ "$taosc_mode" == patched ]]; then
        mapfile -t series < "$patches/taosc.series"
        for p in "${series[@]}"; do
            cp "$patches/$p" "$overlay/patches/"
        done
        cat >> "$overlay/loftix/synthesis.scm" <<SCM
    (let ((base taosc))
      (set! taosc
        (package
          (inherit base)
          (source
            (origin
              (inherit (package-source base))
              (patches
                (append (origin-patches (package-source base))
                        (search-patches $(printf '"patches/%s" ' "${series[@]}")))))))))
    SCM
    fi
    # Both subject recipes start their own `guix shell taosc`.
    export GUIX_PACKAGE_PATH="$overlay${GUIX_PACKAGE_PATH:+:$GUIX_PACKAGE_PATH}"
    echo 'Resolving temporary Taosc package with guix shell taosc...' >&2
    taosc_init=$(guix shell taosc -- sh -c 'readlink -f "$(command -v taosc-init)"')
    echo "$taosc_init"
    taosc_prefix=$(dirname "$(dirname "$taosc_init")")
    afl_qemu=$(sed -n 's/.* \([^ ]*afl-qemu-trace\) -singlestep.*/\1/p' "$taosc_prefix/libexec/taosc/helpers" | head -n 1)
    test -x "$afl_qemu"
    packaged_peers=$(uv run --project "$repo" python -m binradar.qasan_compat --engine "$afl_qemu")
    mapfile -t packaged_peers <<< "$packaged_peers"
    cmp -- "${peers[0]}" "${packaged_peers[0]}"
    cmp -- "${peers[1]}" "${packaged_peers[1]}"
    export BINRADAR_QASAN_QEMU="${packaged_peers[0]}"
    export AFL_PATH="$(dirname "${packaged_peers[1]}")"
    printf 'Temporary QASAN packaged pair: %s / %s\n' "${packaged_peers[@]}" >&2
    just --justfile {{quote(justfile())}} "$recipe" "$@"

# New streaming campaign: [WORKDIR [PATCHDIR [PLAN]]] [--llm-jobs 10] [--llm-slots 3] [--from-stage STAGE] [--exp-list PATH] ...
[positional-arguments]
experiment-taosc-llm *args:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} run {{experiment_scope}} "$@"

# New paired campaign: [WORKDIR [PATCHDIR [PLAN]]] [--jobs 50] [--llm-slots 3] [--from-stage STAGE] [--exp-list PATH] ...
[positional-arguments]
experiment-taosc-llm-paired *args:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} run {{experiment_scope}} --paired "$@"

# GPE synthesis: WORKDIR [GPEDIR] [--collect-only --collect-timeout 7200 | --frozen-from SOURCE [--freeze-at S]] [--subject-timeout 7200] [--no-llm] [--jobs 50] ...
[positional-arguments]
experiment-gpe *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-gpe "$@"

# New paired incremental GPE campaign (matched no-LLM and slot-gated LLM on one sealed epoch + resident).
[positional-arguments]
experiment-gpe-paired *args:
    #!/usr/bin/env bash
    exec just --justfile {{quote(justfile())}} _experiment-gpe --paired "$@"

[positional-arguments]
_experiment-gpe *args:
    #!/usr/bin/env bash
    set -euo pipefail
    exec uv run --project {{quote(source_directory() / "../..")}} python {{quote(source_directory() / "experiment.py")}} run {{experiment_scope}} --workflow gpe "$@"

# Compare declared budgets and measured resource accounting between two saved campaigns.
[positional-arguments]
experiment-compare baseline candidate:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} compare "$@"

# Print one campaign snapshot and exit. RUN may be a timestamp or a campaign directory.
[positional-arguments]
experiment-status run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} status "$@"

# Follow a pinned campaign. In a terminal: / search, Space pause, q quit the monitor.
[positional-arguments]
experiment-watch run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} watch "$@"

# Dashboard: [RUN|EXTRACTED_ARCHIVE] [--bind ADDRESS] [--port PORT] [--destructive] (default latest, 127.0.0.1:8080, read-only; destructive allows archive/download/delete for all clients).
[positional-arguments]
experiment-web *args:
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} web "$@"

[positional-arguments]
experiment-log subject stage="" run="latest":
    #!/usr/bin/env bash
    exec uv run --no-project python {{quote(source_directory() / "experiment.py")}} log "$@"

# Extract process outcomes from campaign and GNU Parallel joblogs.
[positional-arguments]
_extract-joblog command mode out run_id:
    #!/usr/bin/env -S uv run --no-project python
    import re, shlex, sys
    from pathlib import Path

    cmd, mode, out_path, run_id = sys.argv[1:5]
    log_dir = Path("logs") / cmd
    if run_id == "latest":
        candidates = [log_dir / "latest.tsv", Path("logs") / f"{cmd}.tsv"]
        joblog = next((p for p in candidates if p.is_file()), None)
        if joblog is None:
            sys.exit(f"Joblog not found: {candidates[0]} (or legacy {candidates[1]})")
    else:
        explicit = Path(run_id)
        if explicit.is_file():
            joblog = explicit
        else:
            name = run_id if run_id.endswith(".tsv") else f"{run_id}.tsv"
            joblog = log_dir / name
            if not joblog.is_file():
                sys.exit(f"Joblog not found: {joblog}")

    def extract_subject(command: str) -> str:
        try:
            tokens = shlex.split(command)
        except ValueError:
            tokens = []
        for idx, tok in enumerate(tokens):
            if tok == "--justfile" and idx + 1 < len(tokens) and tokens[idx + 1].endswith("/Justfile"):
                return tokens[idx + 1][:-len("/Justfile")]
        match = re.search(r'cd\s+"([^"]+)"', command) or re.search(r"cd\s+'([^']+)'", command)
        return match.group(1) if match else command

    latest_by_seq = {}
    order = []
    for lineno, line in enumerate(joblog.read_text(encoding="utf-8").splitlines(), 1):
        if lineno == 1 or not line.strip():
            continue
        parts = line.split("\t", 8)
        if len(parts) < 9:
            continue
        seq, exitval, sig, command = parts[0], int(parts[6]), int(parts[7]), parts[8]
        if seq not in latest_by_seq:
            order.append(seq)
        latest_by_seq[seq] = (exitval, sig, extract_subject(command))

    want_ok = mode == "success"
    selected = [
        subj for seq in order
        for exitval, sig, subj in (latest_by_seq[seq],)
        if (exitval == 0 and sig == 0) == want_ok
    ]
    Path(out_path).write_text(("\n".join(selected) + "\n") if selected else "", encoding="utf-8")
    label = "Successes" if want_ok else "Failures"
    print(f"{label} ({out_path}): {len(selected)}")

[positional-arguments]
failed command out="failed.list" run_id="latest":
    #!/usr/bin/env bash
    set -euo pipefail
    just --justfile {{quote(justfile())}} _extract-joblog "$1" failed "$2" "$3"

[positional-arguments]
success command out="success.list" run_id="latest":
    #!/usr/bin/env bash
    set -euo pipefail
    just --justfile {{quote(justfile())}} _extract-joblog "$1" success "$2" "$3"
