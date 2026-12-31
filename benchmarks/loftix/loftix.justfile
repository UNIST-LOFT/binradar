import "../../Justfile"
import? 'dev.justfile'

poc_input := env("POC_INPUT")
poc_dir := env("POC_DIR", "input/poc")
binary := env("BINARY")
guix_spec := env("GUIX_SPEC")
test_cmd := env("TEST_CMD")

default:
    just --list

build:
    guix build {{guix_spec}}

taosc workdir="workdir":
    mkdir -p {{workdir}}
    BINARY_PATH=$(python3 {{BENCHMARK_PATH}}/scripts/binradar_get_binary.py) && \
    guix shell taosc -- taosc-fix 10 {{workdir}} {{poc_dir}} "$BINARY_PATH" {{test_cmd}}

taosc-prebuilt workdir="workdir":
    uv run {{BENCHMARK_PATH}}/scripts/taosc-prebuilt.py -w {{workdir}} --substitute-urls=http://10.20.26.21:2425

taosc-init workdir="workdir" timeout=env("TAOSC_INIT_TIMEOUT", ""):
    #!/usr/bin/env bash
    set -euo pipefail
    work={{quote(workdir)}}
    while [[ "$work" == */ && "$work" != / ]]; do work=${work%/}; done
    timeout=$(uv run --project {{quote(FUZZOLIC_ROOT)}} python -c '
    import math, os, sys
    def seconds(value):
        try:
            result = float(value)
        except ValueError:
            sys.exit("init timeouts must be positive finite seconds")
        if not math.isfinite(result) or result <= 0:
            sys.exit("init timeouts must be positive finite seconds")
        return result
    subject = os.environ.get("BINRADAR_QEMU_EXEC_TIMEOUT", "")
    cap = seconds(subject) if subject else 60
    print(str(seconds(sys.argv[1]) if sys.argv[1] else max(60, cap)).removesuffix(".0"))
    ' {{quote(timeout)}})
    if [[ -e "$work" || -L "$work" ]]; then
        [[ "${BINRADAR_TAOSC_INIT_RETRY_PARTIAL:-}" == 1 && -d "$work" && ! -L "$work" ]] || { echo "Init workdir already exists: $work" >&2; exit 1; }
        complete=1
        for name in args poc weakness patch-location destinations patch-format trace/qasan.log; do
            if [[ ! -s "$work/$name" || -L "$work/$name" ]]; then complete=0; fi
        done
        [[ "$complete" == 0 ]] || { echo "Init workdir already exists and is complete: $work" >&2; exit 1; }
        for name in out corpus patch-selection.json original-identity.json binradar.env; do
            [[ ! -e "$work/$name" && ! -L "$work/$name" ]] || { echo "Init workdir contains saved output: $work/$name" >&2; exit 1; }
        done
        archive=$(mktemp -d -- "${work}.failed-XXXXXXXX")
        mv -T -- "$work" "$archive"
        echo "Archived partial taosc-init: $archive" >&2
    fi
    BINARY_PATH=$(uv run {{quote(BENCHMARK_PATH + "/scripts/binradar_get_binary.py")}})
    exec env OMP_NUM_THREADS="${OMP_NUM_THREADS:-8}" guix shell taosc -- taosc-init "$timeout" "$work" {{quote(poc_dir)}} "$BINARY_PATH" {{test_cmd}}

br-gen-con workdir="workdir":
    #!/usr/bin/env bash
    set -euo pipefail
    work={{quote(workdir)}}
    for name in args poc weakness patch-location destinations patch-format trace/qasan.log; do
        [[ -s "$work/$name" && ! -L "$work/$name" ]] || { echo "Incomplete taosc-init: $work/$name" >&2; exit 1; }
    done
    uv run {{quote(FUZZOLIC_ROOT + "/binradar-setup.py")}} -w "$work" --generate-concrete
    exec uv run {{quote(FUZZOLIC_ROOT + "/binradar.py")}} -w "$work" --timeout 7200 --output "$work/out/br-gen-con" --feedback false --target-patches all --generate-concrete

# Single-first selection: active-channel Taosc native tools, BinRadar Python environment.
# The selector protects the fresh output and never changes init or corpus inputs.
[positional-arguments]
binradar-select-patch workdir="workdir" concrete_run=(workdir + "/out/br-gen-con") *args:
    #!/usr/bin/env bash
    set -eu
    work=$1; concrete=$2; shift 2
    exec env OMP_NUM_THREADS="${OMP_NUM_THREADS:-8}" guix shell taosc -- \
        uv run --project {{quote(FUZZOLIC_ROOT)}} binradar-select-patch \
        --subject "$PWD" --workdir "$work" --concrete-run "$concrete" "$@"

selected_patch_workdir := "workdir-patch"

default_observation_timeout := env("TAOSC_LLM_OBSERVATION_TIMEOUT", "1800")

# Analysis only. Use post-patch plan to prepare a reusable runtime as well.
binradar-plan-observations workdir=selected_patch_workdir output=(workdir + "/out/observations") observation_timeout=default_observation_timeout: (_plan-observations "observations" workdir output observation_timeout)

_plan-observations stop_after workdir output observation_timeout=default_observation_timeout:
    #!/usr/bin/env bash
    set -euo pipefail
    extra=()
    if [[ {{quote(stop_after)}} == preparation ]]; then
        extra+=(--allow-k0-fallback)
    fi
    exec uv run --project {{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}} taosc-llm-run \
        --workdir {{quote(workdir)}} --stop-after {{quote(stop_after)}} --output {{quote(output)}} \
        --observation-timeout {{quote(observation_timeout)}} "${extra[@]}"

taosc-llm workdir="workdir" observation_plan="": (_run-synthesis "llm" workdir observation_plan)

taosc-llm-no-llm workdir="workdir" observation_plan="": (_run-synthesis "no-llm" workdir observation_plan)

# Continue a published selection. Never run init, concrete generation or selection here.
post-patch stage workdir=selected_patch_workdir plan_run=(workdir + "/out/observations"):
    #!/usr/bin/env bash
    set -eu
    stage={{quote(stage)}}; work={{quote(workdir)}}; plan_run={{quote(plan_run)}}
    [[ -f "$work/patch-selection.json" ]] || { echo "Missing selection: $work/patch-selection.json" >&2; exit 1; }
    if [[ "$stage" == single ]]; then
        args=(--workdir "$work" --mode single)
        if [[ -n "${BINRADAR_EXPERIMENT_PROGRESS:-}" ]]; then args+=(--progress-file "$BINRADAR_EXPERIMENT_PROGRESS"); fi
        unset TAOSC_LLM_MOUNT_NAMESPACE TAOSC_LLM_WARM_TIMEOUT BINRADAR_EXPERIMENT_PROGRESS
        unset BINRADAR_EXPERIMENT_LLM_SLOTS BINRADAR_EXPERIMENT_LLM_SLOT_DIR
        exec uv run --project {{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}} taosc-llm-run "${args[@]}"
    fi
    [[ -n "$plan_run" ]] || { echo 'Expected a plan-run directory' >&2; exit 2; }
    case "$stage" in
        plan) exec just _plan-observations preparation "$work" "$plan_run" ;;
        no-llm|llm|paired) exec just _run-synthesis "$stage" "$work" "" "$plan_run" ;;
        *) echo 'Expected stage: single, plan, no-llm, llm or paired' >&2; exit 2 ;;
    esac

_run-synthesis mode workdir observation_plan prepared_run="":
    #!/usr/bin/env bash
    set -eux
    work={{quote(workdir)}}
    plan={{quote(observation_plan)}}
    prepared={{quote(prepared_run)}}
    project={{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}}
    args=(--subject "$PWD" --workdir "$work" --mode {{mode}})
    case "${TAOSC_LLM_MOUNT_NAMESPACE:-0}" in
        0) ;;
        1) args+=(--mount-namespace) ;;
        *) echo 'TAOSC_LLM_MOUNT_NAMESPACE must be 0 or 1' >&2; exit 2 ;;
    esac
    if [[ -n "${TAOSC_LLM_WARM_TIMEOUT:-}" ]]; then args+=(--warm-timeout "$TAOSC_LLM_WARM_TIMEOUT"); fi
    unset TAOSC_LLM_MOUNT_NAMESPACE TAOSC_LLM_WARM_TIMEOUT
    if [[ -n "${BINRADAR_EXPERIMENT_PROGRESS:-}" ]]; then args+=(--progress-file "$BINRADAR_EXPERIMENT_PROGRESS"); fi
    if [[ {{mode}} == llm || {{mode}} == paired ]]; then
        if [[ -n "${BINRADAR_EXPERIMENT_LLM_SLOTS:-}" ]]; then args+=(--llm-slots "$BINRADAR_EXPERIMENT_LLM_SLOTS"); fi
        if [[ -n "${BINRADAR_EXPERIMENT_LLM_SLOT_DIR:-}" ]]; then args+=(--llm-slot-dir "$BINRADAR_EXPERIMENT_LLM_SLOT_DIR"); fi
    fi
    unset BINRADAR_EXPERIMENT_PROGRESS BINRADAR_EXPERIMENT_LLM_SLOTS BINRADAR_EXPERIMENT_LLM_SLOT_DIR
    if [[ -n "$prepared" ]]; then args+=(--prepared-run "$prepared" --run-prefix "post-patch-{{mode}}");
    elif [[ -n "$plan" ]]; then args+=(--observation-plan "$plan");
    elif [[ ! -e "$work/patch-selection.json" ]]; then args+=(--concrete-run "$work/out/br-gen-con"); fi
    if [[ {{mode}} == llm || {{mode}} == paired ]]; then args+=(--rea /gnu/store/mwqz9kghrpy1jh2ny7xj2p3yw5m4slsj-taosc-llm-rea-6.8.0/bin/rea --session-feedback --provider-env "$project/.env" --pi-sdk-root "$project/thirdparty/pi"); fi
    exec uv run --project "$project" taosc-llm-run "${args[@]}"

# Incremental GPE coordinator arm (no-llm, llm, or paired) from a completed taosc-init workdir.
[positional-arguments]
gpe-run mode workdir="workdir" output=(workdir + "-gpe/" + mode) *args:
    #!/usr/bin/env bash
    set -euo pipefail
    mode=$1; work=$2; out=$3; shift 3
    case "$mode" in
        no-llm|llm|paired) ;;
        *) echo "Expected mode: no-llm, llm or paired, got: $mode" >&2; exit 2 ;;
    esac
    for name in args poc weakness patch-location destinations patch-format trace/qasan.log; do
        [[ -s "$work/$name" && ! -L "$work/$name" ]] || { echo "Incomplete taosc-init: $work/$name" >&2; exit 1; }
    done
    if [[ ! -f "$work/generate-concrete.env" ]]; then
        uv run --project {{quote(FUZZOLIC_ROOT)}} binradar-setup -w "$work" --generate-concrete
    fi
    project={{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}}
    subcmd=coordinate
    cmd_args=(--source "$work" --output "$out")
    if [[ "$mode" == paired ]]; then
        subcmd=coordinate-paired
    else
        cmd_args+=(--mode "$mode")
    fi
    if [[ -n "${BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT:-}" ]]; then
        cmd_args+=(--subject-timeout "$BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT")
    fi
    if [[ -n "${BINRADAR_EXPERIMENT_PROGRESS:-}" ]]; then
        cmd_args+=(--progress-file "$BINRADAR_EXPERIMENT_PROGRESS")
    fi
    if [[ "$mode" == llm || "$mode" == paired ]]; then
        cmd_args+=(--provider-env "$project/.env")
        if [[ -n "${BINRADAR_EXPERIMENT_LLM_SLOTS:-}" ]]; then
            cmd_args+=(--llm-slots "$BINRADAR_EXPERIMENT_LLM_SLOTS")
        fi
        if [[ -n "${BINRADAR_EXPERIMENT_LLM_SLOT_DIR:-}" ]]; then
            cmd_args+=(--llm-slot-dir "$BINRADAR_EXPERIMENT_LLM_SLOT_DIR")
        fi
    fi
    unset BINRADAR_EXPERIMENT_PROGRESS BINRADAR_EXPERIMENT_LLM_SLOTS BINRADAR_EXPERIMENT_LLM_SLOT_DIR BINRADAR_EXPERIMENT_SUBJECT_TIMEOUT
    exec env TAOSC_LLM_PI_SDK_ROOT="$project/thirdparty/pi" \
        uv run --project "$project" taosc-llm-gpe "$subcmd" "${cmd_args[@]}" "$@"

# Independent H31 verification (FINAL) for published GPE selections under gpe_dir.
[positional-arguments]
gpe-verify workdir="workdir" gpe_dir=(workdir + "-gpe") output=(gpe_dir + "/verify") *args:
    #!/usr/bin/env bash
    set -euo pipefail
    work=$1; gpe_dir=$2; out=$3; shift 3
    exec uv run --project {{quote(FUZZOLIC_ROOT)}} python - "$work" "$gpe_dir" "$out" "$@" <<'PY'
    import json, sys
    from pathlib import Path
    from binradar.gpe_verification import verify_published

    work, gpe_dir, out = Path(sys.argv[1]).resolve(), Path(sys.argv[2]).resolve(), Path(sys.argv[3]).resolve()
    extra = sys.argv[4:]
    engine = "native" if "--native" in extra else "qasan"
    disable_mut = "--disable-binradar" in extra
    arms = {}
    candidates = [
        ("no-llm", gpe_dir / "no-llm" / "result.json"),
        ("llm", gpe_dir / "llm" / "result.json"),
        ("no-llm", gpe_dir / "paired" / "arms" / "no-llm" / "result.json"),
        ("llm", gpe_dir / "paired" / "arms" / "llm" / "result.json"),
    ]
    for arm_name, path in candidates:
        if arm_name in arms or not path.is_file():
            continue
        data = json.loads(path.read_bytes())
        if data.get("format") == "gpe-subject-result-v1" and data.get("status") == "evaluated" and data.get("reconciled") is True:
            rec = verify_published(
                path, out / arm_name, source=work,
                concrete_engine=engine, disable_binradar=disable_mut, overwrite=True,
            )
            arms[arm_name] = {
                "verdict": rec["verdict"], "verified": rec["verified"],
                "coverage": rec["coverage"], "output": str((out / arm_name).resolve()),
            }
    if not arms:
        sys.exit(f"No reconciled published GPE candidate found under {gpe_dir}")
    verdicts = [a["verdict"] for a in arms.values()]
    overall = "rejected" if "rejected" in verdicts else "not_rejected" if "not_rejected" in verdicts else "unavailable"
    covs = [a["coverage"] for a in arms.values()]
    cov = "unavailable" if all(c == "unavailable" for c in covs) else "complete" if all(c == "complete" for c in covs) else "partial"
    summary = {
        "format": "gpe-verification-summary-v1",
        "verdict": overall,
        "verified": overall in ("not_rejected", "rejected"),
        "coverage": cov,
        "output": str(out),
        "arms": arms,
    }
    out.mkdir(parents=True, exist_ok=True)
    (out / "summary.json").write_text(json.dumps(summary, indent=2, sort_keys=True) + "\n")
    print(json.dumps(summary, sort_keys=True))
    PY


setup workdir="workdir":
    [ -f {{workdir}}/{{binary}}.orig ] || cp $(python3 {{BENCHMARK_PATH}}/scripts/binradar_get_binary.py) {{workdir}}/{{binary}}.orig
    uv run {{FUZZOLIC_ROOT}}/binradar-setup.py setup -w {{workdir}}

@_ensure_binradar_is_ready workdir="workdir":
    [ -d "{{workdir}}" ] || just taosc {{workdir}}
    [ -f "{{workdir}}/binradar.env" ] || just setup {{workdir}}

binradar workdir="workdir" binradar_image="fuzzolic:2204": (_ensure_binradar_is_ready workdir)
    ABS_WORKDIR=$(cd "{{workdir}}" && pwd); \
    docker run --user $(id -u):$(id -g) -v $ABS_WORKDIR:/workdir -v /gnu/store:/gnu/store:ro -v /var/guix:/var/guix:ro --rm {{binradar_image}} /workspace/fuzzolic/.venv/bin/python /workspace/fuzzolic/binradar.py -w /workdir  --target-patches all

binradar-fo workdir="workdir" binradar_image="fuzzolic:2204": (_ensure_binradar_is_ready workdir)
    ABS_WORKDIR=$(cd "{{workdir}}" && pwd); \
    docker run --user $(id -u):$(id -g) -v $ABS_WORKDIR:/workdir -v /gnu/store:/gnu/store:ro -v /var/guix:/var/guix:ro --rm {{binradar_image}} /workspace/fuzzolic/.venv/bin/python /workspace/fuzzolic/binradar.py -w /workdir --run-prefix br-fo --target-patches all --fuzzer-only --less-strict

binradar-dev workdir="workdir" binradar_image="fuzzolic:2204":
    ABS_WORKDIR=$(cd "{{workdir}}" && pwd); \
    docker run --user $(id -u):$(id -g) -v $ABS_WORKDIR:/workdir -v {{FUZZOLIC_ROOT}}/binradar:/workspace/fuzzolic/binradar:ro -v {{FUZZOLIC_ROOT}}/binradar.py:/workspace/fuzzolic/binradar.py:ro -v {{FUZZOLIC_ROOT}}/tracer/build:/workspace/fuzzolic/tracer/build:ro -v {{FUZZOLIC_ROOT}}/solver/build:/workspace/fuzzolic/solver/build:ro -v {{FUZZOLIC_ROOT}}/LibAFL:/workspace/fuzzolic/LibAFL:ro -v /gnu/store:/gnu/store:ro -v /var/guix:/var/guix:ro --rm {{binradar_image}} /workspace/fuzzolic/.venv/bin/python /workspace/fuzzolic/binradar.py -w /workdir

binradar-guix workdir="workdir":
    guix shell binradar -- binradar -w {{workdir}}


# Run inside docker container
br workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 21600 --run-prefix br

br-all workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 21600 --run-prefix br-all --target-patches all

br-fo workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 21600 --run-prefix br-fo --target-patches all --fuzzer-only --less-strict

eval workdir="workdir" fuzzer="sdfuzz" fuzz_out="/workspace/binradar/benchmarks/sdfuzz":
    uv run {{FUZZOLIC_ROOT}}/binradar-evaluation.py -w {{workdir}} --fuzzer {{fuzzer}} --fuzz-out {{fuzz_out}}

collect-results workdir="workdir" binradar_image="fuzzolic:2204" run_prefix="br-fo":
    ABS_BENCHMARK_DIR=$(realpath "{{FUZZOLIC_ROOT}}/benchmarks/loftix"); \
    docker run --user $(id -u):$(id -g) -v $ABS_BENCHMARK_DIR:/workspace/fuzzolic/benchmarks/loftix -v /gnu/store:/gnu/store:ro -v /var/guix:/var/guix:ro --rm {{binradar_image}} /workspace/fuzzolic/.venv/bin/python /workspace/fuzzolic/binradar-collect-results.py binradar --exp /workspace/fuzzolic/benchmarks/loftix/exp.list --workdir {{workdir}} --run-prefix {{run_prefix}} --format tsv
