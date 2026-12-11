import "../../Justfile"
import? 'dev.justfile'

export GUIX_PACKAGE_PATH := env("LOFTIX_ARVO_PATH", "/home/shhan/code/loftix")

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
    exec env OMP_NUM_THREADS=8 guix shell taosc -- taosc-init "$timeout" "$work" {{quote(poc_dir)}} "$BINARY_PATH" {{test_cmd}}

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
    exec guix shell taosc -- \
        uv run --project {{quote(FUZZOLIC_ROOT)}} binradar-select-patch \
        --subject "$PWD" --workdir "$work" --concrete-run "$concrete" "$@"

selected_patch_workdir := "workdir-patch"

# This recipe still routes through taosc-llm-run; direct planner selection input is not implemented.
# Plan once after Single-first selection; never alter the selected artifacts.
binradar-plan-observations workdir=selected_patch_workdir output=(workdir + "/out/observations") observation_timeout=env("TAOSC_LLM_OBSERVATION_TIMEOUT", "1800"):
    uv run --project {{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}} taosc-llm-run \
        --workdir {{quote(workdir)}} --stop-after observations --output {{quote(output)}} \
        --observation-timeout {{quote(observation_timeout)}}

taosc-llm workdir="workdir" observation_plan="": (_run-synthesis "llm" workdir observation_plan)

taosc-llm-no-llm workdir="workdir" observation_plan="": (_run-synthesis "no-llm" workdir observation_plan)

# Continue a published selection. Never run init, concrete generation or selection here.
post-patch stage workdir=selected_patch_workdir plan_run=(workdir + "/out/observations"):
    #!/usr/bin/env bash
    set -eu
    stage={{quote(stage)}}; work={{quote(workdir)}}; plan_run={{quote(plan_run)}}
    [[ -f "$work/patch-selection.json" ]] || { echo "Missing selection: $work/patch-selection.json" >&2; exit 1; }
    case "$stage" in
        plan) exec just binradar-plan-observations "$work" "$plan_run" ;;
        no-llm|llm) exec just _run-synthesis "$stage" "$work" "$plan_run/observation-analysis/observation-plan.json" "post-patch-$stage" ;;
        *) echo 'Expected stage: plan, no-llm or llm' >&2; exit 2 ;;
    esac

_run-synthesis mode workdir observation_plan run_prefix="":
    #!/usr/bin/env bash
    set -eu
    work={{quote(workdir)}}
    plan={{quote(observation_plan)}}
    project={{quote(FUZZOLIC_ROOT + "/utils/taosc-llm")}}
    args=(--subject "$PWD" --workdir "$work" --mode {{mode}})
    if [[ -n "$plan" ]]; then args+=(--observation-plan "$plan");
    elif [[ ! -e "$work/patch-selection.json" ]]; then args+=(--concrete-run "$work/out/br-gen-con"); fi
    prefix={{quote(run_prefix)}}
    if [[ -n "$prefix" ]]; then args+=(--run-prefix "$prefix"); fi
    if [[ {{mode}} == llm ]]; then args+=(--rea /gnu/store/mwqz9kghrpy1jh2ny7xj2p3yw5m4slsj-taosc-llm-rea-6.8.0/bin/rea --session-feedback --provider-env "$project/.env" --pi-sdk-root "$project/thirdparty/pi"); fi
    exec uv run --project "$project" taosc-llm-run "${args[@]}"

setup workdir="workdir":
    [ -f {{workdir}}/{{binary}}.orig ] || cp $(python3 {{BENCHMARK_PATH}}/scripts/binradar_get_binary.py) {{workdir}}/{{binary}}.orig
    uv run {{FUZZOLIC_ROOT}}/binradar-setup.py setup -w {{workdir}}

br workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 21600 --run-prefix br

br-all workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 21600 --run-prefix br-all --target-patches all
