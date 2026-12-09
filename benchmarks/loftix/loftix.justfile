import "../../Justfile"
import? 'dev.justfile'

poc_input := env("POC_INPUT")
poc_dir := env("POC_DIR", "input/poc")
binary := env("BINARY")
guix_spec := env("GUIX_SPEC")
test_cmd := env("TEST_CMD")
patch_source := source_directory() + "/brpatch.c"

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

taosc-init workdir="workdir":
    rm -rf {{workdir}}
    BINARY_PATH=$(uv run "{{BENCHMARK_PATH}}/scripts/binradar_get_binary.py") && \
    OMP_NUM_THREADS=8 guix shell taosc -- taosc-init 10 "{{workdir}}" "{{poc_dir}}" "$BINARY_PATH" {{test_cmd}}

br-gen-con workdir="workdir":
    uv run {{FUZZOLIC_ROOT}}/binradar-setup.py -w {{workdir}} --generate-concrete
    uv run {{FUZZOLIC_ROOT}}/binradar.py -w {{workdir}} --timeout 7200 --output {{workdir}}/out/br-gen-con --feedback false --target-patches all --generate-concrete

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
