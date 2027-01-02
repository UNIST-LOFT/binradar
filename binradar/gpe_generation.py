"""Opt-in, native GPE/1 generations. No legacy manifest or verifier handoff."""
from __future__ import annotations

import argparse
from contextlib import contextmanager, redirect_stdout
from copy import deepcopy
from dataclasses import asdict, dataclass, field, fields, replace
import fcntl
from functools import lru_cache
import hashlib
import json
import os
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import tempfile

from . import binradar_setup as setup, concrete_stream as concrete, observation_plan as observations, paths
from .binradar_taosc_predicates import (
    InstrumentationSpec, build_instrumentation_spec, parse_allocator_trace,
)
from .general_patch import Operand, Plan, compile_patch, render_plan
from .gpe_capture import (
    Binding, decode_binding, decode_manifest, encode_binding, encode_manifest, plan_digest,
)
from .gpe_site import Site, decode_site, libc_plt_symbols
from .native_exec import cached_sha256, file_version, sha256
from .patch_selection import SelectionError, _destinations, _parse_hex, _publish_directory, _read_hex

_PLUGIN = 'br_general_patch'
_NEUTRAL = 'if (false) goto error_handling;'
_MANIFEST = 'generation.json'
_COMPILED_PLUGINS: dict[tuple, bytes] = {}


@lru_cache(maxsize=16)
def _resolved_tools(resolvers: tuple, configuration: tuple) -> tuple:
    """Resolve one immutable tool configuration, retaining native hashes separately."""
    return tuple((name, resolver()) for name, resolver in resolvers)


@lru_cache(maxsize=16)
def _compiler_tools(path: str | None) -> tuple:
    return tuple((name, shutil.which(name, path=path)) for name in ('gcc', 'as', 'ld'))


def _compile_plugin(work: Path, tools: dict, tool_ids: dict, execution_id: str,
                    defines: list[str], destination: int) -> None:
    # This cache is process-local, bounded and tied to exact native inputs and
    # explicit ABI versions. Runtime source versions are metadata identities,
    # not source-content hashes or Python hash() values.
    sources = (paths.BR_GENERAL_SOURCE, paths.BRPATCH_SOURCE,
               paths.BR_OBSERVATION_SOURCE, paths.BR_LIFETIME_SOURCE)
    subtools = tuple((name, tool, file_version(Path(tool).stat()) if tool else None)
                     for name, tool in _compiler_tools(os.environ.get('PATH')))
    key = (1, execution_id, tuple(sorted(tool_ids.items())), tuple(defines), destination,
           tuple((str(path), file_version(path.stat())) for path in sources), subtools,
           tuple((name, os.environ.get(name)) for name in (
               'PATH', 'C_INCLUDE_PATH', 'CPLUS_INCLUDE_PATH', 'LIBRARY_PATH', 'CPATH',
               'COMPILER_PATH', 'GCC_EXEC_PREFIX', 'LD_LIBRARY_PATH')))
    plugin = work / _PLUGIN
    compiled = _COMPILED_PLUGINS.get(key)
    if compiled is not None:
        plugin.write_bytes(compiled)
        return
    subprocess.run([tools['e9compile'], f'{_PLUGIN}.c', '-DGPE_SELECTABLE', '-DGPE_BRGC',
                    f'-DTAOSC_DEST={destination:#x}', *defines], cwd=work, check=True, stdout=2)
    compiled = plugin.read_bytes()
    if len(_COMPILED_PLUGINS) >= 8:
        _COMPILED_PLUGINS.pop(next(iter(_COMPILED_PLUGINS)))
    _COMPILED_PLUGINS[key] = compiled


def _digest(value: dict) -> str:
    encoded = json.dumps(value, sort_keys=True, separators=(',', ':'), allow_nan=False)
    return hashlib.sha256(encoded.encode()).hexdigest()


@dataclass(frozen=True, slots=True)
class Generation:
    generation_id: str
    artifact: Path
    plan: Plan
    destination: int
    binding: Binding | None = None
    manifest: dict | None = field(default=None, compare=False, repr=False)
    observation_slots: tuple[dict, ...] = field(default=(), compare=False, repr=False)

    def selection(self, candidate_id: int, statement: str) -> dict[str, str]:
        """Compile against the built plan, not a newly discovered set of inputs."""
        if (type(candidate_id) is not int or not 0 <= candidate_id < 2**32
                or candidate_id == 123456):
            raise ValueError('invalid or reserved GPE candidate ID')
        program = compile_patch(statement, self.plan)
        if not candidate_id and program != compile_patch(_NEUTRAL, self.plan):
            raise ValueError('ID 0 is reserved for the neutral control')
        return {'PATCH_ID': str(candidate_id), 'TAOSC_PRED': program.hex()}


@dataclass(frozen=True, slots=True, kw_only=True)
class Inputs:
    stack_size: int = 0
    registers_only: bool = False
    heap: str | None = None
    projection: bool = False
    lifetime: bool = False
    lifetime_source: str = 'plt'
    permissions: bool = False
    quarantine_bytes: int = 0
    execution_policy: dict | None = None

    def __post_init__(self):
        if self.execution_policy is not None:
            from .gpe_policy import validate_execution_identity
            identity = validate_execution_identity(self.execution_policy)
            if self.lifetime and identity['lifetime_source'] != self.lifetime_source:
                raise ValueError('execution policy lifetime source differs from requested provider')
            object.__setattr__(self, 'execution_policy', identity)

    def resolve(self, site: Site, slots: list[dict]) -> Plan:
        if self.heap not in (None, 'plt', 'ring'):
            raise ValueError('unknown heap provider')
        if self.lifetime_source not in ('plt', 'qasan'):
            raise ValueError('unknown lifetime provider')
        if self.lifetime_source == 'qasan' and (not self.lifetime or self.quarantine_bytes):
            raise ValueError('QASAN lifetime requires --lifetime and engine-owned quarantine')
        if self.registers_only:
            if (self.stack_size or slots or self.heap or self.projection or self.lifetime
                    or self.permissions or self.quarantine_bytes):
                raise ValueError('registers-only plan cannot request extra inputs')
            return Plan()
        if self.heap == 'ring' and self.lifetime and self.lifetime_source != 'qasan':
            raise ValueError('trace ring cannot supply lifetime queries')
        if (type(self.quarantine_bytes) is not int or not 0 <= self.quarantine_bytes < 2**64
                or (self.quarantine_bytes and not self.lifetime)):
            raise ValueError('quarantine requires a lifetime plan and a uint64 byte budget')
        mask = (1 << site.memory_count) - 1
        return Plan(stack_size=self.stack_size, operands=site.operands,
                    memory_count=site.memory_count, observation_count=len(slots),
                    signed_observations=sum(1 << s['id'] for s in slots if s['signed']),
                    heap_mask=mask if self.heap else 0,
                    denied_mask=mask if self.permissions else 0,
                    freed_mask=mask if self.lifetime else 0,
                    ranges=site.ranges if self.lifetime else (), projection=self.projection)


def _plan_fields(plan: Plan) -> dict:
    return {f.name: ([asdict(op) for op in plan.operands] if f.name == 'operands'
                     else getattr(plan, f.name)) for f in fields(plan) if f.init}


def _manifest_plan(values: dict) -> Plan:
    return Plan(**{**values, 'operands': tuple(Operand(**op) for op in values['operands']),
                   'ranges': tuple(map(tuple, values['ranges']))})


def _run_binding(run: Path) -> tuple[dict, dict]:
    """Bind execution, not a growing case inventory; never read corpus inputs."""
    run = run.resolve(strict=True)
    if (run / concrete.WATERMARK).exists():
        identity, boundary = concrete.stream_metadata(run)
        return {'run_id': boundary['run_id'], 'identity': identity,
                'execution': boundary.get('execution')}, boundary
    # Old completed producers have no watermark. Their manifest inode supplies
    # a stable local run identity; inspect only its header and bounded trailer.
    identity = concrete.execution_identity(run)
    with (run / 'minimizer.sbsv').open('rb') as stream:
        state = os.fstat(stream.fileno())
        if stream.readline(len(concrete.HEADER) + 1) != concrete.HEADER:
            raise ValueError('concrete run is not an original-only baseline v1')
        stream.seek(max(0, state.st_size - 4096))
        tail = stream.read().splitlines(keepends=True)
    if not tail or not concrete._TERMINAL.fullmatch(tail[-1].decode('utf-8')):
        raise ValueError('concrete run has no committed boundary or completed minimizer marker')
    execution = {}
    settings = run / 'binradar-setting.sbsv'
    if settings.is_file():
        execution['settings_sha256'] = cached_sha256(settings)
    run_id = _digest({'path': str(run), 'device': state.st_dev, 'inode': state.st_ino})
    return {'run_id': run_id, 'identity': identity, 'execution': execution or None}, {
        'kind': 'completed-source', 'identity_sha256': _digest(identity),
        'identity_file_sha256': cached_sha256(run / 'original-identity.json'),
        'offset': state.st_size, 'path': str(run)}


def _source(source: Path, identity: dict) -> tuple[Path, int]:
    env = setup.load_env(source / 'generate-concrete.env')
    binary = identity['binary']
    location, label = _read_hex(source / 'patch-location')
    for name, value in (('PATCH_LOC', env.get('PATCH_LOC')),
                        ('producer patch_location', identity['patch_location'])):
        try:
            address, _ = _parse_hex(value)
        except SelectionError as error:
            raise ValueError(f'invalid {name}: {value!r}; expected hexadecimal site {label}') from error
        if address != location:
            raise ValueError(f'{name} {value!r} differs from patch-location {label}')
    poc = identity['poc']
    if (not binary or Path(binary).name != binary or env.get('BINARY') != binary
            or 'TEST_CMD' not in env or shlex.split(env['TEST_CMD']) != identity['invocation']
            or str(Path(env.get('POC_INPUT', ''))) != poc['path']
            or cached_sha256(source / poc['path']) != poc['sha256']):
        raise ValueError('init differs from producer binary, invocation, site or PoC')
    original = source / f'{binary}.orig'
    if cached_sha256(original) != identity['original_sha256']:
        raise ValueError('GPE original differs from concrete producer')
    return original, location


def _admitted_view(value, *, verify_inputs=False, recheck=False):
    from .frozen_corpus import FrozenView, load_view
    if recheck and isinstance(value, FrozenView):
        value = value.path
    return load_view(value, verify_inputs=verify_inputs)


def _referenced_view(reference: dict, base: Path, *, verify_inputs=False, admitted=None):
    if (not isinstance(reference, dict) or not isinstance(reference.get('path'), str)
            or not reference['path']
            or not concrete._DIGEST.fullmatch(str(reference.get('sha256')))):
        raise ValueError('missing or invalid frozen view reference')
    path = base / reference['path']
    try:
        if cached_sha256(path) != reference['sha256']:
            raise ValueError('frozen view reference checksum mismatch')
    except FileNotFoundError:
        # An explicitly admitted equivalent receipt can replace an unavailable
        # locator, never an extant but corrupt receipt or a different selection.
        if admitted is None:
            raise
        view = admitted
    else:
        view = (admitted if admitted is not None and path.resolve() == admitted.path else
                _admitted_view(path, verify_inputs=verify_inputs))
    if (reference.get('view_id') != view.binding['view_id']
            or reference.get('input_digest') != view.binding['input_digest']):
        raise ValueError('frozen view reference binding mismatch')
    return view


def generation_frozen_view(output: Path, manifest: dict, *, frozen_view=None, verify_inputs=False):
    """Resolve the selected supply; never infer it from the physical run."""
    reference = manifest.get('frozen_view')
    if reference is None:
        if (frozen_view is not None or manifest.get('input_mode') == 'frozen'
                or 'frozen_inputs' in manifest):
            raise ValueError('missing generation frozen view reference')
        return None
    requested = (_admitted_view(frozen_view, recheck=True) if frozen_view is not None else None)
    view = _referenced_view(reference, output, admitted=requested)
    if (manifest.get('input_mode') != 'frozen'
            or manifest.get('frozen_inputs') != view.binding
            or manifest.get('run') != view.run_binding):
        raise ValueError('generation has a different frozen view binding')
    if requested is not None:
        if requested.binding != view.binding or requested.run_binding != view.run_binding:
            raise ValueError('generation has a different frozen view')
        view = requested
    if verify_inputs:
        view = _admitted_view(view, verify_inputs=True)
    return view


_FROZEN_PLAN_FIELDS = ('frozen_view', 'frozen_inputs', 'concrete_snapshot',
                       'concrete_source', 'corpus_inventory')
_FROZEN_PLAN_CHECKS: dict[tuple, tuple] = {}


def validate_frozen_plan(plan: dict, frozen_view, *, base: Path):
    """Bind membership once per admitted plan; detect mutable binding changes.

    Repeated calls reuse the scoped admission, not a new filesystem audit.
    Generation admission/publication explicitly rechecks the view at its boundary.
    """
    from .frozen_corpus import FrozenView
    locator = frozen_view.path if isinstance(frozen_view, FrozenView) else Path(frozen_view).absolute()
    key = id(plan), locator, Path(base).absolute()
    saved = _FROZEN_PLAN_CHECKS.get(key)
    if saved is not None:
        previous, view, values = saved
        if (previous is plan and all(plan.get(name) == value for name, value in values)
                and (not isinstance(frozen_view, FrozenView) or frozen_view is view)):
            return view
    view = _admitted_view(frozen_view, verify_inputs=False)
    referenced = _referenced_view(plan.get('frozen_view'), base, admitted=view)
    if referenced.binding != view.binding or referenced.run_binding != view.run_binding:
        raise ValueError('observation plan has a different frozen view')
    snapshot = plan.get('concrete_snapshot')
    inventory = plan.get('corpus_inventory')
    if (referenced.binding != view.binding or referenced.run_binding != view.run_binding
            or plan.get('frozen_inputs') != view.binding
            or not isinstance(snapshot, dict)
            or snapshot.get('identity') != view.identity
            or snapshot.get('boundary') != view.boundary
            or snapshot.get('frozen_view') != view.binding
            or plan.get('concrete_source') != {'kind': 'frozen-view', **view.binding}
            or not isinstance(inventory, dict)):
        raise ValueError('observation plan has a different frozen view')
    available = inventory.get('available_ids')
    membership = view.planning_membership
    sampled, usable = inventory.get('sampled_ids'), inventory.get('usable_ids')
    if (not isinstance(available, list) or len(available) != membership['count']
            or _digest(available) != membership['sha256']
            or not isinstance(sampled, list) or not isinstance(usable, list)
            or any(not isinstance(case, str) for case in (*sampled, *usable))
            or len(set(sampled)) != len(sampled) or len(set(usable)) != len(usable)
            or not set(sampled) <= set(available) or not set(usable) <= set(sampled)
            or any(snapshot.get(key) != inventory.get(key)
                   for key in ('available_ids', 'sampled_ids', 'usable_ids'))):
        raise ValueError('observation plan has a different frozen inventory')
    if len(_FROZEN_PLAN_CHECKS) >= 128:
        _FROZEN_PLAN_CHECKS.pop(next(iter(_FROZEN_PLAN_CHECKS)))
    _FROZEN_PLAN_CHECKS[key] = (plan, view, tuple(
        (name, deepcopy(plan.get(name))) for name in _FROZEN_PLAN_FIELDS))
    return view


def _observations(work: Path, path: Path | None, run: dict, boundary: dict, location: int,
                  *, frozen_view=None):
    if path is None:
        return None, observations.zero_observation_binding()
    plan, binding = observations.load_observation_plan(
        path, original_sha256=run['identity']['original_sha256'], patch_location=location)
    source = plan.get('concrete_source')
    if frozen_view is not None:
        view = validate_frozen_plan(plan, frozen_view, base=path.parent)
        if view.run_binding != run:
            raise ValueError('observation plan has a different frozen producer')
        plan = {**plan, 'frozen_view': view.reference(work)}
        binding = observations._plan_binding(plan, len(plan['slots']))
    elif 'frozen_view' in plan or 'frozen_inputs' in plan:
        raise ValueError('frozen observation plan requires its frozen view')
    elif source is not None or 'concrete_snapshot' in plan:
        snapshot = plan.get('concrete_snapshot')
        pinned = snapshot.get('boundary') if isinstance(snapshot, dict) else None
        if isinstance(pinned, dict):
            if (snapshot.get('identity') != run['identity']
                    or source != {**pinned, 'kind': 'committed-prefix'}
                    or pinned.get('run_id') != run['run_id']
                    or pinned.get('execution') != run['execution']
                    or pinned.get('invalidated') is not False
                    or pinned.get('identity_sha256') != boundary['identity_sha256']
                    or not 0 < pinned.get('sequence', 0) <= boundary.get('sequence', 0)
                    or not 0 < pinned.get('offset', 0) <= boundary['offset']
                    or (pinned['offset'] == boundary['offset']
                        and pinned.get('prefix_sha256') != boundary.get('prefix_sha256'))):
                raise ValueError('observation plan has a different concrete snapshot')
        elif (not isinstance(source, dict)
              or source.get('identity_sha256') != cached_sha256(
                  Path(boundary['path']) / 'original-identity.json')
              or source.get('minimizer_sha256') != cached_sha256(
                  Path(boundary['path']) / 'minimizer.sbsv')):
            raise ValueError('observation plan has a different completed concrete source')
    (work / 'observation-plan.json').write_bytes(observations._canonical(plan) + b'\n')
    return plan, binding


def _instrument(work: Path, original: Path, location: int, plan: Plan, inputs: Inputs,
                layout: observations.ObservationLayout, *, exclude_optional_returns: frozenset[int] = frozenset(),
                site_inputs: Site | None = None
                ) -> tuple[Plan, InstrumentationSpec, list[str], dict]:
    site = hex(location)
    callback = ('dest', 'dest_mem', 'dest_mem2')[plan.memory_count]
    args = ''.join(f',&mem[{i}],mem[{i}].size,mem[{i}].access' for i in range(plan.memory_count))
    defines, gaps = [], []
    if site_inputs is not None and plan.memory_count:
        if site_inputs.memory_kind == 'wrapper':
            callback, args = 'dest_wrapper', ''
            defines.append('-DGPE_WRAPPER=' + str(
                ('memcpy', 'memmove', 'memset', 'read', 'write').index(site_inputs.callee) + 1))
        elif site_inputs.memory_kind in ('movs', 'stos'):
            callback, args = 'dest_string', ',rflags'
            defines.extend((f'-DGPE_STRING_WIDTH={site_inputs.string_width}',
                            f'-DGPE_STRING_MOVS={int(site_inputs.memory_kind == "movs")}',
                            f'-DGPE_STRING_REP={int(site_inputs.repeated)}',
                            f'-DGPE_STRING_ADDRESS_BITS={site_inputs.address_bits}'))
    action = f'if {callback}(state{args})@{_PLUGIN} goto'
    if inputs.heap and not plan.heap_mask:
        gaps.append('heap bounds: no supported memory access at this site')
    if inputs.permissions and not plan.denied_mask:
        gaps.append('permissions: no supported memory access at this site')
    if inputs.lifetime and not (plan.freed_mask or plan.ranges):
        gaps.append('lifetime: no supported access or proved call range at this site')
    providers = {'version': 1, 'allocator': None, 'quarantine_bytes': 0,
                 'permissions': 'guest-mapping-query-v1' if plan.denied_mask else None,
                 'capability_gaps': gaps}
    if layout.rsp_mask:
        providers['stack_scalars'] = 'pre-hit-rsp-v1'
    if plan.denied_mask:
        from .gpe_mapping import mapping_binding
        providers['permissions_binding'] = mapping_binding()
        for role, peer in providers['permissions_binding']['peers'].items():
            if not peer['available']:
                gaps.append(f'permissions: {role} guest mapping query unavailable (native-only)')
    qasan_lifetime = inputs.lifetime_source == 'qasan' and bool(plan.freed_mask or plan.ranges)
    if qasan_lifetime:
        defines.append('-DGPE_LIFETIME_QASAN=1')
        providers.update(lifetime='qasan-heap-freed-shadow-v1', free_alignment=0,
                         lifetime_scope='libqasan-interposed routes, including observed DSO calls',
                         lifetime_query_abi=1, quarantine_policy='bound-libqasan')
    needs_allocator = bool(plan.heap_mask or plan.projection or
                           (plan.freed_mask or plan.ranges) and not qasan_lifetime)
    availability = {'requested': inputs.heap or ('plt' if needs_allocator else None),
                    'status': 'unavailable' if needs_allocator else 'not-needed',
                    'reason': None, 'fallback': []}
    providers['allocator_availability'] = availability
    if needs_allocator:
        providers['unavailable_coverage'] = [
            'DSO-internal, hidden and custom allocator routes are not observed by main-image hooks',
            'static, musl and unversioned allocator bindings are not proved libc PLT routes']
    if needs_allocator and inputs.heap == 'ring':
        trace = parse_allocator_trace(original.parent / 'trace')
        reason = None
        if trace is None or not any(bit == 1 for bit, _ in trace.calls[1:]):
            reason = 'missing-complete-trace'
            gaps.append('trace ring: no complete allocator trace with caller marks')
        else:
            primary = decode_site(original, int(trace.calls[0][1], 16))
            if primary.allocator_callee not in (trace.kind, '__libc_' + trace.kind):
                reason = 'unproved-trace-allocator-abi'
                gaps.append('trace ring: primary call does not prove the traced libc allocator ABI')
        if reason is not None:
            availability.update(reason=reason, fallback=['none'])
            plan = replace(plan, heap_mask=0, projection=False)
        else:
            for index, (_, address) in enumerate(trace.calls):
                pc = int(address, 16)
                call = decode_site(original, pc)
                if (call.mnemonic not in ('call', 'callq') or
                        (index == 0 and pc + len(call.encoded) != int(trace.returns[0], 16))):
                    raise ValueError('invalid allocator trace call or return boundary')
            availability.update(status='available')
            providers.update(allocator='trace-ring', trace=asdict(trace), capacity=256,
                             scope='traced allocation ring, not process-wide')
            defines.extend(('-DGPE_TRACE_RING', f'-DBRPATCH_ALLOC_{trace.kind.upper()}'))
            spec = build_instrumentation_spec(trace, site, action, _PLUGIN)
            return plan, observations.observation_instrumentation(
                work, original, spec, _PLUGIN, layout=layout), defines, providers
    elif needs_allocator:
        entries, calls = observations._allocator_routes(original, max_calls=None)
        names = libc_plt_symbols(original, {pc for pc, _ in entries})
        proved = []
        for pc, kind in entries:
            if observations._ALLOCATORS.get(names.get(pc)) == kind:
                proved.append((pc, kind))
            else:
                gaps.append(f'allocator: excluded unproved main-libc PLT entry {pc:#x} (kind {kind})')
        entries = proved
        # Keep every candidate return: wrappers and indirect calls can reach a
        # proved entry even when other entries in the same image are excluded.
        # Only a matching frame from a proved entry can publish its lifetime.
        supported = calls and any(kind != 3 for _, kind in entries)
        if not supported:
            gaps.append('allocator: no supported main-libc PLT and return map')
            availability.update(reason='no-proved-main-libc-plt-route', fallback=['ring', 'none'])
            plan = replace(plan, heap_mask=0, projection=False,
                           freed_mask=plan.freed_mask if qasan_lifetime else 0,
                           ranges=plan.ranges if qasan_lifetime else ())
        else:
            releases = sum(kind == 3 for _, kind in entries)
            if not qasan_lifetime and (plan.freed_mask or plan.ranges) and not (
                    releases or any(kind == 2 for _, kind in entries)):
                gaps.append('lifetime: no proved free or realloc entry')
                plan = replace(plan, freed_mask=0, ranges=())
            if plan.heap_mask or plan.projection or plan.freed_mask or plan.ranges:
                quarantine = inputs.quarantine_bytes if plan.freed_mask or plan.ranges else 0
                if quarantine:
                    if releases != 1:
                        raise ValueError('quarantine requires exactly one proved free entry')
                    defines.append(f'-DGPE_QUARANTINE_BYTES={quarantine}ULL')
                sites = {ret: index for index, (_, ret, _) in enumerate(layout.calls)}
                returns = sorted({ret for _, ret, _ in calls} - exclude_optional_returns)
                # Rebuilding can move below the CSV matcher's threshold. Never
                # leave a stale table in the final hook or execution binding.
                (work / 'cwe805_rets.csv').unlink(missing_ok=True)
                availability.update(status='available')
                providers['hookable_routes'] = [
                    {'address': pc, 'symbol': names[pc], 'kind': kind} for pc, kind in entries]
                providers.update(allocator='main-libc-plt', capacity=65536, frame_depth=32,
                                 scope='proved main-image libc PLT routes, not process-wide',
                                 lifetime=('qasan-heap-freed-shadow-v1' if qasan_lifetime else
                                           'requested-bytes' if plan.freed_mask or plan.ranges else None),
                                 free_alignment=0 if qasan_lifetime else 1, realloc_zero='linux-glibc',
                                 quarantine_bytes=quarantine,
                                 quarantine_slots=4096 if quarantine else 0)
                spec = observations.plt_instrumentation(work, entries, returns, sites, site, action,
                                                       _PLUGIN, quarantine=bool(quarantine))
                return plan, spec, defines, providers
    spec = InstrumentationSpec(((site, action),), o0=True)
    return plan, observations.observation_instrumentation(
        work, original, spec, _PLUGIN, layout=layout), defines, providers


def _check_hooks(work: Path, metadata: Path, spec: InstrumentationSpec, location: int,
                 site: Site) -> None:
    offsets, records = setup._parse_e9tool_patch_metadata(metadata)
    hooked = dict(records[offset] for offset in offsets)
    expected = {int(addr, 16) for addr, _ in spec.entries if not addr.startswith('defined(')}
    csv = work / 'cwe805_rets.csv'
    if csv.exists():
        expected.update(int(row.split(',')[0], 16) for row in csv.read_text().splitlines())
    if hooked.keys() != expected or hooked.get(location) != len(site.encoded):
        raise ValueError('E9 hook set or decoded site disagrees with the frozen plan')


def _capture_binding(plan: Plan, location: int, destination: int, observation: dict,
                     providers: dict, execution_id: str) -> Binding:
    qasan_lifetime = providers.get('lifetime') == 'qasan-heap-freed-shadow-v1'
    lifetime = bool(plan.freed_mask or plan.ranges) and not qasan_lifetime
    return Binding(
        plan=plan, location=location, destination=destination,
        plan_sha256=plan_digest(plan), observation_sha256=observation['plan_sha256'],
        execution_sha256=execution_id,
        provider=3 if qasan_lifetime else {None: 0, 'main-libc-plt': 1, 'trace-ring': 2}[providers['allocator']],
        alignment=providers.get('free_alignment', 1) if lifetime else 0,
        lifetime_capacity=65536 if lifetime else 0,
        quarantine_bytes=providers['quarantine_bytes'] if lifetime else 0,
        quarantine_slots=providers.get('quarantine_slots', 0) if lifetime else 0,
    )


def _build(work: Path, original: Path, location: int, destination: int, site: Site,
           plan: Plan, inputs: Inputs, layout: observations.ObservationLayout, observation: dict, run: dict,
           *, require_qemu_compatible: bool = False) -> dict:
    for path in (paths.BR_GENERAL_SOURCE, paths.BRPATCH_SOURCE, paths.BR_LIFETIME_SOURCE):
        shutil.copyfile(path, work / path.name)
    tools = dict(_resolved_tools(
        tuple((name, getattr(paths, name)) for name in ('e9compile', 'e9tool', 'e9patch')),
        (1, paths.E9_GUIX_SPEC, *(os.environ.get(name) for name in
                                ('E9COMPILE', 'E9TOOL', 'E9PATCH', 'PATH')))))
    tool_ids = {name: cached_sha256(Path(path)) for name, path in tools.items()}
    site_identity = {**asdict(site), 'encoded': site.encoded.hex(), 'address': location}
    policy = 'native-linux-x86-64-single-thread-v1'
    runtime_manifest = work / 'gpe-runtime.brgm'
    artifact = work / original.with_suffix('.brgpatched').name
    metadata = work / f'{artifact.name}.json'
    excluded = frozenset()
    for attempt in range(4):
        plan, spec, defines, providers = _instrument(
            work, original, location, plan, inputs, layout, exclude_optional_returns=excluded,
            site_inputs=site)
        returns = work / 'cwe805_rets.csv'
        return_sites_sha256 = sha256(returns) if returns.exists() else None
        # Recompile after pruning: both the guest and BRGM must bind the final
        # hook set, including the actual contents behind a CSV matcher.
        execution_id = _digest({
            'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
            'run': run, 'site': site_identity, 'destination': destination,
            'plan': _plan_fields(plan), 'observation': observation, 'providers': providers,
            'instrumentation': asdict(spec), 'return_sites_sha256': return_sites_sha256,
            'policy': policy, 'tools': tool_ids,
            **({'execution_policy': inputs.execution_policy} if inputs.execution_policy is not None else {}),
        })
        capture_binding = _capture_binding(plan, location, destination, observation,
                                           providers, execution_id)
        (work / 'br_general_plan.inc').write_text(
            render_plan(_NEUTRAL, plan) + f'#define GPE_EXECUTION_SHA256 "{execution_id}"\n',
            encoding='ascii')
        runtime_manifest.write_bytes(encode_manifest(capture_binding, {}))
        _compile_plugin(work, tools, tool_ids, execution_id, defines, destination)
        try:
            with redirect_stdout(sys.stderr):
                e9 = setup._build_e9_and_extract_metadata(
                    work, original, metadata, artifact, hex(location), spec,
                    raise_on_cmd_fail=True, require_qemu_compatible=require_qemu_compatible)
        except setup.QEMUIncompatibleE9ArtifactError as error:
            if providers['allocator'] != 'main-libc-plt':
                raise
            required = {location} | {
                int(address, 16) for address, hook in spec.entries
                if hook.startswith(('cwe805_alloc_entry(', 'gpe_quarantine('))}
            if required.intersection(error.trap_addrs):
                raise
            allocator = parse_allocator_trace(original.parent / 'trace')
            pruned = setup.prune_cwe805_b0_optional_returns(
                error, work, original, allocator, excluded, observation_calls=layout.calls)
            if not pruned:
                raise
            if attempt == 3:
                raise RuntimeError(f'failed to eliminate E9 B0 traps for {artifact.name}') from error
            excluded = excluded | pruned
            print(f'Pruning {len(pruned)} optional GPE PLT indirect return(s) '
                  f'requiring E9 B0 traps ({len(excluded)} total)', file=sys.stderr)
            continue
        break
    if e9.num_traps:
        print(f'Warning: native GPE artifact contains {e9.num_traps} E9 B0 trap(s); '
              'their loader seccomp requirement is incompatible with current QEMU loaders. '
              'The native build remains usable.', file=sys.stderr)
    _check_hooks(work, metadata, spec, location, site)
    instruction_map = work / f'{artifact.name}.e9map.json'
    digests = json.loads(instruction_map.read_bytes())
    if digests['original-sha256'] != run['identity']['original_sha256']:
        raise ValueError('GPE original differs from concrete producer')
    observations.write_observation_sidecar(artifact, observation, digests['artifact-sha256'],
                                           digests['original-sha256'])
    if not plan.observation_count and (plan.stack_size or any(op.kind == 'mem' for op in plan.operands)):
        providers['scalar_probe_pc'] = observations._probe_pc(artifact)
    files = {artifact.name: digests['artifact-sha256']}
    for path in (instruction_map, metadata, work / f'{artifact.name}.brobs.json',
                 work / 'observation-plan.json', work / 'cwe805_rets.csv', runtime_manifest):
        if path.exists():
            files[path.name] = sha256(path)
    return {'schema_version': 1, 'gpe_version': 1, 'brgc_version': 1, 'selector_version': 1,
            'execution_sha256': execution_id, 'brgc_binding': encode_binding(capture_binding).hex(),
            'runtime_manifest': runtime_manifest.name, 'run': run, 'destination': destination,
            'site': site_identity,
            'plan': _plan_fields(plan), 'observation': observation, 'providers': providers,
            'policy': policy, 'instrumentation': asdict(spec),
            'return_sites_sha256': return_sites_sha256,
            'e9': {'tools': tool_ids,
                   'exclude_ranges': e9.exclude_ranges_str(), 'relocated_calls': e9.relocated_calls_str(),
                   'num_traps': e9.num_traps},
            'artifact': artifact.name, 'files': files, 'verified': False,
            **({'execution_policy': inputs.execution_policy} if inputs.execution_policy is not None else {})}


@contextmanager
def _output_lock(output: Path):
    """Both GPE roles replace the directory, so lock its stable sibling."""
    output.parent.mkdir(parents=True, exist_ok=True)
    with output.with_name(f'.{output.name}.gpe.lock').open('a') as writer:
        try:
            fcntl.flock(writer, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError as error:
            raise ValueError('GPE output has an active writer') from error
        yield


def build_generation(source: Path, run: Path, output: Path, *, observation_plan: Path | None = None,
                     inputs: Inputs = Inputs(), destination: int | None = None,
                     overwrite: bool = False, frozen_view=None) -> Generation:
    """Build privately, then publish one immutable plan/action/artifact binding."""
    source, run = source.resolve(strict=True), run.resolve(strict=True)
    output = output.resolve()
    view = _admitted_view(frozen_view, recheck=True) if frozen_view is not None else None
    if view is not None and (view.source.resolve() != source or view.run.resolve() != run):
        raise ValueError('generation source differs from frozen view')
    if (any(output.is_relative_to(p) or p.is_relative_to(output) for p in (source, run))
            or (observation_plan and observation_plan.resolve().is_relative_to(output))
            or (view is not None and view.path.resolve().is_relative_to(output))):
        raise ValueError('generation output overlaps an input tree')
    with _output_lock(output):
        if output.exists() and (not overwrite or not output.is_dir()):
            raise ValueError(f'output already exists: {output}; use --overwrite for a directory')
        producer, boundary = ((view.run_binding, view.boundary) if view is not None
                              else _run_binding(run))
        # Retain the source path only while admitting an optional completed plan.
        boundary = {**boundary, 'path': str(run)}
        original, location = _source(source, producer['identity'])
        admitted = _destinations(source / 'destinations')
        if destination is None:
            destination = admitted[0]
        if type(destination) is not int or destination not in admitted:
            raise ValueError('destination is not an admitted upstream action')
        if destination:
            decode_site(original, destination)
        site = decode_site(original, location)
        weakness_path = source / 'weakness'
        weakness = weakness_path.read_text(encoding='utf-8').strip() if weakness_path.exists() else None
        from .binradar_verifier import CONCRETE_ORACLE
        qasan = (inputs.lifetime or weakness in ('CWE-416', 'CWE-805')
                 or (producer.get('execution') or {}).get('oracle') == CONCRETE_ORACLE)
        with tempfile.TemporaryDirectory(dir=output.parent, prefix=f'.{output.name}.') as tmp:
            work = Path(tmp)
            analysis, binding = _observations(work, observation_plan, producer, boundary, location,
                                               **({'frozen_view': view} if view is not None else {}))
            slots = analysis['slots'] if analysis else []
            plan = inputs.resolve(site, slots)
            layout = observations.observation_layout(original, slots, gpe=True)
            if plan.stack_size:
                (work / 'stack-size').write_text(f'{plan.stack_size}\n')
            observations.emit_observation_plan(work, original, location, analysis, binding, layout=layout)
            manifest = _build(work, original, location, destination, site, plan, inputs,
                              layout, binding, producer, require_qemu_compatible=qasan)
            if ((view is None and _run_binding(run)[0] != producer)
                    or _source(source, producer['identity']) != (original, location)
                    or _destinations(source / 'destinations') != admitted):
                raise ValueError('generation inputs changed during setup')
            if view is not None:
                view.validate(verify_inputs=False)
                manifest.update(input_mode='frozen', frozen_view=view.reference(output),
                                frozen_inputs=view.binding)
            manifest['requested_inputs'] = asdict(inputs)
            if weakness in ('CWE-617', 'CWE-369', 'CWE-416', 'CWE-805', 'CWE-823'):
                manifest['weakness'] = weakness
            if qasan:
                from .gpe_qasan import engine_binding
                # Reuse the immutable original, not a binary copy per worker or case.
                manifest['qasan_system'] = {'source': str(source), **engine_binding(producer)}
            generation_id = _digest(manifest)
            manifest['generation_id'] = generation_id
            serialized = json.dumps(manifest, indent=2, sort_keys=True, allow_nan=False) + '\n'
            # Return exactly the JSON representation we publish, including nested
            # site, range and instrumentation tuples, without reopening the file.
            manifest = json.loads(serialized)
            (work / _MANIFEST).write_text(serialized)
            _publish_directory(work, output, overwrite=overwrite)
    return _generation(output, manifest, slots=slots)


def fresh_generation_fallback(generation: Generation, source: Path) -> Inputs | None:
    """Choose a fresh provider plan only for recorded allocator unavailability.

    No build exception authorizes fallback. The caller must build another output
    and retain this generation's gap; changing providers never relabels evidence.
    Ring fallback is trace-scoped, not PLT-equivalent lifetime coverage.
    """
    manifest = generation.manifest or {}
    availability = manifest.get('providers', {}).get('allocator_availability', {})
    requested = manifest.get('requested_inputs')
    if (availability.get('status') != 'unavailable' or not isinstance(requested, dict)
            or not availability.get('reason')):
        return None
    inputs = Inputs(**requested)
    if inputs.lifetime and inputs.lifetime_source == 'plt':
        # A ring contains no free history. Keep permissions/scalar/observation
        # inputs, but never claim that a ring supplies the lost lifetime facts.
        return replace(inputs, heap=None, projection=False, lifetime=False, quarantine_bytes=0)
    if inputs.heap != 'ring' and 'ring' in availability.get('fallback', ()):
        trace = parse_allocator_trace(source / 'trace')
        if trace is not None and any(bit == 1 for bit, _ in trace.calls[1:]):
            original = source / f"{manifest['run']['identity']['binary']}.orig"
            for index, (_, address) in enumerate(trace.calls):
                pc = int(address, 16)
                call = decode_site(original, pc)
                if (call.mnemonic not in ('call', 'callq') or
                        (index == 0 and (pc + len(call.encoded) != int(trace.returns[0], 16)
                         or call.allocator_callee not in (trace.kind, '__libc_' + trace.kind)))):
                    break
            else:
                return replace(inputs, heap='ring')
    return replace(inputs, heap=None, projection=False)


def _generation(output: Path, manifest: dict, *, slots: list[dict] | None = None) -> Generation:
    if 'execution_policy' in manifest:
        from .gpe_policy import validate_execution_identity
        validate_execution_identity(manifest['execution_policy'])
    plan = _manifest_plan(manifest['plan'])
    if 'execution_policy' in manifest and (plan.freed_mask or plan.ranges):
        source = ('qasan' if manifest['providers'].get('lifetime') == 'qasan-heap-freed-shadow-v1'
                  else 'plt')
        if manifest['execution_policy']['lifetime_source'] != source:
            raise ValueError('execution policy lifetime source differs from frozen provider')
    binding = None
    if 'brgc_version' in manifest:
        if manifest['brgc_version'] != 1 or manifest.get('selector_version') != 1:
            raise ValueError('incompatible GPE capture or selector version')
        binding = decode_binding(bytes.fromhex(manifest['brgc_binding']), plan)
        expected = _capture_binding(plan, manifest['site']['address'], manifest['destination'],
                                    manifest['observation'], manifest['providers'],
                                    manifest['execution_sha256'])
        if binding != expected:
            raise ValueError('GPE capture binding disagrees with generation')
        runtime = manifest['runtime_manifest']
        if runtime not in manifest['files']:
            raise ValueError('GPE runtime manifest is not artifact-bound')
        table = decode_manifest((output / runtime).read_bytes())
        if table['binding'] != binding or table['candidates']:
            raise ValueError('GPE generation requires its bound neutral runtime manifest')
    if slots is None and plan.observation_count:
        analysis, observed = observations.load_observation_plan(
            output / 'observation-plan.json', original_sha256=manifest['run']['identity']['original_sha256'],
            patch_location=manifest['site']['address'])
        slots = analysis['slots']
        if (observed != manifest['observation'] or len(slots) != plan.observation_count or
                sum(1 << s['id'] for s in slots if s['signed']) != plan.signed_observations):
            raise ValueError('observation recipes disagree with frozen GPE plan')
    return Generation(manifest['generation_id'], output / manifest['artifact'], plan,
                      manifest['destination'], binding, manifest, tuple(slots or ()))


def load_generation(output: Path, run: Path, *, frozen_view=None) -> Generation:
    """Admit a saved generation once. New commits never change its identity."""
    output = output.resolve(strict=True)
    manifest = json.loads((output / _MANIFEST).read_bytes())
    generation_id = manifest.pop('generation_id', None)
    view = generation_frozen_view(output, manifest, frozen_view=frozen_view, verify_inputs=False)
    if (generation_id != _digest(manifest) or manifest.get('schema_version') != 1
            or manifest.get('gpe_version') != 1 or manifest.get('verified') is not False
            or manifest.get('run') != (view.run_binding if view is not None else _run_binding(run)[0])):
        raise ValueError('stale or incompatible GPE generation')
    if view is not None and view.run.resolve() != run.resolve():
        raise ValueError('generation has a different frozen concrete run')
    for name, expected in manifest['files'].items():
        if cached_sha256(output / name) != expected:
            raise ValueError(f'GPE artifact changed: {name}')
    if view is not None and 'observation-plan.json' in manifest['files']:
        validate_frozen_plan(observations._read_json(output / 'observation-plan.json'), view, base=output)
    manifest['generation_id'] = generation_id
    return _generation(output, manifest)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument('--concrete-run', type=Path)
    parser.add_argument('--frozen-view', type=Path, help='immutable selected SYSTEM input view')
    parser.add_argument('--output', type=Path)
    parser.add_argument('--overwrite', action='store_true', default=None)
    parser.add_argument('--observation-plan', type=Path, help='frozen plan (default: no obs slots)')
    parser.add_argument('--destination', help='admitted hexadecimal edge, default: first in destinations')
    parser.add_argument('--stack-size', type=int, default=None,
                        help='frozen stack byte extent (default: 0; init stack-size is not imported); '
                             'observation stack roots beyond the collector minimum of 4096 bytes '
                             'require an explicit extent')
    parser.add_argument('--registers-only', action='store_true', default=None,
                        help='no operands, memory, stack or providers')
    parser.add_argument('--heap', choices=('plt', 'ring'), help='tracked bounds provider')
    parser.add_argument('--projection', action='store_true', default=None,
                        help='offer ordered clamps (default provider: PLT)')
    parser.add_argument('--lifetime', action='store_true', default=None,
                        help='offer freed memory and supported range facts')
    parser.add_argument('--lifetime-source', choices=('plt', 'qasan'), default=None,
                        help='PLT requested-byte tracking (default) or QASAN freed shadow')
    parser.add_argument('--permissions', action='store_true', default=None,
                        help='non-mutating native/compatible guest mapping permission facts')
    parser.add_argument('--quarantine-bytes', type=int, default=None)
    parser.add_argument('--execution-policy', type=Path, default=None,
                        help='validated execution policy receipt; binds execution identity only')


def prepare(args: argparse.Namespace) -> None:
    values = {field.name: value for field in fields(Inputs)
              if (value := getattr(args, field.name, None)) is not None}
    if 'execution_policy' in values:
        from .gpe_policy import execution_identity, load_execution_policy
        values['execution_policy'] = execution_identity(load_execution_policy(values['execution_policy']))
    inputs = Inputs(**values)
    destination = _parse_hex(args.destination, allow_zero=True)[0] if args.destination is not None else None
    result = build_generation(args.workdir, args.concrete_run, args.output, inputs=inputs,
                              observation_plan=args.observation_plan, destination=destination,
                              overwrite=bool(args.overwrite), frozen_view=getattr(args, 'frozen_view', None))
    print(json.dumps({'artifact': str(result.artifact), 'generation_id': result.generation_id,
                      'verified': False}))
