"""Summary: Construct the native runtime from a launcher-pinned production approval.
Description: Check profile weights and memory before constructing the runtime.
Name: production_native_factory.py
Component: AWAC
Maintainer: HomeLab
Execution: Application
Trigger: AWAC native controller import
Parameters: No CLI. Call through the controller runtime.
Dependencies: Python and AWAC native residency modules on Windows
Permissions: Controller service identity
Inputs: Pinned approval and model metadata
Outputs: Runtime factory and memory checks
Logging: Controller logs
ExitCodes: Library returns results or raises exceptions
SideEffects: Reads protected files and system memory
Recovery: Verify the approved profile and available memory
Example: Import production_native_factory from the AWAC runtime
"""
from contextlib import ExitStack
import ctypes
from ctypes import wintypes
import json
from pathlib import Path
import os
import re
import subprocess

from native_chat import MODEL_4B
from native_runner import NativeRunner
from runner_profile import CONTEXT_4B, KV_4B, RP_ASSISTANT
from native_chat import RP_POLICY, load_rp_policy
from residency_control import MODEL_RP, MODEL_27B
from residency_inputs import model_files, protect_inputs, safe_relative, verify_input
from residency_journal import ResidencyJournal
from residency_runtime import NativeResidencyRuntime, percent_mib, wait_rp_ram
from win_pipe import API

SOLO_4B = Path(r'D:\AI\Models\Qwen3.5-4B\Qwen3.5-4B-Q8_0.gguf')
SOLO_4B_SHA256 = '50CE062DBE80B319B83B6ABE505EF551632F48FA242C826ABE8C4C994B14CC07'
WEIGHTS_27B = Path('D:\\Docker\\Maintenance\\Ollama-Hybrid-01\\benchmark-models\\DavidAU-TBrill-ColdFusion-IQ4_XS-c5d70cf08a2b\\Qwen3.8-27B-TBrill-TurboFCFusion-735-882-Here-Uncen-NEO-CODER-MAX-MTP-IQ4_XS.gguf')
WEIGHTS_27B_SHA256 = 'B0EA21F0484288689102D58E3AC3F45528DD5B42441627B4CAB1DF027D6AA10B'
PROJECTOR_27B = Path('D:\\Docker\\Maintenance\\Ollama-Hybrid-01\\benchmark-models\\DavidAU-TBrill-ColdFusion-IQ4_XS-c5d70cf08a2b\\mmproj-BF16.gguf')
PROJECTOR_27B_SHA256 = 'B0D8D89E9C9C90E0FB8CA74742D9D9BD7CC0F966A29B6F8C14227000EA6BD89E'
COMPACT_4B = SOLO_4B.with_name('Qwen3.5-4B-Q3_K_S-compact.gguf')
COMPACT_4B_SHA256 = '04A40ECEA1C4CDB586E0CE970E574DB0BF619996F66C67DE166BF08A95180C37'
VRAM_RESERVE_MIB = 512
RP_VRAM_RESERVE_MIB = 2048
RP_PORTS = {'rtx-rp': 11441, 'rtx-4b-rp': 11442}
RP_FOLDER = Path(r'D:\AI\Models\Gemma4-12B')
RP_WEIGHT = (RP_FOLDER / 'gemma-4-12b-heretic-Q5_K_M.gguf',
             '02635254D20E4732B9B2B2AE4504509195FF88E6BD9FB1FAC445B20DC9416BEA', 8547267936)
RP_DRAFT = (RP_FOLDER / RP_ASSISTANT,
            'F58DFF98ECF17079C364B1205954BA85763A00AD076C5595040DB0A828EAEC1B', 465127936)


def rp_weight(draft):
    if type(draft) is not int or not 0 <= draft <= 4:
        raise ValueError('Invalid roleplay draft count')
    return RP_WEIGHT


def make_rp_verifier(api, held):
    """Pin the target and optional Gemma assistant on first use. Keep verified handles for this controller lifetime."""
    verified = set()

    def pin(path, digest, size):
        if path not in verified:
            with ExitStack() as staged:
                verify_input(path, digest, protect_inputs(api, staged), size)
                held.enter_context(staged.pop_all())
            verified.add(path)

    def verify(draft):
        pin(*rp_weight(draft))
        if draft:
            pin(*RP_DRAFT)
        return RP_WEIGHT[0]
    return verify


def rp_profile(draft, check, verify):
    path, digest, size = rp_weight(draft)
    settings = dict(weights=str(path), projector=None, port=RP_PORTS['rtx-rp'], context=RP_POLICY['context'],
                    kv='q8_0', load_mode='dio', microbatch=128, warmup=True, strict_weights=True,
                    mtp=bool(draft), draft=draft, check=check, verify_weights=verify)
    metadata = dict(name=MODEL_RP, model=MODEL_RP, size=size, digest=digest.lower(),
                    details=dict(parent_model='', format='gguf', family='gemma4', families=['gemma4'],
                                 parameter_size='12B', quantization_level='Q5_K_M',
                                 context_length=RP_POLICY['context'], runner='llamacpp'))
    return settings, metadata


def require_rp_memory(ram_mib, vram_mib, total_mib):
    # Only a dedicated-VRAM shortfall can improve by moving 4B to shared RAM.
    reserve = percent_mib(total_mib, RP_POLICY['reserve'])
    if type(ram_mib) is not int or not reserve <= ram_mib <= total_mib:
        raise RuntimeError(f'Roleplay requires {RP_POLICY["reserve"]}% free RAM ({reserve} MiB), RAM={ram_mib} MiB')
    if vram_mib < RP_VRAM_RESERVE_MIB:
        raise MemoryError(f'Roleplay requires 2048 MiB free VRAM (VRAM={vram_mib} MiB)')
    return vram_mib


class MemoryStatus(ctypes.Structure):
    _fields_ = [('length', wintypes.DWORD), ('load', wintypes.DWORD),
                ('total_physical', ctypes.c_ulonglong), ('available_physical', ctypes.c_ulonglong),
                ('total_pagefile', ctypes.c_ulonglong), ('available_pagefile', ctypes.c_ulonglong),
                ('total_virtual', ctypes.c_ulonglong), ('available_virtual', ctypes.c_ulonglong),
                ('available_extended_virtual', ctypes.c_ulonglong)]


def make_native_factory(approval_sha256):
    """The protected launcher supplies the reviewed approval hash explicitly."""
    def factory(state, *, permitted, transition_scope):
        api = API()
        owner = api.process_sid()
        if owner != 'S-1-5-18':
            raise PermissionError('Native residency requires the SYSTEM controller')
        private = Path(state) / 'native-residency'
        with ExitStack() as inputs:
            protect = protect_inputs(api, inputs)
            approved = verify_input(private / 'approved.json', approval_sha256, protect)
            spec = json.loads(approved.read_text(encoding='utf-8-sig'))
            required = {'runtime_files', 'model_root', 'model_inventory', 'manifests', 'metadata',
                        'gpu_uuid', 'listen_port', 'runner_ports', 'relay_sha256'}
            if not isinstance(spec, dict) or set(spec) != required:
                raise ValueError('Unexpected native residency approval fields')
            if not re.fullmatch(r'GPU-[0-9A-Fa-f-]{36}', spec['gpu_uuid']):
                raise ValueError('An approved NVIDIA GPU UUID is required')
            drivers = {'rtx-4b': 'cuda_v13/ggml-cuda.dll', 'intel-4b': 'vulkan/ggml-vulkan.dll',
                       'rtx-27b': 'cuda_v13/ggml-cuda.dll'}
            ports = spec['runner_ports']
            if set(ports) != set(drivers):
                raise ValueError('An approved private port is required for each native backend')
            # These additions are pinned by the factory's launcher hash. Keep approved.json unchanged.
            drivers.update({backend: drivers['rtx-4b'] for backend in RP_PORTS})
            drivers['rtx-4b-small'] = drivers['rtx-4b']
            ports = {**ports, **RP_PORTS, 'rtx-4b-small': 11443}
            all_ports = (*ports.values(), spec['listen_port'])
            if (len(set(all_ports)) != len(all_ports)
                    or any(type(port) is not int or not 1 <= port <= 65535 for port in all_ports)):
                raise ValueError('Native listeners require distinct bounded ports')
            profiles = {MODEL_4B, MODEL_27B}
            # The signed storage receipt still identifies the original model manifest.
            original_id = 'huihui_ai/Qwen3.8-abliterated:latest'
            spec['manifests'][MODEL_27B] = spec['manifests'].pop(original_id)
            metadata = spec['metadata'].pop(original_id)
            if metadata['name'] != original_id or metadata['model'] != original_id:
                raise ValueError('The signed 27B metadata does not match the original model ID')
            spec['metadata'][MODEL_27B] = dict(metadata, name=MODEL_27B, model=MODEL_27B)
            if set(spec['manifests']) != profiles or set(spec['metadata']) != profiles:
                raise ValueError('The approved catalog must contain the public 4B and 27B names')

            runtime_dir = private / 'runtime'
            pins = spec['runtime_files']
            if not {'llama-server.exe', *drivers.values()} <= pins.keys():
                raise RuntimeError('Approved runtime binary inventory is incomplete')
            for name, digest in pins.items():
                verify_input(runtime_dir / safe_relative(name), digest, protect)
            binaries = {path.relative_to(runtime_dir).as_posix() for path in runtime_dir.rglob('*')
                        if path.suffix.casefold() in ('.dll', '.exe')}
            if not binaries <= pins.keys():
                raise RuntimeError('Unapproved executable file in native runtime directory')
            executable = runtime_dir / 'llama-server.exe'
            data_key = verify_input(private / 'relay.key', spec['relay_sha256'], protect).read_text(encoding='ascii').strip()

            files = {}
            files[MODEL_4B], manifest = model_files(Path(spec['model_root']), spec['manifests'][MODEL_4B],
                                                    spec['model_inventory'], protect)
            metadata = spec['metadata'][MODEL_4B]
            size = manifest['config']['size'] + sum(layer['size'] for layer in manifest['layers']
                if layer['mediaType'] != 'application/vnd.docker.distribution.manifest.v2+json')
            if (set(metadata) != {'name', 'model', 'size', 'digest', 'details'} or metadata['name'] != MODEL_4B
                    or metadata['model'] != MODEL_4B or metadata['size'] != size
                    or not re.fullmatch(r'[a-f0-9]{64}', metadata['digest']) or not isinstance(metadata['details'], dict)):
                raise RuntimeError('Approved 4B metadata does not match the manifest')

            weights_27b = verify_input(WEIGHTS_27B, WEIGHTS_27B_SHA256, protect, 15534067200)
            projector_27b = verify_input(PROJECTOR_27B, PROJECTOR_27B_SHA256, protect, 931145920)
            files[MODEL_27B] = dict(weights=str(weights_27b), projector=str(projector_27b))
            metadata_27b = spec['metadata'][MODEL_27B]
            metadata_27b['size'] = weights_27b.stat().st_size + projector_27b.stat().st_size
            metadata_27b['digest'] = WEIGHTS_27B_SHA256.lower()
            metadata_27b['details']['quantization_level'] = 'IQ4_XS'

            kernel = ctypes.WinDLL('kernel32', use_last_error=True)
            smi = Path(os.environ['SystemRoot']) / 'System32' / 'nvidia-smi.exe'
            memory_status = kernel.GlobalMemoryStatusEx
            memory_status.argtypes, memory_status.restype = [ctypes.POINTER(MemoryStatus)], wintypes.BOOL

            def gpu_memory():
                reply = subprocess.run([str(smi), '--id=' + spec['gpu_uuid'],
                                        '--query-gpu=uuid,memory.free,temperature.gpu', '--format=csv,noheader,nounits'],
                                       check=True, capture_output=True, text=True, timeout=8).stdout.strip()
                gpu, free, temperature = (field.strip() for field in reply.split(','))
                if gpu.casefold() != spec['gpu_uuid'].casefold():
                    raise RuntimeError('NVIDIA GPU identity changed')
                return int(free), float(temperature)

            def physical_memory():
                memory = MemoryStatus(length=ctypes.sizeof(MemoryStatus))
                if not memory_status(ctypes.byref(memory)):
                    raise ctypes.WinError(ctypes.get_last_error())
                total = memory.total_physical // (1024 * 1024)
                available = memory.available_physical // (1024 * 1024)
                if not 0 <= available <= total or total <= 0:
                    raise RuntimeError('Invalid Windows physical memory status')
                return total, available, memory.available_pagefile // (1024 * 1024)

            total_ram_mib, _, _ = physical_memory()

            def free_ram():
                return physical_memory()[1]

            def pressure_probe(*, include_commit=False):
                _, ram, commit = physical_memory()
                vram = gpu_memory()[0]
                return (ram, vram, commit) if include_commit else (ram, vram)

            def free_vram(*, roleplay=False):
                if free_ram() < RP_POLICY['critical']:
                    raise RuntimeError('Available physical RAM below 2 GiB')
                if roleplay:
                    ram = wait_rp_ram(free_ram, total_ram_mib, permitted)
                free_mib, temperature_c = gpu_memory()
                if roleplay:
                    require_rp_memory(ram, free_mib, total_ram_mib)
                if free_mib < VRAM_RESERVE_MIB:
                    raise RuntimeError(f'NVIDIA free dedicated VRAM {free_mib} MiB is below the {VRAM_RESERVE_MIB} MiB reserve')
                if not 0 < temperature_c < 85:
                    raise RuntimeError(f'NVIDIA temperature {temperature_c} °C is outside the approved range')
                return free_mib

            def check_rp():
                return free_vram(roleplay=True)

            def runner_processes():
                script = ("$ErrorActionPreference='Stop'; $p=@(Get-CimInstance Win32_Process | Where-Object "
                          "{$_.Name -match '^(ollama|llama-server|ollama app)\\.exe$'} | ForEach-Object {$_.ProcessId});"
                          " ConvertTo-Json -InputObject $p -Compress")
                result = subprocess.run([r'C:\Program Files\PowerShell\7\pwsh.exe', '-NoProfile', '-NonInteractive',
                                         '-Command', script], check=True, capture_output=True, text=True, timeout=12)
                return set(json.loads(result.stdout))

            runners = {name: NativeRunner(executable, runtime_dir / safe_relative(dll), pins['llama-server.exe'],
                                          pins[dll], private) for name, dll in drivers.items()}
            # Both DLLs have passed NativeRunner's binary fingerprint checks.
            runners['rtx-4b-small'].compact_drivers = {False: runners['rtx-4b'].dll, True: runners['intel-4b'].dll}
            settings = {}
            for backend, port in ports.items():
                if backend == 'rtx-rp':
                    continue
                large = backend == 'rtx-27b'
                load_mode = 'dio' if backend != 'rtx-4b-rp' else 'mmap'
                settings[backend] = dict(files[MODEL_27B if large else MODEL_4B], port=port,
                                         context=131072 if large else CONTEXT_4B[backend],
                                         kv='q4_0' if large else KV_4B[backend],
                                         load_mode=load_mode, microbatch=64 if large else 512,
                                         strict_weights=large, warmup=True if large else None,
                                         check=check_rp if backend == 'rtx-4b-rp' else free_vram)

            # Both 4B placements keep the public model alias.
            solo = verify_input(SOLO_4B, SOLO_4B_SHA256, protect, 4482403136)
            settings['rtx-4b']['weights'] = str(solo)
            base = spec['metadata'][MODEL_4B]
            spec['metadata']['rtx-4b'] = dict(
                base, digest=SOLO_4B_SHA256.lower(),
                size=base['size'] + solo.stat().st_size - Path(files[MODEL_4B]['weights']).stat().st_size,
                details=dict(base['details'], quantization_level='Q8_0'))

            compact = verify_input(COMPACT_4B, COMPACT_4B_SHA256, protect, 1821559616)
            settings['rtx-4b-small'].update(weights=str(compact), microbatch=64)
            spec['metadata']['rtx-4b-small'] = dict(
                base, digest=COMPACT_4B_SHA256.lower(),
                size=base['size'] + compact.stat().st_size - Path(files[MODEL_4B]['weights']).stat().st_size,
                details=dict(base['details'], quantization_level='Q3_K_S', context_length=4096))

            verify_rp = make_rp_verifier(api, inputs.enter_context(ExitStack()))

            def configure_rp(draft=0):
                config, metadata = rp_profile(draft, check_rp, verify_rp)
                if runners['rtx-rp'].job is not None and settings['rtx-rp']['draft'] != draft:
                    raise RuntimeError('Unload the active roleplay runner before changing the draft count')
                settings['rtx-rp'] = config
                spec['metadata'][MODEL_RP] = metadata

            load_rp_policy(private / 'rp-policy.json', total_ram_mib)
            configure_rp()

            def verify_idle():
                free_vram()
                return not runner_processes()

            def verify_release(_, serving):
                expected = serving['placements']
                return (runner_processes() == {proof['pid'] for proof in expected.values()}
                        and all(runners[name].resident_vram(proof) is not None for name, proof in expected.items()))

            journal = ResidencyJournal(private / 'residency.json', str(executable), pins['llama-server.exe'],
                                       vram_reserve_mib=VRAM_RESERVE_MIB)
            runtime = NativeResidencyRuntime(journal, runners, settings, spec['metadata'], owner, data_key=data_key,
                                             listen_port=spec['listen_port'], permitted=permitted,
                                             transition_scope=transition_scope, verify_idle=verify_idle,
                                             verify_release=verify_release, free_vram=free_vram,
                                             ram_total_mib=total_ram_mib, pressure_probe=pressure_probe)
            runtime.inputs = inputs.pop_all()
            runtime.configure_rp = configure_rp
            runtime.check_rp = check_rp
            runtime.rp_ram_probe = free_ram
            return runtime

    return factory
