"""Summary: Own one authenticated Windows runner and its complete process tree.
Description: Track child ownership from launch through shutdown.
Name: native_runner.py
Component: AWAC
Maintainer: HomeLab
Execution: Application
Trigger: AWAC native controller import
Parameters: No CLI. Call through the controller runtime.
Dependencies: Python and AWAC native residency modules on Windows
Permissions: Controller service identity
Inputs: Approved executable, arguments and job configuration
Outputs: Owned process handle and status
Logging: Controller logs
ExitCodes: Library returns results or raises exceptions
SideEffects: Starts and stops the owned process tree
Recovery: Check recorded process identities before recovery
Example: Import native_runner from the AWAC runtime
"""
import ctypes
from ctypes import wintypes
from datetime import datetime, timedelta, timezone
import http.client
import json
import os
from pathlib import Path
import re
import secrets
import struct
import subprocess
import tempfile
import time
import warnings

from native_endpoint import NativeEndpoint
from residency_diagnostics import Incident, StartupTimeout, WorkerExited, current, stderr_tail
from native_job import Job
from residency_control import MODEL_RP
from native_chat import RP_POLICY
from runner_profile import uses_intel, is_vulkan_device, runner_arguments, select_native_device, verify_screening_profile


# Bounded additional WDDM shared-memory accounting for the strict text-only RP runner.
# This is not a CPU offload budget: CUDA allocation and host placement proofs remain mandatory.
RP_SHARED_OVERHEAD_MIB = 128


def _lower_gpu_priority(process):
    try:
        gdi = ctypes.WinDLL('gdi32')
        handle = wintypes.HANDLE(int(process._handle))
        # D3DKMT_SCHEDULINGPRIORITYCLASS_BELOW_NORMAL leaves priority to the desktop.
        status = gdi.D3DKMTSetProcessSchedulingPriorityClass(handle, 1)
        if status:
            warnings.warn(f'GPU priority request failed with status {status}')
    except (AttributeError, OSError) as error:
        warnings.warn(f'GPU scheduling priority unavailable: {error}')


def _process_creation(process):
    get_times = ctypes.WinDLL('kernel32', use_last_error=True).GetProcessTimes
    filetime = ctypes.POINTER(wintypes.FILETIME)
    get_times.argtypes = [wintypes.HANDLE, filetime, filetime, filetime, filetime]
    get_times.restype = wintypes.BOOL
    values = [wintypes.FILETIME() for _ in range(4)]
    if not get_times(int(process._handle), *(ctypes.byref(value) for value in values)):
        raise ctypes.WinError(ctypes.get_last_error())
    created = values[0].dwHighDateTime << 32 | values[0].dwLowDateTime
    return (datetime(1601, 1, 1, tzinfo=timezone.utc) + timedelta(microseconds=created//10)).isoformat()


def _rtx_luid():
    dll = Path(os.environ['SystemRoot']) / 'System32' / 'nvcuda.dll'
    driver = ctypes.WinDLL(str(dll))
    count, device = ctypes.c_int(), ctypes.c_int()
    if (driver.cuInit(0) or driver.cuDeviceGetCount(ctypes.byref(count))
            or count.value != 1 or driver.cuDeviceGet(ctypes.byref(device),0)):
        raise RuntimeError('CUDA0 physical adapter identity unavailable')
    name = ctypes.create_string_buffer(96)
    luid = ctypes.create_string_buffer(8)
    node_mask = ctypes.c_uint()
    if (driver.cuDeviceGetName(name,ctypes.sizeof(name),device)
            or name.value != b'NVIDIA GeForce RTX 3090'
            or driver.cuDeviceGetLuid(luid,ctypes.byref(node_mask),device)
            or node_mask.value != 1):
        raise RuntimeError('CUDA0 Windows adapter LUID unavailable')
    low,high = struct.unpack('<II',luid.raw)
    return f'luid_0x{high:08x}_0x{low:08x}_phys_0'


class NativeRunner:
    def __init__(self, executable, backend_dll, executable_sha256, backend_sha256, state_dir):
        self.executable = Path(executable)
        self.dll = Path(backend_dll)
        self.state_dir = Path(state_dir)
        from residency_inputs import sha
        for path, expected in ((self.executable, executable_sha256), (self.dll, backend_sha256)):
            if path.is_symlink() or not path.is_file():
                raise RuntimeError('Approved native binary missing or redirected')
            if sha(path).upper() != expected.upper():
                raise RuntimeError('Approved native binary fingerprint changed')
        if self.executable.parent not in self.dll.parents:
            raise RuntimeError('Native backend DLL is outside the approved runtime')
        self.sha256 = executable_sha256.upper()
        self.job = None
        self.key_file = None
        self._live = None
        self._dedicated_vram = None
        self.large_context = None

    def _http(self, endpoint, path, payload=None, authenticated=True, timeout=3):
        conn = http.client.HTTPConnection('127.0.0.1', endpoint.port, timeout=timeout)
        try:
            headers = {'Content-Type': 'application/json'}
            if authenticated:
                headers['Authorization'] = 'Bearer ' + endpoint.token
            conn.request('GET' if payload is None else 'POST', path,
                         None if payload is None else json.dumps(payload), headers)
            response = conn.getresponse()
            return response.status
        finally:
            conn.close()

    def _verify_listener(self, port, pid):
        script = (f"$x=@(Get-NetTCPConnection -State Listen -LocalPort {port} | "
                  "Select-Object LocalAddress,OwningProcess); ConvertTo-Json -InputObject $x -Compress")
        rows = json.loads(subprocess.run(
            [r'C:\Program Files\PowerShell\7\pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', script],
            check=True, capture_output=True, text=True, timeout=10).stdout)
        if rows != [{'LocalAddress': '127.0.0.1', 'OwningProcess': pid}]:
            raise RuntimeError('Native runner listener ownership mismatch')

    def _environment(self, backend, *, production_mtp=False):
        allowed = {'SYSTEMROOT', 'WINDIR', 'SYSTEMDRIVE', 'TEMP', 'TMP', 'USERPROFILE', 'PROGRAMDATA'}
        env = {k: v for k, v in os.environ.items() if k.upper() in allowed}
        env.update(PATH=os.pathsep.join((str(self.executable.parent), str(self.dll.parent),
                                       str(Path(os.environ['SystemRoot']) / 'System32'))),
                   GGML_BACKEND_PATH=str(self.dll),
                   CUDA_VISIBLE_DEVICES='-1' if uses_intel(backend, self.large_context) else '0')
        if backend in ('rtx-27b', 'rtx-rp'):
            cache = self.state_dir / ('cuda-cache-' + backend[4:] + ('-mtp' if production_mtp else ''))
            cache.mkdir(exist_ok=True)
            env.update(CUDA_CACHE_PATH=str(cache), CUDA_CACHE_MAXSIZE='1073741824')
        return env

    def _discover_device(self, backend, env):
        command = [str(self.executable), '--list-devices']
        options = dict(env=env, cwd=self.executable.parent, capture_output=True,
                       text=True, check=True, timeout=15)
        try:
            devices = subprocess.run(command, **options)
        except subprocess.TimeoutExpired:
            if backend not in ('rtx-4b', 'rtx-4b-rp'):
                raise
            print('AWAC RTX 4B device enumeration timed out; retrying once', flush=True)
            devices = subprocess.run(command, **options)
        return select_native_device(backend, devices.stdout + '\n' + devices.stderr, large_context=self.large_context)

    def start(self, backend, *args, **kwargs):
        try:
            return self._start(backend, *args, **kwargs)
        except (StartupTimeout, WorkerExited) as error:
            if backend not in ('rtx-rp', 'rtx-27b'):
                raise
            incident = error.incident
            incident.check_cancel()
            if kwargs.get('check') is not None:
                kwargs['check']()
            incident.log('retry_started', backend=backend)
            incident.failure = None
            return self._start(backend, *args, **kwargs)

    def _start(self, backend, weights, projector, port, context, kv, timeout=120, check=None, *,
              load_mode='mmap', microbatch=512, strict_weights=False, warmup=None, mtp=False,
              draft=0, verify_weights=None):
        if self.job is not None:
            raise RuntimeError('Native runner already owns a process')
        if backend in ('rtx-rp', 'rtx-4b-rp'):
            if check is None:
                raise RuntimeError('Missing roleplay admission probe')
            check()
        if backend == 'rtx-rp':
            if (warmup is not True or not callable(verify_weights)
                    or Path(weights) != verify_weights(draft)):
                raise RuntimeError('Roleplay GGUF does not match the selected profile')
            check()
        incident = current.get() or Incident('controller startup')
        incident.stage = 'load:' + backend
        self.worker = dict(backend=backend, model=backend, context=context)
        incident.log('starting', **self.worker)
        endpoint = NativeEndpoint(port, secrets.token_hex(32), context)
        temp = tempfile.NamedTemporaryFile(delete=False, dir=self.state_dir, prefix='runner-', suffix='.key')
        self.key_file = Path(temp.name)
        try:
            with temp:
                temp.write((endpoint.token + '\n').encode('ascii'))
            intel_backend = uses_intel(backend, self.large_context)
            if backend == 'rtx-4b-small':
                self.dll = self.compact_drivers[intel_backend]
            expected_dll = self.executable.parent / (
                'vulkan/ggml-vulkan.dll' if intel_backend else 'cuda_v13/ggml-cuda.dll')
            if self.dll != expected_dll:
                raise RuntimeError('Native backend DLL does not match the authorized device')
            env = self._environment(backend, production_mtp=mtp and strict_weights)
            device = self._discover_device(backend, env)
            args = runner_arguments(backend, self.executable, weights, projector, port,
                                    self.key_file, context, kv, device=device,
                                    load_mode=load_mode, microbatch=microbatch, strict_weights=strict_weights,
                                    warmup=warmup is not False, mtp=mtp, draft=draft, large_context=self.large_context)
            model = args[args.index('--alias')+1]
            self.worker['model'] = model
            from residency_inputs import wait_for_read_headroom
            wait_for_read_headroom()
            self.job = Job()
            log = self.key_file.with_suffix('.log')
            with log.open('xb') as output:
                process = self.job.launch(args, env, output)
                created = _process_creation(process)
                deadline = time.monotonic() + timeout
                while process.poll() is None and time.monotonic() < deadline:
                    incident.check_cancel()
                    if check is not None:
                        check()
                    try:
                        if self._http(endpoint, '/health') == 200:
                            break
                    except OSError:
                        pass
                    time.sleep(.5)
                else:
                    if backend in ('rtx-rp', 'rtx-4b-rp') and process.poll() is not None:
                        if re.search(r'cuda(?:Malloc| error:)[^\n]*out of memory|cudaErrorMemoryAllocation',
                                     log.read_text(encoding='utf-8', errors='replace'), re.I):
                            raise MemoryError('CUDA reported insufficient VRAM during roleplay startup')
                    if process.poll() is not None:
                        raise WorkerExited('Worker exited during startup')
                    raise StartupTimeout('Worker health deadline expired')
                self._verify_listener(port, process.pid)
                if backend == 'rtx-27b' and context == 131072:
                    _lower_gpu_priority(process)
                probe = {'prompt': 'health', 'n_predict': 0}
                if self._http(endpoint, '/completion', probe, authenticated=False) not in (401,403):
                    raise RuntimeError('Native runner accepted an unauthenticated request')
                if self._http(endpoint, '/completion', probe, timeout=15) != 200:
                    raise RuntimeError('Native runner rejected authenticated health probe')
                if backend in ('rtx-rp', 'rtx-4b-rp'):
                    check()
            identity = {'pid':process.pid, 'created_utc':created, 'executable':str(self.executable),
                        'sha256':self.sha256, 'model':model, 'device':device}
            self._live = (process, endpoint, identity, log, kv, args[args.index('--model')+1],
                          load_mode, microbatch, strict_weights, warmup, mtp, int(args[args.index('--cache-ram')+1]))
            incident.log('worker_ready', pid=process.pid, **self.worker)
            return endpoint, identity, log
        except BaseException as error:
            incident.fail(error)
            error.incident = incident
            self.stop(incident)
            raise

    def placement(self):
        if self._live is None:
            raise RuntimeError('Native runner has no owned process')
        process, endpoint, identity, log, kv, weights, load_mode, microbatch, strict_weights, warmup, mtp, cache_mib = self._live
        if process.poll() is not None or _process_creation(process) != identity['created_utc']:
            raise RuntimeError('Native runner process identity changed')
        self._verify_listener(endpoint.port, process.pid)
        if self._http(endpoint, '/health') != 200:
            raise RuntimeError('Native runner failed its health check')
        script = (f"$x=@(Get-CimInstance Win32_PerfFormattedData_GPUPerformanceCounters_GPUProcessMemory"
                  f" -Filter \"Name LIKE 'pid_{process.pid}_%'\" | Select-Object Name,DedicatedUsage,SharedUsage,TotalCommitted);"
                  " ConvertTo-Json -InputObject $x -Compress")
        rows = json.loads(subprocess.run(
            [r'C:\Program Files\PowerShell\7\pwsh.exe', '-NoProfile', '-NonInteractive', '-Command', script],
            check=True, capture_output=True, text=True, timeout=12).stdout)
        # WQL LIKE treats underscores as wildcards. Match the full PID field before using the rows.
        rows = [row for row in rows if row['Name'].casefold().startswith(f'pid_{process.pid}_')]
        text = log.read_text(encoding='utf-8', errors='replace')
        if warmup is not None:
            verify_screening_profile(text, load_mode, warmup, mtp)
        if load_mode == 'dio' and not re.search(
                rf"\bfile '{re.escape(weights)}' opened with unbuffered I/O", text, re.I):
            raise RuntimeError('Requested direct I/O was not corroborated for the approved weight file')
        nvidia_pid = None
        luid = None
        if identity['device'] == 'CUDA0':
            smi = Path(os.environ['SystemRoot']) / 'System32' / 'nvidia-smi.exe'
            result = subprocess.run([str(smi), '--query-compute-apps=pid', '--format=csv,noheader,nounits'],
                                    capture_output=True,text=True,check=True,timeout=8)
            nvidia_pid = str(process.pid) in {line.strip() for line in result.stdout.splitlines()}
            luid = _rtx_luid()
        log.with_suffix('.gpu.json').write_text(json.dumps(
            {'pid':process.pid,'device':identity['device'],'windows_gpu_process_memory':rows,
             'nvidia_compute_pid_confirmed':nvidia_pid,'cuda_adapter_luid':luid},
            indent=2),encoding='utf-8')
        _verify_placement(identity['device'], text, rows, nvidia_pid, luid,
                          no_host=load_mode == 'dio', strict_weights=strict_weights,
                          production_mtp=mtp and strict_weights, text_only=identity['model'] == MODEL_RP,
                          cpu_projector=self.worker['backend'] == 'rtx-4b-small')
        if not re.search(rf'\bn_ctx_slot\s*=\s*{endpoint.context}\b', text):
            raise RuntimeError('Native runner context differs from the approved profile')
        if not re.search(rf'\bn_ubatch\s*=\s*{microbatch}\b', text):
            raise RuntimeError('Native runner microbatch differs from the approved profile')
        if not re.search(rf'\bK \({kv}\):[^\n]+\bV \({kv}\):', text):
            raise RuntimeError('Native runner KV precision differs from the approved profile')
        if not re.search(rf'prompt cache is enabled, size limit: {cache_mib} MiB\b', text):
            raise RuntimeError('Native runner prompt cache differs from the approved profile')
        self._dedicated_vram = sum(int(row['DedicatedUsage']) for row in rows)
        return dict(identity, ready=True)

    def resident_vram(self, committed_identity):
        live = self._live
        if live is None:
            return None
        process, _, identity, *_ = live
        if process.poll() is not None or dict(identity, ready=True) != committed_identity:
            return None
        allocated = self._dedicated_vram
        return allocated if self._live is live else None

    def exited(self, committed_identity):
        live = self._live
        if live is None:
            return False
        process, _, identity, *_ = live
        return dict(identity, ready=True) == committed_identity and process.poll() is not None

    def stop(self, incident=None):
        if self.job is not None:
            incident = incident or current.get() or Incident('controller shutdown')
            process = self.job.proc
            exited = process is not None and process.poll() is not None
            self.job.close()
            if process is not None:
                reason = 'unexpected_exit' if exited else 'controller_stop'
                if exited and (not incident.failure or incident.failure['reason'] == 'connection_lost'):
                    incident.fail(WorkerExited(), ('unexpected_exit',
                                  f'Worker exited with code {process.returncode}. Cause not reported.'))
                incident.log('worker_stopped', pid=process.pid, exit_code=process.returncode,
                             reason=reason, worker_log=self.key_file.with_suffix('.log').name,
                             stderr=stderr_tail(self.key_file.with_suffix('.log')), **self.worker)
            self.job = None
            self._live = None
            self._dedicated_vram = None
        if self.key_file is not None:
            self.key_file.unlink(missing_ok=True)
            self.key_file = None


def _verify_placement(device, text, rows, nvidia_pid=None, luid=None, *,
                      no_host=False, strict_weights=False, production_mtp=False, text_only=False, cpu_projector=False):
    layers = re.findall(r'offloaded\s+(\d+)/(\d+)\s+layers to GPU', text)
    if not layers or any(loaded == '0' or loaded != total for loaded,total in layers):
        raise RuntimeError('Full native GPU layer placement is unverified')
    for resource in ('model', 'KV'):
        if not re.search(rf'\b{re.escape(device)}\s+{resource} buffer size\b', text):
            raise RuntimeError('Native GPU model or KV placement is unverified')
    projector_device = 'CPU' if production_mtp or cpu_projector else device
    if text_only:
        if (device != 'CUDA0' or not strict_weights or not no_host
                or re.search(r'mtmd_subcontext: using ', text)):
            raise RuntimeError('Unexpected GPU or projector configuration for text-only RP')
        target = text.partition('loading draft model')[0]
        if not re.search(r'\bK \(q8_0\):[^\n]+\bV \(q8_0\):', target):
            raise RuntimeError('Roleplay target cache is unverified')
    elif not re.search(rf'mtmd_subcontext: using {re.escape(projector_device)} backend\b', text):
        raise RuntimeError('Native projector placement is unverified')
    if not rows:
        raise RuntimeError('Windows GPU process memory telemetry unavailable')
    dedicated = sum(int(row['DedicatedUsage']) for row in rows)
    shared = sum(int(row['SharedUsage']) for row in rows)
    if is_vulkan_device(device):
        if strict_weights:
            raise RuntimeError('Strict weight placement requires an approved CUDA device')
        if shared <= 0 or dedicated > 64 * 1024**2:
            raise RuntimeError('Windows GPU counters do not corroborate Intel iGPU placement')
        return
    if device != 'CUDA0':
        raise RuntimeError('Unapproved device in native placement proof')
    assigned = [row for row in rows if luid and row.get('Name','').casefold().endswith('_'+luid)]
    if (nvidia_pid is not True or len(assigned)!=1 or int(assigned[0]['DedicatedUsage'])!=dedicated
            or dedicated<=0):
        raise RuntimeError('Independent RTX process identity or dedicated allocation is unverified')
    cuda, host = [], []
    labels = set()
    draft_compute = {}
    draft = ''
    if production_mtp and text_only:
        # Gemma's separate assistant shares the target KV instead of allocating a second cache.
        startup, ready, _ = text.partition('server_run_i: model loaded')
        text, creation, draft = startup.partition('loading draft model')
        if not (ready and creation and 'gemma4-assistant.attention.shared_kv_layers' in draft
                and re.search(r'\bn_ctx\s*=\s*' + str(RP_POLICY['context']) + r'\b', draft)
                and re.search(r'\bCUDA0\s+model buffer size\b', draft)
                and len(re.findall(r'sharing with layer \d+', draft)) >= 4):
            raise RuntimeError('Gemma assistant placement or shared KV is unverified')
    elif production_mtp:
        startup, ready, _ = text.partition('server_run_i: model loaded')
        text, creation, draft = startup.partition('creating MTP draft context against the target model')
        draft_context = 131072
        draft_kv = 'f16'
        if not (ready and creation
                and re.search(rf'\bK \({draft_kv}\):[^\n]+\bV \({draft_kv}\):', draft)
                and re.search(rf'\bn_ctx\s*=\s*{draft_context}\b', draft)
                and re.search(r'\bCUDA0\s+h_nextn buffer size\b', draft)):
            raise RuntimeError('Native MTP draft allocation is unverified')
    startup_lines = [(False, line) for line in text.splitlines()]
    startup_lines.extend((True, line) for line in draft.splitlines())
    for draft_line, line in startup_lines:
        if not re.search(r'\b(?:CUDA\d+|CPU(?:_Mapped)?|CUDA_Host)\s+\w+ buffer size',line):
            continue
        allocation = re.search(r'\b(CUDA0|CPU(?:_Mapped)?|CUDA_Host)\s+'
                               r'(model|KV|RS|rotation|compute|output|h_nextn) buffer size\s*=\s*([0-9.]+) MiB\s*$',line)
        if not allocation:
            raise RuntimeError('Native runner reported an unrecognized buffer allocation')
        owner,kind,size = allocation.groups()
        if owner != 'CUDA0' and kind in ('KV','RS','rotation'):
            raise RuntimeError('Native attention or recurrent state appears on the host')
        if strict_weights and owner != 'CUDA0' and kind == 'model':
            raise RuntimeError('Strict CUDA model weights appear on the host')
        if kind == 'h_nextn' and (not production_mtp or owner != 'CUDA0'):
            raise RuntimeError('Unexpected MTP next-token buffer placement')
        labels.add((owner,kind))
        if draft_line and kind == 'compute' and 'sched_reserve:' in line:
            # The draft scheduler can replace its startup allocation before serving.
            draft_compute[owner] = max(draft_compute.get(owner, 0), float(size))
        else:
            (cuda if owner == 'CUDA0' else host).append(float(size))
    for owner, size in draft_compute.items():
        (cuda if owner == 'CUDA0' else host).append(size)
    needed = {('CUDA0',kind) for kind in ('model','KV','compute')}
    needed.add(('CUDA_Host','output'))
    if not text_only:
        needed.update({('CUDA0','RS'),('CUDA_Host','compute'),('CPU','compute')})
    if no_host and not strict_weights and (('CPU','model') not in labels or ('CUDA_Host','model') in labels):
        raise RuntimeError('27B model pages still use a pinned CUDA host buffer or lack CPU buffer evidence')
    if not needed <= labels or (not strict_weights and not {('CPU','model'),('CPU_Mapped','model')} & labels):
        raise RuntimeError('Native runner buffer accounting is incomplete')
    projector = re.findall(r'\bload_hparams:\s+model size:\s*([0-9.]+) MiB',text + draft)
    if len(projector) != (0 if text_only else 1):
        raise RuntimeError('Native projector allocation size is unverified')
    if not text_only and projector_device == 'CUDA0':
        cuda.append(float(projector[0]))
    mib = 1024**2
    # The runner prints buffer sizes rounded to 0.01 MiB.
    required = sum(cuda) - .005*len(cuda)
    explained = sum(host) + .005*len(host)
    # The strict direct-I/O benchmark independently verifies that weights and state live on CUDA.
    shared_overhead = (RP_SHARED_OVERHEAD_MIB if text_only else 64) if strict_weights and no_host else 0
    if dedicated/mib < required or shared/mib > explained + shared_overhead:
        raise RuntimeError('Windows GPU counters do not corroborate logged RTX and host allocations '
                           f'(dedicated={dedicated/mib:.1f}/{required:.1f} MiB, '
                           f'shared={shared/mib:.1f}/{explained:.1f} MiB, allowance={shared_overhead} MiB)')
    if shared/mib > explained:
        warnings.warn(f'{shared/mib - explained:.1f} MiB of unexplained shared GPU memory '
                      f'(allowed overhead {shared_overhead} MiB)', RuntimeWarning)
