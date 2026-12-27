"""Summary: Native listeners and runner lifecycle owned by one AWAC controller.
Description: Manage native listeners and enforce placement limits.
Name: residency_runtime.py
Component: AWAC
Maintainer: HomeLab
Execution: Application
Trigger: AWAC native controller import
Parameters: No CLI. Call through the controller runtime.
Dependencies: Python and AWAC native residency modules on Windows
Permissions: Controller service identity
Inputs: Approved endpoints, runner identities and memory signals
Outputs: Runtime health and placement decisions
Logging: Controller logs
ExitCodes: Library returns results or raises exceptions
SideEffects: Manages listeners and model processes
Recovery: Check capacity and reconcile the current runtime
Example: Import residency_runtime from the AWAC runtime
"""
from contextlib import ExitStack
from residency_diagnostics import Incident, LoadCancelled, tracking
import re
import secrets
import threading
import time
import uuid

from control_http import ControlServer
from gateway import Gateway
from native_chat import RP_POLICY, RP_REQUEST_POLICY
from native_endpoint import NativeChatEndpoints
from native_runner import RP_SHARED_OVERHEAD_MIB
from renewal import Renewal
from residency_client import ResidencyClient
from residency_control import ResidencyControl
from residency_requests import LargeLoadRolledBack, RpRolledBack, ResidencyRequests
from pocketrisu import PocketRisu
from residency_transition import (close_and_drain, crashed_backends, handoff_profile,
                                  recover_backends, stop_owned, switch_profile)


RP_PROFILES = ('rp', 'rp-intel')
RP_RAM_ADMISSION_WAIT_SECONDS = 20
RP_SAMPLE_SECONDS = 10
RP_MAX_SAMPLE_GAP = 25
RP_TELEMETRY_GRACE_SECONDS = 30
RP_POLICY_REVISION = 'RAM2048-ISOLATE1'
RP_FRONTEND_POLICY = 'ALWAYSON1'


def percent_mib(total_mib, percent):
    if type(total_mib) is not int or total_mib <= 0:
        raise ValueError('Verified physical RAM capacity required')
    return (total_mib * percent + 99) // 100


class RpMemoryPressure:
    """Release below the RAM floor or after sustained telemetry loss."""
    def __init__(self, total_mib):
        self.total_mib = total_mib
        self.reserve = percent_mib(total_mib, RP_POLICY['reserve'])
        self.critical = RP_POLICY['critical']
        self.reset()

    def reset(self):
        self.unknown_since = self.last = None

    def observe(self, ram, now):
        if self.last is not None and (now < self.last or now - self.last > RP_MAX_SAMPLE_GAP):
            self.reset()
        self.last = now
        if ram is None or type(ram) is not int or not 0 <= ram <= self.total_mib:
            if self.unknown_since is None:
                self.unknown_since = now
            if now - self.unknown_since >= RP_TELEMETRY_GRACE_SECONDS:
                return 'RP released: memory telemetry unavailable for 30 seconds'
            return None
        self.unknown_since = None
        if ram < self.critical:
            return f'RP released: critical RAM headroom ({ram} MiB < {self.critical} MiB)'
        return None


def wait_rp_ram(read_ram, total_mib, permitted,
                *, clock=time.monotonic, sleep=time.sleep):
    """Admission is not granted below the configured reserve; let marginal fluctuations settle.

    Permission and the 2 GiB floor are checked
    every sample. This waits only in the existing serialized load worker.
    """
    reserve = percent_mib(total_mib, RP_POLICY['reserve'])
    critical = RP_POLICY['critical']
    deadline = clock() + RP_RAM_ADMISSION_WAIT_SECONDS
    while True:
        if permitted() is not True:
            raise RuntimeError('RP admission no longer permitted')
        ram = read_ram()
        if type(ram) is not int or not 0 <= ram <= total_mib:
            raise RuntimeError('RP physical memory telemetry invalid')
        if ram < critical:
            raise RuntimeError(f'RP critical RAM headroom: {ram} MiB (floor {critical} MiB)')
        if ram >= reserve:
            return ram
        remaining = deadline - clock()
        if remaining <= 0:
            raise RuntimeError(f'Roleplay requires {RP_POLICY["reserve"]}% free RAM ({reserve} MiB); RAM={ram} MiB after 20s')
        sleep(min(1, remaining))


class FrontendHealth:
    """Read-only, bounded observation. Docker owns the service lifecycle.

    Never run Docker commands from AWAC's transition or renewal threads.
    A missing frontend must not affect inference admission or recovery.
    """
    def __init__(self, probe=None, interval=15):
        self.probe = PocketRisu._http_ready if probe is None else probe
        self.interval = interval
        self._sample = (None, None)
        self._stop = threading.Event()
        self.thread = None

    def sample(self):
        try:
            value = self.probe() is True
        except Exception:
            value = False
        self._sample = (value, time.monotonic())
        return value

    @property
    def online(self):
        value, observed = self._sample
        return value if observed is not None and time.monotonic() - observed <= 45 else None

    def start(self):
        if self.thread is not None:
            raise RuntimeError('Frontend observer already started')
        def observe():
            while not self._stop.is_set():
                self.sample()
                self._stop.wait(self.interval)
        self.thread = threading.Thread(target=observe, name='awac-rp-frontend-observation', daemon=True)
        self.thread.start()

    def close(self):
        self._stop.set()
        if self.thread is not None:
            self.thread.join(timeout=3)


class NativeResidencyRuntime:
    def __init__(self, journal, runners, settings, metadata, owner_sid, *,
                 data_key, listen_port, permitted, transition_scope, verify_idle,
                 verify_release, free_vram, ram_total_mib, pressure_probe=None):
        if not isinstance(data_key, str) or not re.fullmatch(r'[0-9a-f]{64}', data_key):
            raise ValueError('The native data listener requires a 256-bit relay credential')
        self.journal, self.runners, self.settings = journal, runners, settings
        self.default_large_context = settings['rtx-27b']['context']
        self.owner_sid = owner_sid
        self.permitted, self.transition_scope = permitted, transition_scope
        self.verify_idle, self.verify_release, self.free_vram = verify_idle, verify_release, free_vram
        self.pressure_probe = pressure_probe
        self.rp_pressure = RpMemoryPressure(ram_total_mib)
        self.pressure_sample_at = 0
        # Frontend lifecycle is independent of model residency and maintenance.
        # The optional HTTP observation is read-only and never participates in admission.
        self.frontend = FrontendHealth()
        self.inputs = ExitStack()
        self.requests = None
        key = secrets.token_bytes(32)
        self.control = ResidencyControl(key)
        self.endpoints = NativeChatEndpoints(
            self.control, {}, large_requested=journal.large_requested, snapshot=journal.active,
            runners=runners, metadata=metadata, large_context=settings['rtx-27b']['context'])
        with ExitStack() as cleanup:
            self.gateway = Gateway(self.control.gate, ('127.0.0.1', 1), native_chat=self.endpoints,
                                   data_key=data_key, listen_port=listen_port)
            cleanup.callback(self.gateway.server_close)
            self.commands = ControlServer(self.control)
            cleanup.callback(self.commands.server_close)
            self.renewal = Renewal(ResidencyClient(self.commands.server_address, key), self.permitted)
            for server in (self.gateway, self.commands):
                threading.Thread(target=server.serve_forever, daemon=True).start()
                cleanup.callback(server.shutdown)
            self.renewal.start()
            self.listeners = cleanup.pop_all()
        self.frontend.start()
        self.lifecycle = Incident('controller startup')

    def resume(self):
        """Restore RTX 4B after the bridge reconciles a permitted Normal mode."""
        if not self.permitted():
            return
        if self.requests is not None:
            raise RuntimeError('Native residency is already active')
        with tracking(self.lifecycle):
            try:
                switch_profile(self.journal, self.renewal, self.endpoints, self.runners, self.settings,
                               'normal', self.owner_sid, uuid.uuid4().hex, self.verify_idle, self.free_vram,
                               recovery=self.journal.read()['epoch'] > 0)
            except Exception as error:
                self.lifecycle.log('resume_failed', error)
                raise
            self.lifecycle.log('residency_restored', profile='normal')
            self.lifecycle.failure = None
        self._configure_large_context()
        self.requests = ResidencyRequests(self._handoff, self._allowed, configure_context=self._configure_large_context)
        self.endpoints.requests = self.requests

    def _allowed(self):
        return (self.requests is not None and self.permitted() and self.control.permits()
                and self.journal.active() is not None)

    def _configure_large_context(self, context=None):
        context = self.default_large_context if context is None else context
        self.settings['rtx-27b']['context'] = context
        self.journal.large_context = context
        self.runners['rtx-4b-small'].large_context = context
        self.settings['rtx-27b']['microbatch'] = 64
        self.settings['rtx-27b']['mtp'] = context == 131072
        self.endpoints.large_context = context
        return context

    def _reset_rp_health(self):
        self.rp_pressure.reset()

    def _rp_ram_admission(self):
        if not self.permitted() or self.pressure_probe is None:
            raise RuntimeError('RP admission or resource telemetry unavailable')
        probe = getattr(self, 'rp_ram_probe', None)
        wait_rp_ram(probe if probe is not None else lambda: self.pressure_probe()[0],
                    self.rp_pressure.total_mib, self.permitted)

    def _rp_budget(self):
        if not self.permitted() or self.pressure_probe is None:
            raise RuntimeError('RP admission or resource telemetry unavailable')
        if hasattr(self, 'check_rp'):
            return self.check_rp()
        self._rp_ram_admission()
        _, vram = self.pressure_probe()
        if vram < 2048:
            raise MemoryError('Less than 2 GiB free GPU memory')
        return self.free_vram()

    def _rp_switch(self, profile, progress):
        """The owner holds transition_scope. A changed 4B context requires a new process."""
        requests = self.requests
        if requests is None:
            raise RuntimeError('AWAC is pausing')
        if profile in RP_PROFILES and self.journal.active()['profile'] == 'normal':
            # The model remains independently usable even if PocketRisu is down.
            try:
                self._rp_ram_admission()
            except Exception as exc:
                raise RpRolledBack('RP admission blocked; Normal retained: ' + str(exc)[:160]) from exc

        def publish(committed):
            if committed['profile'] not in RP_PROFILES:
                return
            if self.verify_release(None, committed) is not True:
                raise RuntimeError('Unexpected process or missing GPU placement')
            self._rp_budget()

        def change(target, recovery=False):
            if target in RP_PROFILES:
                self.configure_rp(requests.draft)
            return switch_profile(
                self.journal, self.renewal, self.endpoints, self.runners, self.settings,
                target, self.owner_sid, uuid.uuid4().hex, self.verify_idle,
                self._rp_budget if target in RP_PROFILES else self.free_vram,
                drain_timeout=180, recovery=recovery, after_commit=publish,
                progress=(lambda stage: progress('rollback:' + stage)) if recovery else progress)

        def restore(error):
            progress('restore:normal')
            try:
                if not self.permitted() or self.renewal.fault:
                    raise RuntimeError('Controller must reconcile before restoring')
                change('normal', recovery=True)
                self._configure_large_context()
            except Exception as rollback:
                # Trigger R11 reconciliation. Do not accept more work on an uncertain route.
                self.renewal.fault = True
                error.add_note('Normal restoration failed: ' + type(rollback).__name__)
                raise

        targets = (profile, 'rp-intel') if profile == 'rp' else (profile,)
        for target in targets:
            try:
                result = change(target)
                if target == 'normal':
                    self._configure_large_context()
                self._reset_rp_health()
                self.pressure_sample_at = 0
                return result
            except Exception as error:
                failed_at = requests.stage
                restore(error)
                if isinstance(error, MemoryError) and target == 'rp':
                    progress('fallback:intel-4b')
                    continue
                detail = str(error)[:170] if type(error) in (RuntimeError, MemoryError) else type(error).__name__
                raise RpRolledBack('Normal restored after ' + failed_at + ' / ' + detail) from error

    def _handoff(self, profile, progress):
        with self.transition_scope():
            if not self._allowed():
                raise RuntimeError('AWAC no longer permits the residency transition')
            if profile in RP_PROFILES or self.journal.active()['profile'] in RP_PROFILES:
                return self._rp_switch(profile, progress)

            def handoff(target):
                return handoff_profile(self.journal, self.renewal, self.endpoints, self.runners,
                                       self.settings, target, self.owner_sid, uuid.uuid4().hex,
                                       self.verify_release, self.free_vram, progress=progress)

            try:
                if profile == 'large' and self.journal.active()['profile'] == 'large':
                    return recover_backends(self.journal, self.renewal, self.endpoints, self.runners,
                                            self.settings, True, self.verify_release, self.free_vram, progress)
                result = handoff(profile)
            except Exception as error:
                if profile == 'large':
                    restored = False
                    try:
                        current = self.journal.active()
                        if isinstance(error, LoadCancelled) and current and current['profile'] == 'normal':
                            self._configure_large_context()
                            restored = True
                        elif (not self.renewal.fault and current is not None
                                and (current['profile'] == 'compact' or
                                     (isinstance(error, LoadCancelled) and current['profile'] == 'large'))
                                and 'rtx-27b' not in self.endpoints.endpoints
                                and self.verify_release('rtx-27b', dict(current, placements={
                                    k:v for k,v in current['placements'].items() if k != 'rtx-27b'})) is True):
                            progress('restore:normal')
                            handoff('normal')
                            self._configure_large_context()
                            restored = True
                    except Exception as rollback:
                        error.add_note('RTX 4B restoration failed: ' + type(rollback).__name__)
                    if restored:
                        raise LargeLoadRolledBack('27B load failed; RTX 4B restored') from error
                raise
            if profile == 'normal':
                self._configure_large_context()
            return result

    def _recover(self, desired, progress):
        with self.transition_scope():
            if not self._allowed():
                raise RuntimeError('AWAC no longer permits native runner recovery')
            current = self.journal.active()
            if current['profile'] in RP_PROFILES:
                # Re-verify both placements without touching the frontend.
                return self._rp_switch(current['profile'] if desired else 'normal', progress)
            if current['profile'] in ('large', 'compact') and not desired:
                failed = crashed_backends(current, self.endpoints, self.runners, True)
                if 'rtx-4b-small' in failed:
                    progress('restore:rtx-4b')
                    result = switch_profile(self.journal, self.renewal, self.endpoints, self.runners,
                                          self.settings, 'normal', self.owner_sid, uuid.uuid4().hex,
                                          self.verify_idle, self.free_vram, recovery=True)
                else:
                    result = handoff_profile(self.journal, self.renewal, self.endpoints, self.runners,
                                       self.settings, 'normal', self.owner_sid, uuid.uuid4().hex,
                                       self.verify_release, self.free_vram, progress=progress)
                self._configure_large_context()
                return result
            return recover_backends(self.journal, self.renewal, self.endpoints, self.runners,
                                    self.settings, desired, self.verify_release, self.free_vram, progress)

    def poll(self):
        requests = self.requests
        if requests is not None:
            def needs_recovery(desired):
                current = self.journal.active()
                if current is None or current['profile'] == 'normal':
                    return False
                return not desired or crashed_backends(current, self.endpoints, self.runners, desired)

            recovering = requests.watch(needs_recovery, self._recover)
            if recovering is not None:
                return recovering
            now = time.monotonic()
            if self.pressure_probe is not None and requests.monitor_pressure() and now - self.pressure_sample_at >= RP_SAMPLE_SECONDS:
                self.pressure_sample_at = now
                current = self.journal.active()
                if current and current['profile'] in RP_PROFILES:
                    try:
                        ram, vram = self.pressure_probe()
                    except Exception:
                        reason = self.rp_pressure.observe(None, now)
                        return requests.rp_event(reason) if reason else None
                    reason = self.rp_pressure.observe(ram, now)
                    if reason:
                        return requests.rp_event(reason)
                    if vram < 2048:
                        return requests.rp_event('vram' if current['profile'] == 'rp' else
                                                 'RP released to restore 2 GiB VRAM headroom')
                    return None
                ram, vram, commit = self.pressure_probe(include_commit=True)
                large_alive = (current is not None and current['profile'] == 'large'
                               and self.journal.large_requested()
                               and not crashed_backends(current, self.endpoints, self.runners, True))
                backend = 'rtx-27b' if large_alive else 'rtx-4b'
                proof = current['placements'].get(backend) if current is not None else None
                resident_vram = self.runners[backend].resident_vram(proof) if proof is not None else None
                return requests.observe_pressure(ram, vram, commit=commit, large_alive=large_alive, now=now,
                                                 large_busy=large_alive and self.endpoints.large_busy(now),
                                                 resident_vram=resident_vram, reserve=self.journal.vram_reserve_mib)

    def rp_policy(self, request):
        from initial_activation import atomic_json
        from native_chat import validate_rp_policy
        requests = self.requests
        if requests is None:
            raise RuntimeError('Controller not ready')
        with requests.lock:
            total = self.rp_pressure.total_mib
            idle = (not requests.closed and not requests.pressure_held and not requests.desired
                    and requests.target == 'normal' and requests.state == 'unloaded'
                    and (requests.future is None or requests.future.done())
                    and self._allowed() and self.journal.active()['profile'] == 'normal')
            if request['action'] == 'rp-policy-read':
                if set(request) != {'action'}:
                    raise ValueError('Invalid read')
                return dict(values=RP_POLICY.copy(), total=total, editable=idle)
            if not idle or set(request) != {'action', 'before', 'after'}:
                raise RuntimeError('Unload the model before editing RP limits')
            validate_rp_policy(request['before'], total)
            validate_rp_policy(request['after'], total)
            if request['before'] != RP_POLICY:
                raise RuntimeError('RP policy changed')
            atomic_json(self.journal.path.with_name('rp-policy.json'), request['after'])
            RP_POLICY.update(request['after'])
            self.rp_pressure = RpMemoryPressure(total)
            self.configure_rp()
            return dict(values=RP_POLICY.copy())

    def command(self, action, operator=None):
        requests = self.requests
        if requests is None:
            raise RuntimeError('Native residency is unavailable in the current AWAC mode')
        if not isinstance(operator, str) or not re.fullmatch(r'S-1-[0-9-]{1,160}', operator):
            operator = 'unidentified'
        with tracking(Incident(f'operator {operator}: {action}')):
            return requests.command(action)

    def status(self):
        requests = self.requests
        current = self.journal.active() if requests is not None else None
        result = (requests.status() if requests is not None else
                  {'state': 'unloaded', 'desired': False, 'can_change': False})
        result.update(context_selection=True, quick_context=True, compact_4b=True, rp_revision='RP1',
                      rp_policy_revision=RP_POLICY_REVISION,
                      rp_ram_percent=RP_POLICY['reserve'],
                      rp_ram_total_mib=self.rp_pressure.total_mib,
                      rp_ram_reserve_mib=self.rp_pressure.reserve,
                      rp_ram_critical_mib=self.rp_pressure.critical,
                      rp_ram_grace_seconds=0,
                      rp_shared_overhead_mib=RP_SHARED_OVERHEAD_MIB,
                      rp_frontend_cleanup_pending=False,
                      rp_frontend_policy=RP_FRONTEND_POLICY,
                      rp_request_policy=RP_REQUEST_POLICY,
                      rp_request_context=RP_POLICY['context'],
                      rp_max_output_tokens=RP_POLICY['output'],
                      pocketrisu_online=self.frontend.online)
        if requests is None and self.lifecycle.failure:
            result['blocker'] = f"{self.lifecycle.failure['message']} [{self.lifecycle.id}]"
        if requests is not None:
            # Keep the original RP-scoped field for older clients. Updated
            # clients use the independent observation for their display only.
            result.update(profile=current['profile'] if current else 'normal',
                          pocketrisu=bool(self.frontend.online is True and current and current['profile'] in RP_PROFILES))
        return result

    def pause(self, timeout, reason='controller pause'):
        """Disable watcher and requests before draining and releasing owned jobs."""
        requests, self.requests = self.requests, None
        self.endpoints.requests = None
        if requests is not None:
            requests.close()
        close_and_drain(self.renewal, timeout)
        try:
            self.lifecycle = Incident(reason)
            self.lifecycle.stage = 'drain'
            with tracking(self.lifecycle):
                stop_owned(self.runners.values())
        finally:
            with self.control.gate.cv:
                self.endpoints.endpoints = {}
                self._reset_rp_health()

    def close(self):
        self.frontend.close()
        try:
            self.pause(45)
        finally:
            try:
                self.renewal.shutdown()
            finally:
                try:
                    self.listeners.close()
                finally:
                    self.inputs.close()
