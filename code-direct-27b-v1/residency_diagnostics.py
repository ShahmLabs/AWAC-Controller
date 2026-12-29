"""Safe, correlated records for native worker and readiness events."""
from contextlib import contextmanager
from contextvars import ContextVar
from datetime import datetime, timezone
import json
import os
import re
import traceback
import uuid


current = ContextVar('residency_incident', default=None)


class LoadCancelled(RuntimeError):
    pass


class WorkerExited(RuntimeError):
    pass


class StartupTimeout(RuntimeError):
    pass


def ram_failure(error):
    text = str(error)
    if match := re.fullmatch(r'RAM below (\d+) MiB for (\d+) seconds after readiness', text):
        floor, seconds = match.groups()
        return f'Low system RAM. Available memory stayed below {floor} MiB for {seconds} seconds.'
    if match := re.fullmatch(r'Available physical RAM below (\d+) GiB', text):
        return f'Low system RAM. Less than {match[1]} GiB was available.'
    if match := re.fullmatch(r'Roleplay requires (\d+) MiB free RAM, RAM=(\d+) MiB', text):
        floor, available = match.groups()
    elif match := re.fullmatch(r'RP critical RAM headroom: (\d+) MiB \(floor (\d+) MiB\)', text):
        available, floor = match.groups()
    else:
        return None
    if int(available) < int(floor):
        return f'Low system RAM. {available} MiB available, {floor} MiB required.'


def classify(error):
    if isinstance(error, LoadCancelled):
        return 'intentional_unload', 'Model load cancelled by operator.'
    if isinstance(error, WorkerExited):
        return 'unexpected_exit', 'Worker exited unexpectedly. Cause not reported.'
    if isinstance(error, StartupTimeout):
        return 'startup_timeout', 'Worker did not become healthy before the startup deadline.'
    if isinstance(error, TimeoutError):
        return 'readiness_timeout', 'Timed out waiting for model readiness.'
    # A successful rollback wraps the original load error as its explicit cause.
    if message := ram_failure(error) or ram_failure(error.__cause__):
        return 'memory_pressure', message
    if re.fullmatch(r'NVIDIA free dedicated VRAM \d+ MiB is below the \d+ MiB reserve', str(error)):
        return 'memory_pressure', str(error)
    if isinstance(error, MemoryError):
        return 'memory_pressure', 'The worker failed a memory allocation or reserve check.'
    if str(error) == 'Native runner listener ownership mismatch':
        return 'listener_mismatch', 'Native runner listener ownership mismatch.'
    if str(error) == 'Native runner failed its health check':
        return 'health_check', 'Native worker failed its health check.'
    if str(error) == 'Native context changed during loading':
        return 'context_changed', 'The context changed while the model was loading.'
    if isinstance(error, ConnectionError):
        return 'connection_lost', 'Worker connection failed. No exit cause confirmed.'
    return 'unknown', 'Model readiness failed. No verified cause. Check the controller log.'


def exception_chain(error):
    # Never serialize exception arguments, request locals, subprocess commands or notes.
    chain = []
    seen = set()
    while error is not None and id(error) not in seen:
        seen.add(id(error))
        frames = traceback.extract_tb(error.__traceback__)
        chain.append(dict(type=type(error).__name__, errno=getattr(error, 'errno', None),
                          reason=classify(error)[1],
                          traceback=[f'{f.filename}:{f.lineno} in {f.name}' for f in frames]))
        error = error.__cause__ or error.__context__
    return chain


def stderr_tail(path):
    # Worker output mixes stderr with stdout. Keep only recognized diagnostic fragments.
    try:
        with path.open('rb') as stream:
            stream.seek(max(0, os.fstat(stream.fileno()).st_size - 16384))
            text = stream.read(16384).decode('utf-8', 'replace')
    except OSError:
        return 'Worker output unavailable'
    markers = re.findall(
        r'CUDA error: (?:out of memory|illegal memory access|unknown error)|cudaErrorMemoryAllocation|cudaErrorIllegalAddress'
        r'|VK_ERROR_[A-Z_]{1,64}|out of memory|failed to allocate(?: [0-9.]+ (?:MiB|bytes))?'
        r'|GGML_ASSERT|access violation|segmentation fault|exception code 0x[0-9a-f]{8}'
        r'|warming up the model|n_ctx_slot\s*=\s*\d+|model loaded|all slots are idle',
        text, re.I)
    return '; '.join(markers[-10:])[:768] or 'No recognized diagnostics in final 16 KiB'


class Incident:
    def __init__(self, source, model=None, context=None):
        self.id = uuid.uuid4().hex
        self.source = source
        self.model = model
        self.context = context
        self.stage = 'admission'
        self.failure = None
        self.cancelled = False

    def check_cancel(self):
        if self.cancelled:
            raise LoadCancelled('Model load cancelled by operator')

    def log(self, event, error=None, **fields):
        record = dict(time=datetime.now(timezone.utc).isoformat(), correlation_id=self.id,
                      event=event, source=self.source, model=self.model, context=self.context,
                      stage=self.stage)
        record.update(fields)
        if error is not None:
            record['exceptions'] = exception_chain(error)
        try:
            print('AWAC residency ' + json.dumps(record, ensure_ascii=True), flush=True)
        except OSError:
            pass

    def fail(self, error, reason=None):
        kind, message = reason or classify(error)
        self.failure = dict(reason=kind, message=message, stage=self.stage, correlation_id=self.id)
        self.log('failure', error, reason=kind, message=message)
        return self.failure


@contextmanager
def tracking(incident):
    token = current.set(incident)
    try:
        yield incident
    finally:
        current.reset(token)
