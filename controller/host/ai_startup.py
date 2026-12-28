"""Summary: Bounded Windows boot grace for Kuma and readiness-gated WhisperSubs generation.
Description: Wait for local media services during the boot grace period before requesting subtitle generation.
Name: ai_startup.py
Component: AWAC
Maintainer: HomeLab
Execution: Application
Trigger: AWAC boot sequence
Parameters: No arguments
Dependencies: PowerShell 7, Docker, Jellyfin, WhisperSubs and AWAC maintenance gate
Permissions: Authorized controller account
Inputs: Windows uptime and local health responses
Outputs: Readiness observations and generation request
Logging: boot.log beside the script
ExitCodes: 0 when complete. Readiness timeout raises an error.
SideEffects: Can trigger service recovery and subtitle generation
Recovery: Read boot.log and verify service readiness. Daily generation remains enabled.
Example: Use the AWAC boot sequence
"""

import ctypes
import http.client
import json
import os
import sqlite3
import subprocess
import sys
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path

root = Path(os.environ.get("AWAC_CONTROLLER_ROOT", r"C:\Program Files\HomeLab\AWAC\Controller"))
state = root / "state"
sys.path[:0] = [str(root), str(state / "whispersubs-monitor-v15")]
import KumaSync as kuma
from maintenance_exclusion import MutationGate
from monitoring_production import read_protected
from win_pipe import client

MONITORS = {3: "Ollama | API Availability", 86: "Ollama | Inference Readiness"}


# A single authenticated connection avoids exhausting Kuma's per-minute login budget.
WINDOW_RPC = """
const {io} = require('/app/node_modules/socket.io-client');
const {auth, id, record, monitor, close} = JSON.parse(require('fs').readFileSync(0, 'utf8'));
const s = io('http://127.0.0.1:4301', {reconnection:false, timeout:5000});
const call = (name, ...args) => new Promise((ok, no) =>
    s.timeout(8000).emit(name, ...args, (e, r) => !e && r?.ok === true ? ok(r) : no(Error(name))));
async function verify(mid) {
    const m = (await call('getMaintenance', mid)).maintenance;
    const targets = (await call('getMonitorMaintenance', mid)).monitors;
    const pages = (await call('getMaintenanceStatusPage', mid)).statusPages;
    if (m.title !== record.title || m.strategy !== 'single' || targets.length !== 1 ||
        targets[0].id !== monitor || pages.length) throw Error('scope');
    return m;
}
(async () => {
    if (auth.username) await call('login',auth);
    else await call('loginByToken',auth.token);
    let mid = id;
    if (mid) {
        await verify(mid);
        if (close) await call('pauseMaintenance',mid);
        else await call('editMaintenance',{...record,id:mid});
    } else {
        if (close) throw Error('missing');
        mid = (await call('addMaintenance',record)).maintenanceID;
        await call('addMonitorMaintenance',mid,[{id:monitor}]);
    }
    const result = await verify(mid);
    if (Boolean(result.active) !== !close || (!close &&
        JSON.stringify(result.dateRange) !== JSON.stringify(record.dateRange))) throw Error('readback');
    process.stdout.write(String(mid));
})().catch(() => process.exitCode=1).finally(() => s.disconnect());
"""


def window(monitor, end, close=False):
    name = MONITORS[monitor]
    title = "Windows startup - " + name
    with MutationGate(state).locked():
        if kuma.sql(f"SELECT name FROM monitor WHERE id={monitor}") != [{"name": name}]:
            raise RuntimeError("Monitor inventory changed")
        rows = kuma.sql(f"SELECT id FROM maintenance WHERE title='{title}'")
        if len(rows) > 1:
            raise RuntimeError("Duplicate startup windows")
        start = datetime.now(UTC) - timedelta(seconds=1)
        record = {
            "title": title,
            "strategy": "single",
            "active": True,
            "timezoneOption": "UTC",
            "description": "Automatic boot grace, expires ten minutes after Windows starts",
            "dateRange": [t.strftime("%Y-%m-%d %H:%M:%S") for t in (start, end)],
            "timeRange": [],
        }
        data = {
            "auth": read_protected(state / "credentials.dpapi")["kuma"],
            "id": rows[0]["id"] if rows else None,
            "monitor": monitor,
            "record": record,
            "close": close,
        }
        mid = kuma.run(
            kuma.D + ["exec", "-i", "local-uptime-kuma", "node", "-e", WINDOW_RPC],
            input=json.dumps(data),
        )
        print(
            "Kuma window",
            int(mid),
            monitor,
            "closed" if close else record["dateRange"],
            flush=True,
        )


def request(port, path, method="GET", headers=None):
    conn = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
    try:
        conn.request(method, path, headers=headers or {})
        response = conn.getresponse()
        if response.status not in (200, 204):
            raise RuntimeError("HTTP " + str(response.status))
        body = response.read()
        return json.loads(body) if body else None
    finally:
        conn.close()


def ready():
    status = client("AWAC-Production", {"action": "status"}, timeout=3)
    return (
        status.get("ok")
        and status["result"]
        == {"mode": "normal", "target": None, "ready": True, "fault": False}
        and bool(request(11434, "/api/ps")["models"])
    )


def generate(check_only=False):
    # Verify the listener before using the local Jellyfin integration.
    kuma.run(
        [
            r"C:\Program Files\PowerShell\7\pwsh.exe",
            "-NoProfile",
            "-NonInteractive",
            "-Command",
            """
        $ErrorActionPreference='Stop'
        $svc=Get-CimInstance Win32_Service -Filter "Name='JellyfinServer'"
        $idj=(Get-NetTCPConnection -State Listen -LocalPort 8096).OwningProcess
        $proc=Get-CimInstance Win32_Process -Filter "ProcessId=$idj"
        if($proc.Name -ne 'jellyfin.exe' -or $proc.ParentProcessId -ne $svc.ProcessId -or $svc.State -ne 'Running'){exit 1}
    """,
        ]
    )
    db = sqlite3.connect("file:D:/Services/Jellyfin/Data/data/jellyfin.db?mode=ro", uri=True)
    try:
        ((key,),) = db.execute(
            "SELECT AccessToken FROM ApiKeys WHERE Name='Homelab Visualizer'"
        )
    finally:
        db.close()
    headers = {
        "Authorization": 'MediaBrowser Client="AWAC subtitle recovery", Device="Windows", DeviceId="AWACSubtitleRecovery", Version="1.0", Token="'
        + key
        + '"'
    }
    (task,) = [
        x
        for x in request(8096, "/ScheduledTasks", headers=headers)
        if x["Key"] == "WhisperSubsGenerator"
    ]
    if task["Id"] != "eb307b721c18ec59fed8756f03f35796":
        raise RuntimeError("Jellyfin task identity changed")
    if not check_only and task["State"] == "Idle":
        request(8096, "/ScheduledTasks/Running/" + task["Id"], "POST", headers)
    print("WhisperSubs", task["State"], "check_only", check_only, flush=True)


def uptime():
    tick = ctypes.windll.kernel32.GetTickCount64
    tick.restype = ctypes.c_ulonglong
    return tick() / 1000


def main():
    age = uptime()
    if age >= 900:
        return
    end = datetime.now(UTC) + timedelta(seconds=600 - age)
    windows = set()
    triggered = False
    recovered = set()
    while uptime() < 900:
        for monitor in sorted(MONITORS.keys() - recovered):
            try:
                up = (
                    "models" in request(11434, "/api/tags") if monitor == 3 else ready()
                )
            except (OSError, ValueError, RuntimeError, http.client.HTTPException):
                up = False
            try:
                if up:
                    if monitor in windows:
                        window(monitor, end, close=True)
                    recovered.add(monitor)
                elif uptime() < 590 and monitor not in windows:
                    window(monitor, end)
                    windows.add(monitor)
            except (OSError, ValueError, RuntimeError, subprocess.SubprocessError) as e:
                print("Waiting for Kuma", monitor, type(e).__name__, flush=True)
        if len(recovered) == len(MONITORS):
            if not triggered:
                subprocess.run(
                    [
                        r"C:\Windows\System32\schtasks.exe",
                        "/Run",
                        "/TN",
                        r"\HomeLab\AI\Ollama\VerifyInferenceReadiness",
                    ],
                    timeout=15,
                    check=False,
                )
                triggered = True
            try:
                if ready() and request(9010, "/health")["status"] == "ok":
                    generate()
                    return
            except (
                OSError,
                ValueError,
                RuntimeError,
                http.client.HTTPException,
                subprocess.SubprocessError,
            ) as e:
                print("Waiting for Jellyfin", type(e).__name__, flush=True)
        time.sleep(10)
    raise RuntimeError("Readiness deadline expired, daily generation retained")


if __name__ == "__main__":
    os.environ["PATH"] = (
        r"C:\Program Files\PowerShell\7;C:\Program Files\Docker\Docker\resources\bin;C:\Windows\System32;C:\Windows"
    )
    sys.stdout = sys.stderr = (Path(__file__).parent / "boot.log").open(
        "w", buffering=1
    )
    main()
