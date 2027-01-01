#Requires -Version 7.5
$ErrorActionPreference='Stop'
if ([Security.Principal.WindowsIdentity]::GetCurrent().User.Value -ne 'S-1-5-18') { throw 'SYSTEM required' }
$root='C:\Program Files\HomeLab\AWAC\Controller'
if ($PSScriptRoot -ine $root) { throw 'Protected runtime path required' }
$state=Join-Path $root 'state'
if (-not (Test-Path -LiteralPath (Join-Path $state 'activation.json') -PathType Leaf)) { throw 'Runtime is not activated' }
$env:PATH='C:\Program Files\PowerShell\7;C:\Program Files\Docker\Docker\resources\bin;C:\Windows\System32;C:\Windows'
$env:DOCKER_CONFIG=Join-Path $state 'docker'
$env:DOCKER_CONTEXT='desktop-linux'
Remove-Item Env:DOCKER_HOST,Env:PYTHONPATH,Env:PYTHONHOME -ErrorAction SilentlyContinue
$python='C:\Program Files\HomeLab\Workers\AWAC.Controller.exe'
if ((Get-FileHash -LiteralPath 'C:\Program Files\HomeLab\Workers\AWAC.Controller.exe').Hash -cne 'B76200913FBC2EBB0CF6E6F66444A7414CBF1E5F610E7F0371F0D5AC847EDFDF') { throw 'AWAC Controller host integrity mismatch' }
# Store diagnostics only beneath the existing protected state directory.
$log = Join-Path $state ('controller-run-' + [guid]::NewGuid().ToString('N') + '.log')
$pulseName='r11-progress-'+[guid]::NewGuid().ToString('N')+'.pulse'
$pulse=Join-Path $state $pulseName
$superlog=Join-Path $state ('supervisor-r11-'+[guid]::NewGuid().ToString('N')+'.log')
$env:AWAC_R11_PROGRESS=$pulseName
$env:AWAC_R11_RUN_LOG=$log
$code = @'
import sys, traceback, datetime, os
# The original native child remains the controller. Its parent observes it.
# Exclusive creation: never follow or overwrite an existing diagnostic file.
log=open(os.environ['AWAC_R11_RUN_LOG'],'x',encoding='utf-8',buffering=1)
sys.stdout=log;sys.stderr=log
sys.path.insert(0,r'C:\Program Files\HomeLab\AWAC\Controller')
print('Controller entry UTC '+datetime.datetime.now(datetime.timezone.utc).isoformat(),flush=True)
try:
    import hashlib, types
    from pathlib import Path
    root=Path(r'C:\Program Files\HomeLab\AWAC\Controller')
    def load_overlay(name,base_hash,overlay_name,overlay_hash):
        base=root/(name+'.py'); overlay=root/'state'/overlay_name
        if hashlib.sha256(base.read_bytes()).hexdigest().upper()!=base_hash:
            raise RuntimeError('Original runtime fingerprint changed: '+name)
        raw=overlay.read_bytes()
        if hashlib.sha256(raw).hexdigest().upper()!=overlay_hash:
            raise RuntimeError('Resilience overlay fingerprint changed: '+name)
        if name in sys.modules:raise RuntimeError('Runtime already imported: '+name)
        module=types.ModuleType(name);module.__file__=str(overlay)
        sys.modules[name]=module
        exec(compile(raw,str(overlay),'exec'),module.__dict__)
    load_overlay('coordination','E73F9A7F89C2D75B012AD74FBED93FD11A06DE3FEF5FD5336C31337D2A54AA02',r'C:\Program Files\HomeLab\Maintenance\Coordinator\HlvWorkloads.py','FA328FAED4B45CAA28CEC42B7E11E81D3CC6F4FA13C1176CEA556C52BFB61EF1')
    load_overlay('workload_production','BCF6DDF71C70B58B42F1AB2BE808A18E8EDCC8C0E7248870F28FF6D45C0453A5','workload_production_hlv.py','B826FF786E4A9B0E7AB48EBD850645C713C1825D8B8AA9045EDE4BD185B81693')
    load_overlay('monitoring_production','094B54D6B28FBDA99AC41CA37968D2202A19B88C3C248D5A9A6C939F0CADB80F','monitoring_ollama.py','A104A016F78CB84964F632CF9E3731387DD728A6D4B46D74A28BDA6F0ADECE34')
    load_overlay('boot_gate','9D522B0D17C1B59871D392A0124C92CC24FC18C9D181FEA13078C58739935A2C','boot_gate_shared_collector.py','D48BF74BBCC2532D69496F4CBFE4572FA3704B2E9B049C373968EFDD680B95E0')
    helper=root/'state'/'runtime_recovery_r9.py'
    raw=helper.read_bytes()
    if hashlib.sha256(raw).hexdigest().upper()!='80AA488A2831639350F726732951776501729616EE8C94526D54A74474A09074':raise RuntimeError('R9 recovery helper drift')
    if 'runtime_recovery_r9' in sys.modules:raise RuntimeError('Recovery helper already imported')
    module=types.ModuleType('runtime_recovery_r9');module.__file__=str(helper)
    sys.modules['runtime_recovery_r9']=module
    exec(compile(raw,str(helper),'exec'),module.__dict__)
    for name,digest in {'ai_availability_r11': '9E5332CEBABFCB71944F2E7BFCFF0B716C59706476439245BE463AEA0DAD5AB1', 'stall_recovery_r11': '1F974591C18E600F56C058D90B60E03710BDF61DD6382A7A0DDCDE47B4B1381F', 'residency_loader_r114': '2060A671BAB5C44481942AE2DB5E1C62F8FF0E3F6473D7F5E7D55BE63B472868'}.items():
        helper=root/'state'/(name+'.py'); raw=helper.read_bytes()
        if hashlib.sha256(raw).hexdigest().upper()!=digest or name in sys.modules:raise RuntimeError('R11 helper drift: '+name)
        module=types.ModuleType(name);module.__file__=str(helper);sys.modules[name]=module
        exec(compile(raw,str(helper),'exec'),module.__dict__)
    native_approval = '5A2B0044247C86B9E90BDE26C014700E02AB45B7879A9C7FDA93807393294166'
    if len(native_approval) != 64 or any(c not in '0123456789ABCDEF' for c in native_approval):
        raise RuntimeError('The protected native approval has not been pinned')
    for name,digest in {'admission': '8D672EF6D3BDD538F0C6C0DD4AE7332958742D2EB320CBC79E01414A94E10D5E', 'gateway_control': '1C585ED8513FD052778C4073C1432E2B3A4277A1C1D5E2AA0E498FFFAE6A5DEB', 'control_http': '8564734FC210E791F1545ACC86799F52B55F4381E4C945AB0447328A94ECD6D6', 'initial_activation': 'E847E54AA16E3D9968439681F538B0A6A75506E7A5F9B04BA7100A2F48A01652', 'renewal': '639AB5106E07478B57E517F7FD090DBC0DA2E21497338C1487FD7F4A7D2FC354', 'win_pipe': '1A25C832A67CDE85A3BDB695281FB437BEFFA108569C9FEC7978F18DE94630E7'}.items():
        if hashlib.sha256((root/(name+'.py')).read_bytes()).hexdigest().upper()!=digest:
            raise RuntimeError('Native runtime dependency fingerprint changed: '+name)
    native_pins={'residency_diagnostics': 'AB420776B30F8A7A4A9FC03273E144DE46216D1D17F64348C1DE5AB041F5BD26', 'storage_acceptance': '41846A72E8D0714ACB4E96C7F091808638E6C8E8E7E89D07021DE4938A87A5C9', 'native_chat': '7378AB8B5D7568C0188FBD1E5CAAF05FDF47085839D3F72817DA3BF8B313BA00', 'residency_control': '0C31364A40EC1855CBF90C8CB833E7AA4B99567882665392773ED2F38A1C8BD7', 'native_endpoint': '84B2D47D1DF8BC18387C35B19DAE8D31C9C86CB87E0E7825BF17F0CD0336D13B', 'native_job': '0D8C9BE8849CFDDDEE492F5E634FD48A6EE2D64DD83491E7F3E28E8B859C1A64', 'runner_profile': 'EA3E541195BE8EAEABB886BFD421D137EE387F93EC4E037EE5C40A7F7CB9FFA0', 'native_runner': '978187BC533E8ECA0F769FEC225EE1378CE67B1754C865CB412052C2B08BC7AA', 'residency_inputs': 'AB39ACFD9918E725AC7347249958FBBE80368582DC81F90287A385292BDFF8C6', 'residency_journal': '8B12F0C591B53754F83F3AD5AE55C3926ADB612A00DFDDDC1446E3D82FC3B50B', 'residency_transition': '5D7E7E0105B027BAB6B6E3351D91FC74BDF99FFDF38E387CD9CDC6A43B9AC692', 'residency_client': 'F4A64ADC51D1D73E2902D98E011947FBA637B820E941B69525D5BE9EFB4310F7', 'residency_requests': 'CF8F62C71F6E8E4FFCD19FD459F2AA966EB78AB6B4F1340187A0290F35EDC80B', 'gateway': '127FF3E0780DCB5B0D08B311684E62FB9F1D61B7E02E43CD5D6E385960D58687', 'pocketrisu': 'CFE43F09DE66FA81D96DB8D9D0F80954CD0C4FCA3BA9A0AF12B39C386CF02950', 'residency_runtime': '781FDAC422EE8903FC32174905150AD73C7C0E2F36B09F4F73D6BE2E65ED03C1', 'production_native_factory': '596BB0690E4D25CA2FC7A35A56AF651955278B9A09062A9B8DD1AEB72491375B', 'relay_projection_image': '609B227F61A542849F685E4661DE572BF0ADB7EC3BF41C3EBEDC92279E4BE860', 'native_27b_benchmark': '1829BC3A0C74A90B66F45A40AB081377452C5627416EC16180592A15C5CFFEA1', 'benchmark_requests': '1E1C85E75C942A307960A53221CE8EC8D77FADB2318196F9C6255C04A66ED37B', 'benchmark_worker': 'E0E9BB0FA16CC73B469AE95AA53E1585DA8C1176C9C6FE5E33216291A7AC7C67'}
    for name,digest in native_pins.items():
        path=root/'state'/'native-residency'/'code-direct-27b-v1'/(name+'.py'); raw=path.read_bytes()
        if hashlib.sha256(raw).hexdigest().upper()!=digest or name in sys.modules:
            raise RuntimeError('Native runtime module fingerprint changed: '+name)
        module=types.ModuleType(name);module.__file__=str(path);sys.modules[name]=module
        exec(compile(raw,str(path),'exec'),module.__dict__)
    load_overlay('production_host','B9475EC184D288573ADCF0FE5E8A4C866AEF21492D312954BE7367C79B730036','production_host_hlv.py','07711664E7414AF3BB7F60CFAF75011E87D73944669CC5E9B1ABCEBED9DC28B7')
    sys.modules['production_host'].STAGED_HASHES={'monitoring_ollama.py': 'A104A016F78CB84964F632CF9E3731387DD728A6D4B46D74A28BDA6F0ADECE34', 'boot_gate_shared_collector.py': 'D48BF74BBCC2532D69496F4CBFE4572FA3704B2E9B049C373968EFDD680B95E0', 'runtime_recovery_r9.py': '80AA488A2831639350F726732951776501729616EE8C94526D54A74474A09074', 'production_host_hlv.py': '07711664E7414AF3BB7F60CFAF75011E87D73944669CC5E9B1ABCEBED9DC28B7', 'residency_loader_r114.py': '2060A671BAB5C44481942AE2DB5E1C62F8FF0E3F6473D7F5E7D55BE63B472868', 'ai_availability_r11.py': '9E5332CEBABFCB71944F2E7BFCFF0B716C59706476439245BE463AEA0DAD5AB1', 'stall_recovery_r11.py': '1F974591C18E600F56C058D90B60E03710BDF61DD6382A7A0DDCDE47B4B1381F'}
    sys.modules['production_host'].STAGED_HASHES.update({f'native-residency/code-direct-27b-v1/{name}.py': digest for name,digest in native_pins.items()})
    sys.modules['production_host'].STAGED_HASHES.update({r'C:\Program Files\HomeLab\Maintenance\Coordinator\HlvWorkloads.py': 'FA328FAED4B45CAA28CEC42B7E11E81D3CC6F4FA13C1176CEA556C52BFB61EF1', 'workload_production_hlv.py': 'B826FF786E4A9B0E7AB48EBD850645C713C1825D8B8AA9045EDE4BD185B81693'})
    from boot_gate import BootGate
    from relay_projection_image import verify as verify_native_relay
    class NativeBootGate(BootGate):
        def startup_live(self, config, *, fenced, progress):
            import socket, time
            woke = False
            def wait(delay):
                nonlocal woke
                deadline = time.monotonic() + delay
                while not woke and time.monotonic() < deadline:
                    try:
                        with socket.create_connection(('127.0.0.1', 11434), timeout=.4):
                            woke = True
                            print('Gateway listening, retrying full startup validation', datetime.datetime.now(datetime.timezone.utc))
                            return
                    except OSError:
                        time.sleep(max(0, min(3, deadline - time.monotonic())))
                time.sleep(max(0, deadline - time.monotonic()))
            result = super().startup_live(config, fenced=fenced, sleep=wait, progress=progress)
            print('Startup validation complete', datetime.datetime.now(datetime.timezone.utc))
            return result
        def live(self, *args, **kwargs):
            if super().live(*args, **kwargs) is not True:
                return False
            candidate = kwargs.get('candidate_image') if kwargs.get('candidate_service', 'ollama') == 'ollama' else None
            approved, _ = self.files(candidate_image=candidate)
            verify_native_relay('46AC43C0F196E8CDBDA1F5A5C1D4654E05C0B88453C8849436C6F5D93A780039', native=True, immutable=True, approved_image=approved)
            return True
    sys.modules['production_host'].BootGate=NativeBootGate
    from production_host import main
    from production_native_factory import make_native_factory
    main(r'C:\Program Files\HomeLab\AWAC\Controller', native_factory=make_native_factory(native_approval), benchmark_manifest_sha256='23C356760E71C5FFC34ED47F26B54FADAE8FB942F9CE89AC0EDB9A5C473C9961')
except Exception:
    traceback.print_exc()
    sys.exit(1)
'@
# Existing scheduled task is the only restart authority. No extra task or process killer.
# Parent observes main-loop progress independently of Python's interpreter threads.
$proc=$null
function Write-Supervisor([string]$message){
    try{Add-Content -LiteralPath $superlog -Value ([DateTime]::UtcNow.ToString('o')+' '+$message) -Encoding utf8}catch{}
}
try {

# Assign the launcher itself before creating any child. Descendants inherit the job.
# Keep the non-inheritable job handle open until launcher process exit.
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
using System.ComponentModel;
public static class AwacControllerJob {
    [StructLayout(LayoutKind.Sequential)] struct Basic {
        public long PerProcessUserTimeLimit, PerJobUserTimeLimit;
        public uint LimitFlags;
        public UIntPtr MinimumWorkingSetSize, MaximumWorkingSetSize;
        public uint ActiveProcessLimit;
        public UIntPtr Affinity;
        public uint PriorityClass, SchedulingClass;
    }
    [StructLayout(LayoutKind.Sequential)] struct Io {
        public ulong ReadOperationCount, WriteOperationCount, OtherOperationCount;
        public ulong ReadTransferCount, WriteTransferCount, OtherTransferCount;
    }
    [StructLayout(LayoutKind.Sequential)] struct Extended {
        public Basic BasicLimitInformation;
        public Io IoInfo;
        public UIntPtr ProcessMemoryLimit, JobMemoryLimit, PeakProcessMemoryUsed, PeakJobMemoryUsed;
    }
    [DllImport("kernel32.dll", SetLastError=true, CharSet=CharSet.Unicode)] static extern IntPtr CreateJobObject(IntPtr attributes, string name);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool SetInformationJobObject(IntPtr job, int cls, ref Extended data, uint length);
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool AssignProcessToJobObject(IntPtr job, IntPtr process);
    [DllImport("kernel32.dll")] static extern IntPtr GetCurrentProcess();
    [DllImport("kernel32.dll", SetLastError=true)] static extern bool CloseHandle(IntPtr handle);
    static IntPtr retained;
    public static void Initialize() {
        if(retained != IntPtr.Zero) throw new InvalidOperationException("Job already initialized");
        IntPtr job=CreateJobObject(IntPtr.Zero,null);
        if(job==IntPtr.Zero) throw new Win32Exception(Marshal.GetLastWin32Error());
        Extended info=new Extended(); info.BasicLimitInformation.LimitFlags=0x2000;
        if(!SetInformationJobObject(job,9,ref info,(uint)Marshal.SizeOf<Extended>()) || !AssignProcessToJobObject(job,GetCurrentProcess())) {
            int error=Marshal.GetLastWin32Error(); CloseHandle(job); throw new Win32Exception(error);
        }
        retained=job;
    }
}
'@
[AwacControllerJob]::Initialize()
Write-Supervisor 'JOB_CONTAINMENT_ACTIVE: launcher assigned before child creation'
    $psi=[Diagnostics.ProcessStartInfo]::new()
    $psi.FileName=$python; $psi.WorkingDirectory=$root
    $psi.UseShellExecute=$false; $psi.CreateNoWindow=$true
    foreach($arg in @('-I','-X','utf8','-B','-u','-c',$code)){$psi.ArgumentList.Add($arg)}
    $proc=[Diagnostics.Process]::Start($psi)
    if($null -eq $proc){throw 'Controller child was not created'}
    Write-Supervisor ('Controller launched PID '+$proc.Id)
    $clock=[Diagnostics.Stopwatch]::StartNew()
    $lastChange=0.0; $previous=-1L; $stalled=$false
    while(-not $proc.WaitForExit(5000)){
        $length=-1L
        try{if(Test-Path -LiteralPath $pulse -PathType Leaf){$length=(Get-Item -LiteralPath $pulse).Length}}catch{}
        if($length -gt $previous){
            $previous=$length;$lastChange=$clock.Elapsed.TotalSeconds
            if($stalled){Write-Supervisor 'Progress resumed';$stalled=$false}
        }
        if(-not $stalled -and ($clock.Elapsed.TotalSeconds-$lastChange) -ge 180){
            $stalled=$true
            Write-Supervisor 'SUSPECTED_STALL: no main-loop progress for 180s; cooperative watchdog may exit only after verified safe drain; parent never force-terminates.'
        }
    }
    $rc=$proc.ExitCode
    Write-Supervisor ('Controller child exit code '+$rc+'; existing scheduler policy determines retry')
    try{Add-Content -LiteralPath $log -Value ('Exit code: '+$rc)}catch{}
    exit $rc
}catch{
    Write-Supervisor ('Supervisor error: '+$_.Exception.Message)
    # Do not deliberately leave a live controller and request another launch.
    if($null -ne $proc){try{if(-not $proc.HasExited){$proc.WaitForExit();exit $proc.ExitCode}}catch{}}
    exit 1
}finally{if($null -ne $proc){$proc.Dispose()}}
