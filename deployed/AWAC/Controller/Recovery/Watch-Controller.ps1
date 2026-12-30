#Requires -Version 7.5
$ErrorActionPreference = 'Stop'

$controller = Get-ScheduledTask -TaskPath '\HomeLab\Applications\AWAC\' -TaskName 'StartController'
if ($controller.State -ne 'Ready') { return }

# A killed supervisor exits -1. Scheduler stops (event 111) and clean exits stay stopped.
function Test-FailedLaunch($run) {
    $now = Get-Date
    if ($run.LastTaskResult -in 1,2147942401L,-2147024895) {
        return $now -ge $run.LastRunTime.AddMinutes(2)
    }
    if ($run.LastTaskResult -notin -1,4294967295L) { return $false }

    $filter = "*[System[(EventID=201 or EventID=111)] and EventData[Data[@Name='TaskName']='\HomeLab\Applications\AWAC\StartController']]"
    $events = @(Get-WinEvent -LogName 'Microsoft-Windows-TaskScheduler/Operational' -FilterXPath $filter -MaxEvents 2)
    $exit = $events[0]
    if ($exit.Id -ne 201 -or $exit.TimeCreated -lt $run.LastRunTime -or
        $now -lt $exit.TimeCreated.AddSeconds(15)) { return $false }
    $data = ([xml]$exit.ToXml()).Event.EventData.Data
    $instance = $data.Where({$_.Name -eq 'TaskInstanceId'}).'#text'
    if (!$instance -or $data.Where({$_.Name -eq 'ResultCode'}).'#text' -ne '4294967295') { return $false }
    if ($events.Count -gt 1 -and $events[1].Id -eq 111) {
        $stop = ([xml]$events[1].ToXml()).Event.EventData.Data
        if ($stop.Where({$_.Name -eq 'InstanceId'}).'#text' -eq $instance) { return $false }
    }
    return $true
}

function Test-Headroom {
    $m=Get-CimInstance Win32_PerfFormattedData_PerfOS_Memory
    $floor=if (Get-Process Client-Win64-Shipping -ErrorAction SilentlyContinue) {4096} else {2048}
    if (!$m -or $m.AvailableMBytes -lt $floor -or ($m.CommitLimit-$m.CommittedBytes) -lt 2GB -or $m.PagesInputPersec -gt 2048) {return $false}
    $disk=Get-CimInstance Win32_PerfFormattedData_PerfDisk_PhysicalDisk -Filter "Name LIKE '% D:%'"
    return $disk -and $disk.PercentIdleTime -ge 25 -and $disk.AvgDiskQueueLength -le 1
}

$lastRun=Get-ScheduledTaskInfo -InputObject $controller
if (!(Test-FailedLaunch $lastRun)) {return}
# A single paging or disk spike should not cost the entire minute.
$stable=0
for ($sample=0; $sample -lt 6; $sample++) {
    if ($sample) { Start-Sleep -Seconds 5 }
    if (Test-Headroom) { $stable++ } else { $stable=0 }
    if ($stable -eq 2) { break }
}
if ($stable -lt 2) {return}
$controller=Get-ScheduledTask -TaskPath $controller.TaskPath -TaskName $controller.TaskName
if ($controller.State -ne 'Ready') {return}
$current=Get-ScheduledTaskInfo -InputObject $controller
if ($current.LastRunTime -ne $lastRun.LastRunTime -or !(Test-FailedLaunch $current)) {return}
Start-ScheduledTask -InputObject $controller