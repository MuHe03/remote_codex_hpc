#requires -Version 7.5
# Windows-only timer drill. No cloud credentials, API, B1 state or device changes.
[CmdletBinding()]
param([switch]$Run)
$ErrorActionPreference='Stop'
if (!$Run) { 'Plan: register one limited user timer, consume a disposable marker, verify and unregister.'; return }
if (!$IsWindows) { throw 'Windows required' }
$nonce=[Guid]::NewGuid().ToString('N')
$name='Relay-B1-Drill-'+$nonce
$folder=[IO.Directory]::CreateTempSubdirectory('relay-expiry-').FullName
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
$exe=Join-Path $PSHOME 'pwsh.exe'
$registered=$false
try {
    & "$env:SystemRoot\System32\icacls.exe" $folder '/inheritance:r' '/grant:r' ('*'+$sid+':(OI)(CI)F') | Out-Null
    if ($LASTEXITCODE) { throw 'ACL' }
    $worker=Join-Path $folder 'consume.ps1'
    $marker=Join-Path $folder 'armed'
    $receipt=Join-Path $folder 'done'
    $code=@'
param([string]$Nonce,[long]$Deadline)
$ErrorActionPreference='Stop'
$now=[DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds()
$armed=Join-Path $PSScriptRoot 'armed'
if ($now -lt $Deadline-1500 -or [IO.File]::ReadAllText($armed) -cne $Nonce) {exit 2}
[IO.File]::Move($armed,(Join-Path $PSScriptRoot 'done'),$false)
'@
    [IO.File]::WriteAllText($worker,$code)
    [IO.File]::WriteAllText($marker,$nonce)
    $when=(Get-Date).AddSeconds(40)
    $deadline=([DateTimeOffset]$when).ToUnixTimeMilliseconds()
    $params='-NoProfile -NonInteractive -WindowStyle Hidden -File "'+$worker+'" -Nonce '+$nonce+' -Deadline '+$deadline
    $job=New-ScheduledTaskAction -Execute $exe -Argument $params
    $trigger=New-ScheduledTaskTrigger -Once -At $when -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 12)
    $principal=New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $name -Action $job -Trigger $trigger -Settings $settings -Principal $principal | Out-Null
    $registered=$true
    $task=Get-ScheduledTask -TaskName $name
    $next=(Get-ScheduledTaskInfo -TaskName $name).NextRunTime
    if ($task.Actions.Count -ne 1 -or $task.Actions[0].Arguments -cne $params -or
        $task.Actions[0].Execute -ne $exe -or !$task.Settings.WakeToRun -or
        [Math]::Abs(($next-$when).TotalSeconds) -ge 2) {throw 'trigger mismatch'}
    'Registered. Waiting for natural trigger.'
    while ((Get-Date) -lt $when.AddSeconds(80) -and ![IO.File]::Exists($receipt)) { Start-Sleep -Seconds 2 }
    Start-Sleep -Seconds 2
    $info=Get-ScheduledTaskInfo -TaskName $name
    if ($info.LastTaskResult -ne 0 -or !$info.LastRunTime -or [IO.File]::Exists($marker) -or
        ![IO.File]::Exists($receipt) -or [IO.File]::ReadAllText($receipt) -cne $nonce) {
        throw ('Timer failed, result '+$info.LastTaskResult)
    }
    'PASS natural trigger, marker consumed, exit 0'
} finally {
    if ($registered) {
        $found=Get-ScheduledTask -TaskName $name
        if ($found.Actions.Count -ne 1 -or $found.Actions[0].Arguments -cne $params -or
            $found.Actions[0].Execute -ne $exe) { throw 'Task identity changed' }
        Unregister-ScheduledTask -TaskName $name -Confirm:$false
        if (Get-ScheduledTask -TaskName $name -ErrorAction SilentlyContinue) {throw 'Task still present'}
        'PASS task removed'
    }
    foreach ($n in 'armed','done','consume.ps1') { [IO.File]::Delete((Join-Path $folder $n)) }
    [IO.Directory]::Delete($folder)
}
