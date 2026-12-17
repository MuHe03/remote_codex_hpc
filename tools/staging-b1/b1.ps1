#requires -Version 7.5
[CmdletBinding()]
param(
    [ValidateSet('plan','preflight','provision','verify','teardown','audit')]
    [string]$Action='plan',
    [string]$Config,
    [string]$Gcloud='gcloud.cmd',
    [switch]$Apply,
    [switch]$Attach,
    [switch]$Record,
    [string]$TimerPin
)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
$VerbosePreference='SilentlyContinue'
$DebugPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot 'core.ps1')
function Write-B1Private($Name,$Value) {
    $file=Join-Path $root $Name
    $tmp=$file+'.'+[guid]::NewGuid().ToString()
    $stream=[IO.File]::Open($tmp,'CreateNew','Write','None')
    try {
        $stream.Write([Text.Encoding]::UTF8.GetBytes((ConvertTo-Json -InputObject $Value -Depth 30 -Compress)))
        $stream.Flush($true)
    } finally { $stream.Dispose() }
    [IO.File]::Move($tmp,$file,$true)
}
function Save-B1State { Write-B1Private 'journal.json' $state }
function Invoke-B1Cloud($Method,$Relative,$Body,[switch]$Optional) {
    Assert-B1 ($Relative -notmatch ':|\\|\.\.' -and $Method -in 'GET','DELETE','POST') 'ROUTE'
    if ($Method -ne 'GET') {
        Assert-B1 ($Apply -and $lock -and $armed -and $state.owner -ceq $owner) 'DRY_RUN'
        $allowed = foreach ($k in $collections.Keys) {
            if ($Method -eq 'POST' -and $Action -eq 'provision') { $collections[$k] }
            if ($Method -eq 'DELETE' -and $state.phase -eq 'cleaning') { Get-B1Path $k }
        }
        Assert-B1 (($Relative.Split('?')[0] -cin $allowed) -and
            $Relative -cmatch '\?requestId=[0-9a-f-]{36}$') 'WRITE_SCOPE'
    }
    $uri='https://compute.googleapis.com/compute/v1/projects/'+$cfg.project
    if ($Relative) { $uri+='/'+$Relative }
    $call=@{Uri=$uri;Method=$Method;MaximumRedirection=0;TimeoutSec=25;SkipHttpErrorCheck=$true
        Headers=@{Authorization=('Bearer '+$token)}}
    if ($Body) { $call.Body=ConvertTo-Json -InputObject $Body -Depth 15 -Compress; $call.ContentType='application/json' }
    $reply=Invoke-WebRequest @call
    if ($Optional -and $Method -eq 'GET' -and $reply.StatusCode -eq 404) { return }
    if ($reply.StatusCode -notin 200,201) {
        if ($Method -eq 'POST' -and $reply.StatusCode -in 400,401,403,404,412) {
            foreach ($rec in $state.items.Values) {
                if ($Relative.EndsWith('?requestId='+$rec.intent)) { $rec.rejected=$true; Save-B1State }
            }
        }
        throw ('B1_HTTP_'+[int]$reply.StatusCode)
    }
    ConvertFrom-Json -InputObject $reply.Content -Depth 80 -AsHashtable -DateKind String
}
function Get-B1Principal {
    $account=(& $bin config get-value account --quiet 2>$null | Out-String).Trim()
    Assert-B1 (!$LASTEXITCODE -and $account -and $account -notmatch '\s') 'ACCOUNT'
    $script:owner=Get-B1Hash $account
    $script:token=(& $bin auth print-access-token --account=$account --quiet 2>$null | Out-String).Trim()
    Assert-B1 (!$LASTEXITCODE -and $token) 'AUTH'
}
function New-B1Directory($Directory) {
    if (![IO.Directory]::Exists($Directory)) {
        [void](New-Item -ItemType Directory -Path $Directory)
        & "$env:SystemRoot\System32\icacls.exe" $Directory '/inheritance:r' '/grant:r' ('*'+$sid+':(OI)(CI)F') | Out-Null
        Assert-B1 (!$LASTEXITCODE) 'ACL'
    }
    $acl=Get-Acl -LiteralPath $Directory
    Assert-B1 (!$((Get-Item -LiteralPath $Directory).Attributes -band [IO.FileAttributes]::ReparsePoint) -and
        $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -eq $sid -and
        $acl.AreAccessRulesProtected -and $acl.Access.Count -eq 1 -and
        $acl.Access[0].IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -eq $sid) 'ACL'
}
function Register-B1Timeout {
    Assert-B1 (!(Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue)) 'TIMER_EXISTS'
    foreach ($n in 'b1.ps1','core.ps1') {
        [IO.File]::Copy((Join-Path $PSScriptRoot $n),(Join-Path $root $n),$false)
    }
    [IO.File]::Copy($file,(Join-Path $root 'scope.json'),$false)
    $run=Join-Path $root 'b1.ps1'
    $scope=Join-Path $root 'scope.json'
    $params='-NoProfile -NonInteractive -File "'+$run+'" -Action teardown -Config "'+$scope+
        '" -Gcloud "'+$bin+'" -Apply -TimerPin '+$configHash
    $job=New-ScheduledTaskAction -Execute (Join-Path $PSHOME 'pwsh.exe') -Argument $params
    $when=[DateTimeOffset]::FromUnixTimeMilliseconds($cfg.deadline).LocalDateTime
    $trigger=New-ScheduledTaskTrigger -Once -At $when -RepetitionInterval (New-TimeSpan -Minutes 5)
    $settings=New-ScheduledTaskSettingsSet -StartWhenAvailable -WakeToRun -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries -MultipleInstances IgnoreNew -ExecutionTimeLimit (New-TimeSpan -Minutes 12)
    $principal=New-ScheduledTaskPrincipal -UserId $sid -LogonType Interactive -RunLevel Limited
    Register-ScheduledTask -TaskName $taskName -Action $job -Trigger $trigger -Settings $settings -Principal $principal | Out-Null
    $state.timer=$params
    Save-B1State
    Assert-B1Timer
}
function Assert-B1Timer {
    $task=Get-ScheduledTask -TaskName $taskName
    $next=(Get-ScheduledTaskInfo -TaskName $taskName).NextRunTime
    Assert-B1 ($task.State -eq 'Ready' -and $task.Actions.Count -eq 1 -and
        $task.Actions[0].Arguments -ceq $state.timer -and $task.Actions[0].Execute -eq (Join-Path $PSHOME 'pwsh.exe') -and
        [Math]::Abs(([DateTimeOffset]$next).ToUnixTimeMilliseconds()-$cfg.deadline) -lt 2000) 'TIMER'
}
function Send-B1Warning {
    try {
        if ($root -and $lock) { Write-B1Private 'failure.json' @{at=(Get-B1Time);action=$Action;manualReview=$true} }
        & "$env:SystemRoot\System32\msg.exe" $env:USERNAME '/TIME:120' 'B1 cleanup or verification requires manual review now.' 2>$null | Out-Null
    } catch { [Console]::Error.WriteLine('B1_LOCAL_ALERT_FAILED') }
}
function Confirm-B1Operator([string]$Step) {
    $phrase=$Step+' '+$cfg.id+' '+$configHash
    Assert-B1 ((Read-Host "Check private review and type $phrase") -ceq $phrase) 'CANCELLED'
}
function Start-B1Control {
    Assert-B1 ($IsWindows -and (!$Apply -or $Action -in 'provision','teardown') -and
        (!$Attach -or $Action -eq 'provision') -and (!$Record -or $Action -eq 'verify') -and
        (!$TimerPin -or ($Action -eq 'teardown' -and $Apply))) 'MODE'
    if ($Action -eq 'plan') {
        'Dry run only. STANDARD regional IPv4, VIP /32 deny 810, one /32 TCP 443 allow 800, zonal target, then separate attachment.'
        return
    }
    $file=(Get-Item -LiteralPath $Config).FullName
    $inputRoot=Split-Path -Parent $file
    $raw=[IO.File]::ReadAllText($file)
    $configHash=Get-B1Hash $raw
    $cfg=ConvertFrom-Json -InputObject $raw -AsHashtable -DateKind String
    Initialize-B1Scope
    $bin=(Get-Command -Name $Gcloud -CommandType Application | Select-Object -First 1).Source
    Assert-B1 ($bin -and $bin -notmatch '["\r\n]' -and (Split-Path -Leaf $bin) -in 'gcloud.cmd','gcloud.exe') 'GCLOUD'
    $sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
    $ledger=Join-Path ([Environment]::GetFolderPath('LocalApplicationData')) '.relay-synthetic-ledger'
    $control=Join-Path $ledger 'b1'
    $script:root=Join-Path $control $cfg.id
    $taskName='Relay-B1-'+$cfg.id
    $journal=Join-Path $root 'journal.json'
    $isNew=$Action -eq 'provision' -and !$Attach
    if ($TimerPin) {
        Assert-B1 ($TimerPin -ceq $configHash -and $PSScriptRoot -eq $root -and
            (Get-B1Time) -ge $cfg.deadline-2000) 'TIMER_PIN'
    }
    if ($Apply -or $Record) {
        Assert-B1 ($isNew -or (Test-Path -LiteralPath $journal)) 'NO_JOURNAL'
        foreach ($folder in $ledger,$control,$root) { New-B1Directory $folder }
        $script:lock=[IO.File]::Open((Join-Path $root 'control.lock'),'OpenOrCreate','ReadWrite','None')
    }
    Get-B1Principal
    if ($Action -eq 'preflight' -or $isNew) {
        Assert-B1 (!(Test-Path -LiteralPath $journal)) 'CAMPAIGN_USED'
        $baseline=Get-B1Baseline $false
        Assert-B1Capacity
        'Read-only production pins, effective filters, tag scope and quotas verified.'
        Assert-B1Evidence
        if (!$Apply) { 'Preflight passed. No change.'; return }
        Confirm-B1Operator 'PROTECT'
        $script:state=[ordered]@{id=$cfg.id;config=$configHash;owner=$owner;deadline=$cfg.deadline
            marker=('synthetic-'+$cfg.id+'-'+[guid]::NewGuid().ToString('N'));phase='preparing'
            baseline=$baseline;items=@{}}
        Save-B1State
        Register-B1Timeout
        $script:armed=$true
        Assert-B1Evidence
        Install-B1Objects
        'Protected. No forwarding rule. Review VIP, guest firewall and existing listeners before attachment.'
        return
    }
    $script:state=ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($journal)) -AsHashtable -DateKind String
    Assert-B1 ($state.owner -ceq $owner -and $state.config -ceq $configHash -and $state.id -ceq $cfg.id -and
        $state.marker -cmatch ('^synthetic-'+$cfg.id+'-[0-9a-f]{32}$')) 'JOURNAL'
    switch ($Action) {
        provision {
            Assert-B1Evidence
            Assert-B1Attached $false
            if (!$Apply) { 'Protected and unattached. No change.'; return }
            Confirm-B1Operator 'ATTACH-AFTER-HOST-REVIEW'
            Assert-B1Timer
            Assert-B1Evidence
            $script:armed=$true
            Connect-B1Forward
            'Attached. Verify guest and cloud state before requesting any signature.'
        }
        verify {
            if ($Record) { Write-B1Private 'verified.json' @{state='checking'} }
            Assert-B1Timer
            $proof=Get-B1Proof
            if ($Record) { Write-B1Private 'verified.json' $proof }
            'Verified endpoints and effective priority. No site or host approval inferred.'
        }
        teardown {
            if (!$Apply) {
                foreach ($kind in $collections.Keys) {
                    $item=Invoke-B1Cloud GET (Get-B1Path $kind) -Optional
                    if ($item) { Assert-B1Resource $kind $item }
                }
                'Read-only inventory. No change.'
                return
            }
            if (!$TimerPin) { Confirm-B1Operator 'REMOVE' }
            $script:armed=$true
            Stop-B1Campaign
        }
        audit {
            Test-B1Restored
            Assert-B1 ($state.phase -eq 'removed') 'INCOMPLETE'
            $v=$state.items.vip
            $f=$state.items.forward
            if ($v.id -and $v.removed) {
                $full=($v.removed-$v.at)/3600000
                $active=if ($f.id -and $f.removed) { ($f.removed-$f.at)/3600000 } else { 0 }
                $estimate=[math]::Round(0.025*$active+0.01*($full-$active),5)
                "Journal estimate USD $estimate before traffic, rounding and credits."
            }
            'No campaign resources. Production baseline matches. Check delayed billing export separately.'
        }
    }
}
function Stop-B1Campaign {
    Write-B1Private 'verified.json' @{state='withdrawn'}
    Remove-B1Objects
    $scheduled=Get-ScheduledTask -TaskName $taskName -ErrorAction SilentlyContinue
    if ($scheduled) {
        Assert-B1 ($state.timer -and $scheduled.Actions[0].Arguments -ceq $state.timer) 'TASK_OWNERSHIP'
        Unregister-ScheduledTask -TaskName $taskName -Confirm:$false
    }
    'Cleanup verified. Audit billing and guest state separately.'
}
$armed=$false
$lock=$null
try {
    # Keep scope available to the recovery handler even if a cloud operation throws.
    . Start-B1Control
} catch {
    $reason=$_.Exception.Message
    if ($reason -cnotmatch '^B1_[A-Z0-9_]+$') { $reason='B1_CHECK_FAILED' }
    if ($Apply -and $armed -and $Action -eq 'provision') {
        try { Stop-B1Campaign } catch { [Console]::Error.WriteLine('B1_ROLLBACK_INCOMPLETE') }
    }
    if ($Apply -or $Record) { Send-B1Warning }
    [Console]::Error.WriteLine($reason)
    exit 1
} finally {
    $token=$null
    if ($lock) { $lock.Dispose() }
}
