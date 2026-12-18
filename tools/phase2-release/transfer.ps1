#requires -Version 7.5
# Public file handoff only. Route and expected hashes come from independent private records.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Workspace,
      [ValidateSet('vm','site')][string]$Side='vm',
      [ValidateSet('receive','deliver')][string]$Action='receive',
      [string]$Gcloud='gcloud.cmd',[switch]$Transfer,[switch]$InteractiveReceive)
$ErrorActionPreference='Stop'
$ProgressPreference='SilentlyContinue'
function Assert-Transfer($Ok) { if (!$Ok) { throw 'HANDOFF_REFUSED' } }
function Get-PublicDigest([string]$File) {
    $item=Get-Item -LiteralPath $File
    Assert-Transfer (!$item.PSIsContainer -and !$item.LinkType -and $item.Length -ge 1 -and $item.Length -le 32768)
    (Get-FileHash -LiteralPath $File -Algorithm SHA256).Hash.ToLowerInvariant()
}
function Get-RemoteStatus([string]$Probe) {
    if ($Side -eq 'vm') {
        $lines=@(& $Gcloud compute ssh $pins.vm @iap "--command=$Probe" 2>$null)
    } else {
        $lines=@(& $ssh -T @opts $route.alias $Probe 2>$null)
    }
    Assert-Transfer ($LASTEXITCODE -eq 0)
    $lines
}
function Copy-PublicFile([string]$Local,[string]$Name) {
    $endpoint=if ($Side -eq 'vm') { $pins.vm } else { $route.alias }
    $remote=$endpoint+':'+$folder+'/'+$Name
    $pair=if ($sending) { $Local,$remote } else { $remote,$Local }
    if ($Side -eq 'vm') { & $Gcloud compute scp @iap @pair *> $null }
    else { & $scp @opts @pair *> $null }
    Assert-Transfer ($LASTEXITCODE -eq 0)
}
try {
    $w=(Get-Item -LiteralPath $Workspace).FullName
    $pins=Get-Content -Raw -LiteralPath (Join-Path $w 'pins.json') | ConvertFrom-Json -AsHashtable
    $plan=Get-Content -Raw -LiteralPath (Join-Path $w 'campaign-plan.json') | ConvertFrom-Json -AsHashtable
    $id=$pins.id
    Assert-Transfer ($id -cmatch '^lab-[0-9a-f]{12}$' -and $plan.id -ceq $id -and
        $pins.vm -cmatch '^[a-z][a-z0-9-]{1,62}$' -and $pins.project -cmatch '^[a-z][a-z0-9-]{4,29}$')
    $sending=$Action -eq 'deliver'
    $names=if ($Side -eq 'vm') {
        if ($sending) { 'campaign.json','approval.json','link-ca.crt','ui-ca.crt','gateway.crt','portal.crt','lab-index-01.crt' }
        else { 'gateway.csr','portal.csr' }
    } else {
        if ($sending) { 'ca.crt','client.crt','server.crt','approver.pub','approval.json','approval.sig' }
        else { 'client.csr','request.json' }
    }
    if (!$Transfer) { "Plan only. $Action $Side, public files: $($names -join ', ')"; return }
    $route=Get-Content -Raw -LiteralPath (Join-Path $w 'routes.json') | ConvertFrom-Json -AsHashtable
    Assert-Transfer ($route.id -ceq $id)
    if ($Side -eq 'site') {
        $ssh=Join-Path $env:SystemRoot 'System32\OpenSSH\ssh.exe'
        $scp=Join-Path $env:SystemRoot 'System32\OpenSSH\scp.exe'
        $opts=@('-o','StrictHostKeyChecking=yes','-o','ForwardAgent=no','-o','ClearAllForwardings=yes','-o','BatchMode=yes')
        Assert-Transfer ($route.alias -cmatch '^[a-zA-Z0-9][a-zA-Z0-9_.-]*$' -and
            ($route.issue -cmatch '^/tmp/synthetic-issue-[a-zA-Z0-9]{6}$' -or (!$sending -and $route.sitePublic)))
        $identity=@(& $ssh -G @opts $route.alias 2>$null | Where-Object {$_ -match '^(user|hostname|port) '})
        $tag=[Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes(($identity -join "|"))))
        Assert-Transfer ($LASTEXITCODE -eq 0 -and $identity.Count -eq 3 -and $tag -ceq $route.profileHash)
        if (!$sending -and $route.sitePublic) {
            Assert-Transfer ($route.sitePublic -cmatch ('^/work/[a-zA-Z0-9_-]+/[a-zA-Z0-9_-]+/\.codex-relay/phase2d/'+$id+'/public\z'))
            $folder=$route.sitePublic
        } else { $folder=$route.issue+$(if ($sending) {'/reply'} else {'/public'}) }
    } else {
        $iap=@('--tunnel-through-iap','--zone=us-west1-b',('--project='+$pins.project),
            ('--ssh-key-file='+$route.identityPath),'--ssh-key-expire-after=30m','--quiet')
        Assert-Transfer ([IO.Path]::IsPathFullyQualified($route.identityPath))
        $folder=if ($sending) { $route.vmInbox } else { $route.vmPublic }
        Assert-Transfer ($folder -cmatch '^/[a-zA-Z0-9_-]+(/[a-zA-Z0-9_-]+)+$' -and ($folder.Contains('/'+$id+'/') -or (!$sending -and $folder -cmatch ('^/home/[a-zA-Z0-9_-]+/public-requests/'+$id+'\z'))))
    }
    if ($sending) {
        $issued=Join-Path $env:LOCALAPPDATA ".relay-synthetic-ledger\b1\$id\issued"
        foreach ($item in 'verified','journal') {
            $e=Get-Content -Raw -LiteralPath (Join-Path (Split-Path $issued) ($item+'.json')) | ConvertFrom-Json
            Assert-Transfer ($e.id -ceq $id -and ($e.phase -ceq 'attached' -or $e.state -ceq 'attached'))
        }
        $issuer=Join-Path $PSScriptRoot '../staging-authority/remote.cjs'
        & node $issuer (Join-Path $w input) verify $issued *> $null
        Assert-Transfer ($LASTEXITCODE -eq 0)
        $campaign=Get-Content -Raw -LiteralPath (Join-Path $issued 'vm/campaign.json') | ConvertFrom-Json
        Assert-Transfer ($campaign.id -ceq $id -and $campaign.start -gt [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds())
        $local=Join-Path $issued $(if ($Side -eq 'vm') { 'vm' } else { 'lab-index-01' })
        Assert-Transfer (!(Compare-Object $names @(Get-ChildItem -Force -LiteralPath $local -Name)))
    } else {
        $expected=Get-Content -Raw -LiteralPath (Join-Path $w 'expected.json') | ConvertFrom-Json -AsHashtable
        Assert-Transfer ($expected.id -ceq $id)
        $local=Join-Path $w ($Side+'-public')
        Assert-Transfer (!(Get-Item -LiteralPath $local).LinkType)
    }
    # Each destination is an already-created private, empty exchange folder, never a live service directory.
    $cd="set -eu; test ! -L '$folder'; cd -P '$folder'; "+'test "$(stat -c %u .)" = "$(id -u)"; test "$(stat -c %a .)" = 700; '
    if (!$sending) {
        $cd=$cd.Replace('test "$(stat -c %a .)" = 700;', 'test "$(pwd -P)" = "'+$folder+'"; case "$(stat -c %a .)" in 700|750|755) ;; *) exit 1 ;; esac;')
    }
    if ($InteractiveReceive -or (!$sending -and $Side -eq 'vm')) {
        Assert-Transfer (!$sending)
        # Authenticate once at the user's terminal. Check both pins before returning any file.
        $probe=$cd
        foreach ($n in $names) {
            $digest=$expected.files[$n]
            Assert-Transfer ($digest -cmatch '^[0-9a-f]{64}$' -and !(Test-Path -LiteralPath (Join-Path $local $n)))
            $probe+="test -f '$n'; test ! -L '$n'; test `$(stat -c %s '$n') -le 32768; echo '$digest  $n' | sha256sum -c --status; "
        }
        foreach ($n in $names) { $probe+="base64 -w0 '$n'; echo; " }
        if ($Side -eq 'vm') {
            # Pass only base64 to the Windows gcloud launcher, avoiding cmd metacharacters.
            $encoded=[Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes($probe))
            $lines=@(Get-RemoteStatus "echo $encoded | base64 -d | sh")
        } else {
            $interactive=$opts[0..($opts.Count-2)]
            $lines=@(& $ssh -T @interactive BatchMode=no $route.alias $probe)
        }
        Assert-Transfer ($LASTEXITCODE -eq 0 -and $lines.Count -eq $names.Count)
        for ($i=0;$i -lt $names.Count;$i++) {
            $data=[Convert]::FromBase64String($lines[$i])
            Assert-Transfer ($data.Length -gt 0 -and $data.Length -le 32768 -and
              [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData($data)) -ceq $expected.files[$names[$i]])
            $out=[IO.File]::Open((Join-Path $local $names[$i]),'CreateNew','Write')
            try { $out.Write($data) } finally { $out.Dispose() }
        }
        "PASS $Side public intake"
        return
    }
    $check=$cd
    foreach ($n in $names) {
        if ($sending) { $check+="test ! -e '$n'; test ! -L '$n'; " }
        else { $check+="test -f '$n'; test ! -L '$n'; test `$(stat -c %s '$n') -le 32768; sha256sum '$n'; " }
    }
    $before=@(Get-RemoteStatus ($check+'echo HANDOFF_READY'))
    Assert-Transfer ($before -contains 'HANDOFF_READY')
    $hashes=@{}
    foreach ($n in $names) {
        $f=Join-Path $local $n
        if ($sending) { $hashes[$n]=Get-PublicDigest $f }
        else {
            $hashes[$n]=$expected.files[$n]
            Assert-Transfer ($hashes[$n] -cmatch '^[0-9a-f]{64}$' -and
                $before -ccontains ($hashes[$n]+'  '+$n) -and !(Test-Path -LiteralPath $f))
        }
    }
    foreach ($n in $names) {
        $f=Join-Path $local $n
        if ($sending) {
            Assert-Transfer ($campaign.start -gt [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() -and
                (Get-PublicDigest $f) -ceq $hashes[$n])
        }
        Copy-PublicFile $f $n
        Assert-Transfer ((Get-PublicDigest $f) -ceq $hashes[$n])
    }
    if ($sending) {
        $check=$cd
        foreach ($n in $names) {
            $check+="test -f '$n'; test ! -L '$n'; chmod 600 '$n'; sha256sum '$n'; "
        }
        $after=@(Get-RemoteStatus ($check+'echo HANDOFF_VERIFIED'))
        Assert-Transfer ($after -contains 'HANDOFF_VERIFIED')
        foreach ($n in $names) { Assert-Transfer ($after -ccontains ($hashes[$n]+'  '+$n)) }
    }
    "PASS $Side $Action $($names.Count) public files. Reconcile both endpoints before use."
} catch {
    [Console]::Error.WriteLine('HANDOFF_REFUSED: inspect partial files and hashes before any retry')
    exit 1
}
