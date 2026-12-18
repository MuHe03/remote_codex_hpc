#requires -Version 7.5
# No cloud adapter, credential, timer or private user file is loaded.
$ErrorActionPreference='Stop'
. (Join-Path $PSScriptRoot 'core.ps1')
function Test-Rejection([scriptblock]$Check,[string]$Expected) {
    try { & $Check | Out-Null } catch {
        if ($_.Exception.Message -ceq "B1_$Expected") { return }
        throw
    }
    throw "Expected rejection $Expected"
}
function Save-B1State { $script:writes++ }
function Copy-ObjectGraph($Value) {
    ConvertFrom-Json -AsHashtable -DateKind String -InputObject (ConvertTo-Json -Depth 24 -InputObject $Value)
}
function Invoke-B1Cloud($Method,$Relative,$Body,[switch]$Optional) {
    if ($Method -eq 'GET') {
        if ($Relative -like '*/operations?filter=*') { return @{items=@($lost)} }
        if ($Relative -eq $instance) { return $vm }
        if ($Relative -eq "$regional/addresses/primary") { return $address }
        if ($Relative -eq "$instance/getEffectiveFirewalls?networkInterface=nic0") {
            $fw=@($baselineRules)
            foreach ($kind in 'allow','deny') {
                if ($objects[(Get-B1Path $kind)] -and $hidden -ne $kind) { $fw+=$objects[(Get-B1Path $kind)] }
            }
            return @{firewalls=$fw;firewallPolicys=$policies}
        }
        if ($Relative -in '',$regional) { return @{quotas=$quotas} }
        if ($Relative -eq 'aggregated/forwardingRules') { return @{items=@{'regions/mock'=@{forwardingRules=$regionalRules}}} }
        if ($Relative -eq 'aggregated/instances') { return @{items=@{zone=@{instances=@($vm)}}} }
        if ($Relative -in "$regional/forwardingRules","$zonal/targetInstances") { return @{} }
        if ($objects[$Relative]) { return Copy-ObjectGraph $objects[$Relative] }
        if ($Optional) { return }
        throw 'mock missing'
    }
    $name=$Relative.Split('?')[0]
    Assert-B1 ($Relative -match '\?requestId=') 'REQUEST_ID'
    if ($Method -eq 'POST') {
        $name+='/'+$Body.name
        $kind=$Body.name.Split('-')[-1]
        if ($fail -eq $kind) { $state.items[$kind].rejected=$true; throw 'B1_INJECTED' }
        Assert-B1 (!$objects[$name] -and $name -eq (Get-B1Path $kind)) 'COLLISION'
        $obj=Copy-ObjectGraph $Body
        $obj.id=[string](1000+$objects.Count)
        $obj.creationTimestamp=[DateTimeOffset]::UtcNow.ToString('o')
        $obj.selfLink=$prefix+$name
        if ($kind -eq 'vip') { $obj.address=$publicTest; $obj.status='RESERVED' }
        if ($kind -eq 'forward') {
            $objects[(Get-B1Path vip)].status='IN_USE'
            $objects[(Get-B1Path vip)].users=@($obj.selfLink)
        }
        $objects[$name]=$obj
        $events.Add('+'+$kind)
    } elseif ($Method -eq 'DELETE') {
        $obj=$objects[$name]
        $kind=$obj.name.Split('-')[-1]
        Assert-B1 ($name -ceq (Get-B1Path $kind)) 'FOREIGN_DELETE'
        if ($failDelete -eq $kind) { throw 'B1_INTERRUPTED' }
        if ($kind -eq 'forward') {
            $objects[(Get-B1Path vip)].status='RESERVED'
            $objects[(Get-B1Path vip)].users=@()
        }
        $objects.Remove($name)
        $events.Add('-'+$kind)
    } else { throw 'unexpected transport' }
    @{status='DONE';targetLink=$prefix+$name;targetId=$obj.id;name='mock-operation'}
}
$owner=Get-B1Hash 'test-user'
$publicTest=@(42,0,0,7) -join '.'
$cfg=@{id='lab-000000000001';project='example-lab';network='network';tag='test-tag';vm='sample'
    primaryName='primary';vmId='111';primaryId='222';primary=(@(43,0,0,7) -join '.')
    egress=(@(44,0,0,7) -join '.');deadline=(Get-B1Time)+1800000}
Initialize-B1Scope
$vm=@{status='RUNNING';id=$cfg.vmId;selfLink=$prefix+$instance;tags=@{items=@($cfg.tag)}
    networkInterfaces=@(@{name='nic0';network=$prefix+$vpc;networkIP='10.0.0.1'
        accessConfigs=@(@{natIP=$cfg.primary})})}
$address=@{address=$cfg.primary;id=$cfg.primaryId;networkTier='STANDARD';status='IN_USE'}
$baselineRules=@(@{name='production';direction='INGRESS';priority=1000;destinationRanges=@('10.0.0.1/32')
    allowed=@(@{IPProtocol='tcp';ports=@('443')})})
$quotas=foreach ($n in 'STATIC_ADDRESSES','IN_USE_ADDRESSES','EXTERNAL_PROTOCOL_FORWARDING_RULES','TARGET_INSTANCES') {
    @{metric=$n;usage=0;limit=2}
}
$objects=@{}
$events=[Collections.Generic.List[string]]::new()
$writes=0
$baseline=Get-B1Baseline $false
Assert-B1Capacity
$regionalRules=@(@{name='foreign'})
Test-Rejection { Assert-B1Capacity } 'REPLAN_COST'
$regionalRules=@()
Test-Rejection { Assert-B1Evidence } 'REVIEW_REQUIRED'
$old=$cfg.egress
$cfg.egress=$null
Test-Rejection { Assert-B1Evidence } 'EGRESS_REQUIRED'
$cfg.egress=$old
$baselineRules[0].priority=700
Test-Rejection { Get-B1Baseline $false } 'PRIORITY'
$baselineRules[0].priority=1000
$baselineRules[0].destinationRanges=@('0.0.0.0/0')
Test-Rejection { Get-B1Baseline $false } 'BROAD_443'
$baselineRules[0].destinationRanges=@('10.0.0.1/32')
$policies=@(@{priority=1})
Test-Rejection { Get-B1Baseline $false } 'POLICY_REVIEW'
$policies=@()
foreach ($phase in 'vip','deny','allow','target','forward','success') {
    $state=@{id=$cfg.id;owner=$owner;marker='mock';baseline=$baseline;items=@{}}
    $events.Clear()
    $fail=$phase
    if ($phase -ne 'success') {
        Test-Rejection { Install-B1Objects; Connect-B1Forward } 'INJECTED'
        Remove-B1Objects
        Assert-B1 (!$objects.Count) 'PARTIAL_LEAK'
        continue
    }
    Install-B1Objects
    $state=Copy-ObjectGraph $state
    $hidden='deny'
    Test-Rejection { Connect-B1Forward } 'EFFECTIVE'
    $hidden=$null
    $allow=$objects[(Get-B1Path allow)]
    $allow.sourceRanges=@('0.0.0.0/0')
    Test-Rejection { Connect-B1Forward } 'FILTER'
    $allow.sourceRanges=@($cfg.egress+'/32')
    Connect-B1Forward
    $proof=Get-B1Proof
    Assert-B1 ($proof.vip -eq $publicTest -and $proof.egress -eq $cfg.egress -and $proof.port -eq 443) 'PROOF'
    $forward=$objects[(Get-B1Path forward)]
    $saved=$forward.id
    $forward.id='999'
    Test-Rejection { Remove-B1Objects } 'OWNERSHIP'
    $forward.id=$saved
    $failDelete='forward'
    Test-Rejection { Remove-B1Objects } 'INTERRUPTED'
    Assert-B1 ($objects.Count -eq 5) 'GUARDS_DROPPED'
    $failDelete=$null
    $rec=$state.items.target
    $lost=@{status='DONE';name='mock-insert';clientOperationId=$rec.intent;operationType='insert'
        targetLink=$rec.selfLink;targetId=$rec.id}
    $rec.id=$rec.targetId=$null
    Remove-B1Objects
    Remove-B1Objects
    Assert-B1 (!$objects.Count -and ($events -join ',') -ceq
        '+vip,+deny,+allow,+target,+forward,-forward,-target,-allow,-deny,-vip') 'ORDER'
}
"PASS filters, attachment, ownership, five partial creates, interrupted teardown, restoration and retries ($writes journal updates)"

$inputRoot=([IO.Directory]::CreateTempSubdirectory('mock-b1-')).FullName
try {
    $cfg.review=@{id=$cfg.id;checked=(Get-B1Time);until=$cfg.deadline;principalHash=$owner
        egress=$cfg.egress;resource=($prefix+$vpc)
        permissions=@('compute.networks.get','compute.networks.use','compute.networks.updatePolicy')}
    foreach ($category in 'site','iam','alarm') {
        [IO.File]::WriteAllText((Join-Path $inputRoot ($category+'.evidence')),$category)
        $cfg.review[$category+'Evidence']=Get-B1Hash $category
    }
    Assert-B1Evidence
    $cfg.sourcePolicy='dynamic-mtls'
    $cfg.egress=@()
    Test-Rejection { Assert-B1Evidence } 'REVIEW_REQUIRED'
    $cfg.review.sourcePolicy='dynamic-mtls'
    $cfg.review.egress=@()
    Assert-B1Evidence
    $state=@{id=$cfg.id;owner=$owner;marker='mock';baseline=$baseline;items=@{}}
    Install-B1Objects
    $a=$objects[(Get-B1Path allow)]
    Assert-B1 ($a.sourceRanges[0] -ceq '0.0.0.0/0' -and $a.destinationRanges[0] -ceq ($state.vip+'/32') -and
        $a.allowed[0].ports[0] -ceq '443') 'VIP_ONLY'
    $a.destinationRanges=@('0.0.0.0/0')
    Test-Rejection { Connect-B1Forward } 'FILTER'
    $a.destinationRanges=@($state.vip+'/32')
    Connect-B1Forward
    $proof=Get-B1Proof
    Assert-B1 ($proof.sourcePolicy -ceq 'dynamic-mtls' -and $proof.egress.Count -eq 0) 'PROOF'
    Remove-B1Objects
    $cfg.egress=@($old)
    Test-Rejection { Get-B1Sources } 'MIXED_POLICY'
    $cfg.sourcePolicy='allowlist'
    $cfg.egress=@()
    Test-Rejection { Get-B1Sources } 'EGRESS_REQUIRED'
    $cfg.egress=@($old,$publicTest)
    Assert-B1 (@(Get-B1Sources).Count -eq 2) 'ALLOWLIST'
    $cfg.sourcePolicy='dynamic-mtls'
    $cfg.egress=@()
    $cfg.review.iamEvidence=Get-B1Hash 'altered'
    Test-Rejection { Assert-B1Evidence } 'EVIDENCE'
    'PASS separate evidence digests and VPC scope'
} finally {
    foreach ($category in 'site','iam','alarm') {
        [IO.File]::Delete((Join-Path $inputRoot ($category+'.evidence')))
    }
    [IO.Directory]::Delete($inputRoot)
}
