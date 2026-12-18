#requires -Version 7.5
# Read-only cloud checks. Only the private evidence file is written.
[CmdletBinding()]
param([Parameter(Mandatory)][string]$Workspace,[string]$Gcloud='gcloud.cmd')
$ErrorActionPreference='Stop'
$VerbosePreference='SilentlyContinue'
$DebugPreference='SilentlyContinue'
$ProgressPreference='SilentlyContinue'
. (Join-Path $PSScriptRoot '../staging-b1/core.ps1')
function Read-EvidenceApi($Uri,$Payload=$null) {
    $call=@{Uri=$Uri;Headers=@{Authorization=('Bearer '+$token)};TimeoutSec=25
        MaximumRedirection=0;SkipHttpErrorCheck=$true}
    if ($null -ne $Payload) {
        $call.Method='POST'
        $call.Body=ConvertTo-Json -InputObject $Payload -Depth 6 -Compress
        $call.ContentType='application/json'
    }
    $r=Invoke-WebRequest @call
    Assert-B1 ($r.StatusCode -eq 200) ('API_'+$r.StatusCode)
    ConvertFrom-Json -InputObject $r.Content -Depth 70 -AsHashtable -DateKind String
}
function Assert-Granted($Uri,$Names) {
    $e=Read-EvidenceApi $Uri @{permissions=$Names}
    foreach ($n in $Names) { Assert-B1 ($e.permissions -ccontains $n) 'PERMISSION' }
}
try {
    $w=(Get-Item -LiteralPath $Workspace).FullName
    $cfg=Get-Content -Raw -LiteralPath (Join-Path $w 'pins.json') | ConvertFrom-Json -AsHashtable
    $plan=Get-Content -Raw -LiteralPath (Join-Path $w 'campaign-plan.json') | ConvertFrom-Json -AsHashtable
    Assert-B1 ($cfg.id -ceq $plan.id) 'PLAN'
    # Only this in-memory shape is used to invoke the existing read-only baseline checks.
    $cfg.deadline=(Get-B1Time)+1800000
    Initialize-B1Scope
    $acct=(& $Gcloud config get-value account --quiet 2>$null|Out-String).Trim()
    Assert-B1 ($acct -and !$LASTEXITCODE) 'ACCOUNT'
    $token=(& $Gcloud auth print-access-token --quiet 2>$null|Out-String).Trim()
    Assert-B1 ($token -and !$LASTEXITCODE) 'AUTH'
    $cm='https://cloudresourcemanager.googleapis.com/v1/projects/'+$cfg.project
    $ce='https://compute.googleapis.com/compute/v1/projects/'+$cfg.project
    function Invoke-B1Cloud($Method,$Relative,$Body,[switch]$Optional) {
        Assert-B1 ($Method -ceq 'GET' -and !$Body -and $Relative -notmatch '\.\.|:|\\') 'READ_ONLY'
        $uri=if ($Relative) { $ce+'/'+$Relative } else { $ce }
        try { Read-EvidenceApi $uri }
        catch { if (!$Optional -or $_.Exception.Message -cne 'B1_API_404') { throw } }
    }
    $baseline=Get-B1Baseline $false
    Assert-B1Capacity
    $vm=Invoke-B1Cloud GET $instance
    $net=Invoke-B1Cloud GET $vpc
    $sub=$vm.networkInterfaces[0].subnetwork
    Assert-B1 ($net.selfLink -ceq ($prefix+$vpc) -and $sub.StartsWith($prefix+$regional+'/subnetworks/')) 'PROJECT'
    $permissions='compute.addresses.create compute.addresses.use compute.addresses.delete compute.addresses.get compute.targetInstances.create compute.targetInstances.get compute.targetInstances.delete compute.targetInstances.use compute.forwardingRules.create compute.forwardingRules.get compute.forwardingRules.delete compute.firewalls.create compute.firewalls.get compute.firewalls.update compute.firewalls.delete compute.networks.updatePolicy compute.networks.use compute.instances.use compute.instances.get compute.regionOperations.get compute.zoneOperations.get compute.globalOperations.get compute.instances.useReadOnly compute.networks.get compute.addresses.list compute.forwardingRules.list compute.targetInstances.list compute.globalOperations.list compute.zoneOperations.list compute.regionOperations.list compute.subnetworks.use compute.instances.list compute.regions.get compute.projects.get compute.firewalls.list compute.instances.getEffectiveFirewalls' -split ' '
    Assert-Granted ($cm+':testIamPermissions') $permissions
    Assert-Granted ($ce+'/'+$instance+'/testIamPermissions') @('compute.instances.use','compute.instances.get',
        'compute.instances.useReadOnly','compute.instances.getEffectiveFirewalls')
    Assert-Granted ($ce+'/'+$sub.Substring($prefix.Length)+'/testIamPermissions') @('compute.subnetworks.use','compute.subnetworks.get')
    $name='//compute.googleapis.com/projects/'+$cfg.project+'/'+$vpc
    $assets=Read-EvidenceApi ('https://cloudasset.googleapis.com/v1/projects/'+$cfg.project+
        '/effectiveIamPolicies:batchGet?names='+[Uri]::EscapeDataString($name))
    $result=$assets.policyResults[0]
    Assert-B1 ($result.fullResourceName -ceq $name) 'VPC'
    $roles=@($result.policies | ForEach-Object { $_.policy.bindings } | Where-Object {
        $_.members -contains ('user:'+$acct) -and !$_.condition -and $_.role -cmatch '^roles/[A-Za-z0-9.]+$'
    } | ForEach-Object { $_.role } | Sort-Object -Unique)
    $scope=@('compute.networks.get','compute.networks.use','compute.networks.updatePolicy')
    $granted=@()
    foreach ($role in $roles) {
        $definition=Read-EvidenceApi ('https://iam.googleapis.com/v1/'+$role)
        $granted+=@($definition.includedPermissions | Where-Object {$_ -in $scope})
    }
    foreach ($permission in $scope) { Assert-B1 ($granted -contains $permission) 'ROLE_REVIEW' }
    $project=Read-EvidenceApi $cm
    $deny='unverified'
    if (!$project.parent -and $project.projectNumber) {
        $parent=[uri]::EscapeDataString('cloudresourcemanager.googleapis.com/projects/'+$project.projectNumber)
        try {
            $d=Read-EvidenceApi ('https://iam.googleapis.com/v2/policies/'+$parent+'/denypolicies')
            $deny=if ($d.policies -or $d.nextPageToken) { 'manual-review' } else { 'none-listed' }
        } catch { $deny='unverified' }
    }
    Assert-B1 ($deny -ne 'manual-review') 'DENY_REVIEW'
    $result=[ordered]@{id=$cfg.id;principalHash=(Get-B1Hash $acct);resource=$net.selfLink;permissions=$scope
        checked=(Get-B1Time);networkId=$net.id;baseline=$baseline;projectPermissions=$permissions.Count
        instancePermissions=4;subnetPermissions=2;method='effectiveIamPolicies+unconditionalRoles+testIamPermissions'
        denyInventory=$deny;writeTested=$false}
    $out=Join-Path $w 'iam.evidence'
    $tmp=$out+'.'+[guid]::NewGuid().ToString('N')
    [IO.File]::WriteAllText($tmp,($result|ConvertTo-Json -Compress))
    [IO.File]::Move($tmp,$out,$true)
    "PASS production scope, unique tag, quotas, project $($permissions.Count), instance 4, subnet 2, VPC 3; deny inventory $deny"
} catch {
    $reason=$_.Exception.Message
    if ($reason -cnotmatch '^B1_[A-Z0-9_]+$') { $reason='PRIVATE_EVIDENCE_CHECK_FAILED' }
    [Console]::Error.WriteLine($reason)
    exit 1
} finally { $token=$null; $acct=$null; $assets=$null }
