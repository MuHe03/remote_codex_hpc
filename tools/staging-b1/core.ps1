#requires -Version 7.5
# Functions only. The Windows launcher supplies the private context and transport.
function Assert-B1($Condition,[string]$Code) {
    if (!$Condition) { throw "B1_$Code" }
}
function Get-B1Time { [DateTimeOffset]::UtcNow.ToUnixTimeMilliseconds() }
function Get-B1Hash([string]$Text) {
    [Convert]::ToHexStringLower([Security.Cryptography.SHA256]::HashData([Text.Encoding]::UTF8.GetBytes($Text)))
}
function Test-B1Public($Value) {
    if ($Value -isnot [string] -or $Value -notmatch '^\d{1,3}(\.\d{1,3}){3}$') { return $false }
    $ip = $null
    if (![Net.IPAddress]::TryParse($Value,[ref]$ip) -or $ip.ToString() -cne $Value) { return $false }
    $a,$b,$d,$last = $ip.GetAddressBytes()
    return !($a -in 0,10,127 -or $a -ge 224 -or ($a -eq 100 -and $b -in 64..127) -or
        ($a -eq 169 -and $b -eq 254) -or ($a -eq 172 -and $b -in 16..31) -or
        ($a -eq 192 -and ($b -in 0,168 -or ($b -eq 88 -and $d -eq 99))) -or
        ($a -eq 198 -and ($b -in 18,19 -or ($b -eq 51 -and $d -eq 100))) -or
        ($a -eq 203 -and $b -eq 0 -and $d -eq 113))
}
function Get-B1Sources {
    # Legacy single addresses are accepted only for pinned allowlist journals.
    if (!$cfg.Contains('sourcePolicy') -and (Test-B1Public $cfg.egress)) { return $cfg.egress+'/32' }
    Assert-B1 ($cfg.sourcePolicy -is [string] -and $cfg.egress -is [array]) 'EGRESS_REQUIRED'
    if ($cfg.sourcePolicy -ceq 'dynamic-mtls') {
        Assert-B1 ($cfg.egress.Count -eq 0) 'MIXED_POLICY'
        return '0.0.0.0/0'
    }
    Assert-B1 ($cfg.sourcePolicy -ceq 'allowlist' -and $cfg.egress.Count -in 1..8 -and
        @($cfg.egress | Sort-Object -Unique).Count -eq $cfg.egress.Count) 'EGRESS_REQUIRED'
    foreach ($ip in $cfg.egress) {
        Assert-B1 ((Test-B1Public $ip) -and $ip -cne $cfg.primary) 'EGRESS_REQUIRED'
        $ip+'/32'
    }
}
function Initialize-B1Scope {
    foreach ($field in 'id','project','vm','network','tag','primaryName','primary') {
        Assert-B1 ($cfg[$field] -is [string]) 'SCOPE_TYPE'
    }
    Assert-B1 ($cfg.id -cmatch '^lab-[a-f0-9]{12}$' -and $cfg.project -cmatch '^[a-z][a-z0-9-]{4,28}[a-z0-9]$') 'CONFIG'
    foreach ($field in 'vm','network','tag','primaryName') {
        Assert-B1 ($cfg[$field] -cmatch '^[a-z][a-z0-9-]{0,61}[a-z0-9]$') 'CONFIG'
    }
    Assert-B1 ($cfg.vmId -is [string] -and $cfg.vmId -cmatch '^[1-9]\d+$' -and
        $cfg.primaryId -is [string] -and $cfg.primaryId -cmatch '^[1-9]\d+$' -and
        (Test-B1Public $cfg.primary) -and $cfg.deadline -is [long]) 'PIN'
    $script:prefix = 'https://www.googleapis.com/compute/v1/projects/'+$cfg.project+'/'
    $script:regional = 'regions/us-west1'
    $script:zonal = 'zones/us-west1-b'
    $script:instance = "$zonal/instances/"+$cfg.vm
    $script:vpc = 'global/networks/'+$cfg.network
    $script:collections = [ordered]@{vip="$regional/addresses";deny='global/firewalls';allow='global/firewalls'
        target="$zonal/targetInstances";forward="$regional/forwardingRules"}
}
function Get-B1Name($Kind) { $cfg.id+'-'+$Kind }
function Get-B1Path($Kind) { $collections[$Kind]+'/'+(Get-B1Name $Kind) }
function Get-B1Spec($Kind) {
    $obj = [ordered]@{name=(Get-B1Name $Kind);description=$state.marker}
    switch ($Kind) {
        'vip' { $obj += @{networkTier='STANDARD';addressType='EXTERNAL';ipVersion='IPV4'} }
        'target' { $obj.instance=$prefix+$instance }
        'forward' {
            $obj += @{networkTier='STANDARD';loadBalancingScheme='EXTERNAL';IPAddress=$state.vip
                IPProtocol='TCP';portRange='443-443';target=($prefix+(Get-B1Path target))}
        }
        {$_ -in 'deny','allow'} {
            Assert-B1 ((Test-B1Public $state.vip) -and
                $state.vip -ne $cfg.primary -and $state.vip -notin $cfg.egress) 'ADDRESS'
            $obj += @{network=$prefix+$vpc;direction='INGRESS';targetTags=@($cfg.tag)
                destinationRanges=@($state.vip+'/32');disabled=$false}
            if ($Kind -eq 'allow') {
                $obj.priority=800
                $obj.sourceRanges=@(Get-B1Sources)
                $obj.allowed=@(@{IPProtocol='tcp';ports=@('443')})
            } else {
                $obj.priority=810
                $obj.sourceRanges=@('0.0.0.0/0')
                $obj.denied=@(@{IPProtocol='all'})
            }
        }
        default { throw 'B1_KIND' }
    }
    $obj
}
function Assert-B1Resource($Kind,$Item) {
    $spec = Get-B1Spec $Kind
    $rec = $state.items[$Kind]
    Assert-B1 ($Item -and $rec -and $Item.name -ceq $spec.name -and $Item.description -ceq $state.marker -and
        $Item.selfLink -ceq ($prefix+(Get-B1Path $Kind)) -and $Item.id -cmatch '^[1-9]\d+$' -and
        $Item.creationTimestamp -and $rec.owner -ceq $state.owner -and
        (!$rec.id -or ($rec.id -ceq $Item.id -and $rec.selfLink -ceq $Item.selfLink -and
        $rec.created -ceq $Item.creationTimestamp)) -and (!$rec.targetId -or $rec.targetId -ceq $Item.id)) 'OWNERSHIP'
    switch ($Kind) {
        vip {
            Assert-B1 ((Test-B1Public $Item.address) -and $Item.address -ne $cfg.primary -and $Item.address -notin $cfg.egress -and
                $Item.id -ne $cfg.primaryId -and (!$state.vip -or $state.vip -ceq $Item.address) -and
                $Item.addressType -ceq 'EXTERNAL' -and $Item.networkTier -ceq 'STANDARD') 'VIP'
        }
        target { Assert-B1 ($Item.instance -ceq $spec.instance) 'TARGET' }
        forward {
            Assert-B1 ($Item.target -ceq $spec.target -and $Item.IPAddress -ceq $state.vip -and
                $Item.networkTier -ceq 'STANDARD' -and $Item.IPProtocol -ceq 'TCP' -and
                $Item.portRange -in '443','443-443' -and $Item.loadBalancingScheme -ceq 'EXTERNAL' -and
                !$Item.allPorts -and !$Item.ports) 'FORWARD'
        }
        default {
            foreach ($field in 'network','direction','priority') {
                Assert-B1 ($Item[$field] -ceq $spec[$field]) 'SCOPE'
            }
            foreach ($field in 'sourceRanges','destinationRanges','targetTags') {
                Assert-B1 ($Item[$field].Count -eq $spec[$field].Count -and
                    !(Compare-Object -CaseSensitive $Item[$field] $spec[$field])) 'FILTER'
            }
            Assert-B1 (!$Item.disabled -and !$Item.sourceTags -and !$Item.sourceServiceAccounts -and
                !$Item.targetServiceAccounts) 'SELECTOR'
            if ($Kind -eq 'deny') {
                Assert-B1 (!$Item.allowed -and $Item.denied.Count -eq 1 -and
                    $Item.denied[0].IPProtocol -ceq 'all' -and !$Item.denied[0].ports) 'DENY'
            } else {
                Assert-B1 (!$Item.denied -and $Item.allowed.Count -eq 1 -and
                    $Item.allowed[0].IPProtocol -ceq 'tcp' -and $Item.allowed[0].ports.Count -eq 1 -and
                    $Item.allowed[0].ports[0] -ceq '443') 'ALLOW'
            }
        }
    }
}
function Test-B1Covers443($Rule) {
    foreach ($entry in @($Rule.allowed)+@($Rule.denied)) {
        if (!$entry) { continue }
        if ($entry.IPProtocol -eq 'all') { return $true }
        if ($entry.IPProtocol -notin 'tcp','6') { continue }
        if (!$entry.ports) { return $true }
        foreach ($range in $entry.ports) {
            $p = $range.Split('-')
            if ([int]$p[0] -le 443 -and [int]$p[-1] -ge 443) { return $true }
        }
    }
    return $false
}
function Get-B1Baseline([bool]$Protected) {
    $vm = Invoke-B1Cloud GET $instance
    $nic = $vm.networkInterfaces[0]
    $original = Invoke-B1Cloud GET ("$regional/addresses/"+$cfg.primaryName)
    Assert-B1 ($vm.status -ceq 'RUNNING' -and $vm.id -ceq $cfg.vmId -and $vm.selfLink -ceq ($prefix+$instance) -and
        $vm.networkInterfaces.Count -eq 1 -and $nic.name -ceq 'nic0' -and $nic.network -ceq ($prefix+$vpc) -and
        $vm.tags.items -ccontains $cfg.tag -and $nic.accessConfigs.Count -eq 1 -and
        $nic.accessConfigs[0].natIP -ceq $cfg.primary -and $original.address -ceq $cfg.primary -and
        $original.status -ceq 'IN_USE' -and $original.id -ceq $cfg.primaryId -and
        $original.networkTier -ceq 'STANDARD') 'PRODUCTION'
    $effective = Invoke-B1Cloud GET "$instance/getEffectiveFirewalls?networkInterface=nic0"
    Assert-B1 ($effective.firewalls -and !$effective.firewallPolicys -and
        !$effective.firewallPolicies -and !$effective.networkFirewallPolicies) 'POLICY_REVIEW'
    $seen = @{}
    $other = foreach ($r in ($effective.firewalls | Sort-Object name)) {
        if ($Protected -and $r.name -in (Get-B1Name allow),(Get-B1Name deny)) {
            $k = $r.name.Split('-')[-1]
            Assert-B1Resource $k $r
            $seen[$k]=$true
            continue
        }
        if (!$r.disabled -and $r.direction -eq 'INGRESS') {
            Assert-B1 ($r.priority -gt 810) 'PRIORITY'
            if (Test-B1Covers443 $r) {
                Assert-B1 ($r.destinationRanges.Count -eq 1 -and
                    $r.destinationRanges[0] -ceq ($nic.networkIP+'/32')) 'BROAD_443'
                if ($r.allowed) { $seen.production=$true }
            }
        }
        # Canonicalize map keys across API calls. Any unrelated rule change requires review.
        $fields = [ordered]@{}
        foreach ($key in ($r.Keys | Sort-Object)) { $fields[$key]=$r[$key] }
        $fields
    }
    Assert-B1 ($seen.production -and (!$Protected -or ($seen.allow -and $seen.deny))) 'EFFECTIVE'
    Get-B1Hash (ConvertTo-Json -InputObject @($vm.id,$nic.networkIP,$original.id,$other) -Depth 20 -Compress)
}
function Assert-B1Attached([bool]$Attached) {
    foreach ($kind in $collections.Keys) {
        $item = Invoke-B1Cloud GET (Get-B1Path $kind) -Optional
        if ($kind -eq 'forward' -and !$Attached) {
            Assert-B1 (!$item) 'UNEXPECTED_FORWARD'
            continue
        }
        Assert-B1Resource $kind $item
        if ($kind -eq 'vip') {
            if ($Attached) {
                Assert-B1 ($item.status -eq 'IN_USE' -and $item.users.Count -eq 1 -and
                    $item.users[0] -ceq ($prefix+(Get-B1Path forward))) 'ASSOCIATION'
            } else { Assert-B1 ($item.status -eq 'RESERVED' -and !$item.users) 'ASSOCIATION' }
        }
    }
    Assert-B1 ((Get-B1Baseline $true) -ceq $state.baseline) 'DRIFT'
}

function Assert-B1Capacity {
    $region = Invoke-B1Cloud GET $regional
    $projectInfo = Invoke-B1Cloud GET ''
    foreach ($metric in 'STATIC_ADDRESSES','IN_USE_ADDRESSES','EXTERNAL_PROTOCOL_FORWARDING_RULES','TARGET_INSTANCES') {
        $source = if ($metric -eq 'TARGET_INSTANCES') { $projectInfo } else { $region }
        $q = @($source.quotas | Where-Object metric -eq $metric)
        Assert-B1 ($q.Count -eq 1 -and $q[0].usage -lt $q[0].limit) 'QUOTA'
    }
    Assert-B1Tag
    Assert-B1NoRegionalRules
    foreach ($kind in $collections.Keys) {
        Assert-B1 (!(Invoke-B1Cloud GET (Get-B1Path $kind) -Optional)) 'NAME_TAKEN'
    }
    $list=Invoke-B1Cloud GET "$zonal/targetInstances"
    Assert-B1 (!$list.items -and !$list.nextPageToken) 'TARGET_INVENTORY'
}
function Assert-B1NoRegionalRules {
    $rules=Invoke-B1Cloud GET 'aggregated/forwardingRules'
    Assert-B1 ($rules.items -and !$rules.nextPageToken -and !$rules.unreachables) 'RULE_INVENTORY'
    foreach ($scope in $rules.items.Keys) {
        if ($scope -like 'regions/*') {
            Assert-B1 (!$rules.items[$scope].forwardingRules) 'REPLAN_COST'
        }
    }
}
function Assert-B1Tag {
    $vms = Invoke-B1Cloud GET 'aggregated/instances'
    Assert-B1 ($vms.items -and !$vms.nextPageToken -and !$vms.unreachables) 'INVENTORY'
    $tagged = @(
        foreach ($group in $vms.items.Values) {
            foreach ($candidate in $group.instances) {
                if ($candidate.tags.items -ccontains $cfg.tag) { $candidate.id }
            }
        }
    )
    Assert-B1 ($tagged.Count -eq 1 -and $tagged[0] -ceq $cfg.vmId) 'TAG_SCOPE'
}
function Assert-B1Evidence {
    $now = Get-B1Time
    $null=Get-B1Sources
    Assert-B1 ($cfg.primary -notin $cfg.egress) 'EGRESS_REQUIRED'
    Assert-B1 ($cfg.deadline -gt $now+600000 -and $cfg.deadline -le $now+3600000) 'DEADLINE'
    # Only accept an independently obtained, reviewed, resource-specific permission record.
    $review = $cfg.review
    Assert-B1 ($review.principalHash -ceq $owner -and $review.resource -ceq ($prefix+$vpc) -and
        $review.id -ceq $cfg.id -and $review.sourcePolicy -ceq $cfg.sourcePolicy -and
        (ConvertTo-Json -InputObject $review.egress -Compress) -ceq (ConvertTo-Json -InputObject $cfg.egress -Compress) -and
        $review.checked -is [long] -and $review.checked -le $now -and $review.checked -ge $now-3600000 -and
        $review.until -ge $cfg.deadline -and $review.permissions.Count -eq 3 -and
        ($review.permissions | Sort-Object) -join ',' -ceq 'compute.networks.get,compute.networks.updatePolicy,compute.networks.use' -and
        $review.siteEvidence -cmatch '^[a-f0-9]{64}$' -and $review.iamEvidence -cmatch '^[a-f0-9]{64}$' -and
        $review.alarmEvidence -cmatch '^[a-f0-9]{64}$') 'REVIEW_REQUIRED'
    foreach ($name in 'site','iam','alarm') {
        $evidencePath = Join-Path $inputRoot ($name+'.evidence')
        Assert-B1 ((Get-Item -LiteralPath $evidencePath).Length -gt 0 -and
            (Get-FileHash -LiteralPath $evidencePath -Algorithm SHA256).Hash -eq $review[$name+'Evidence']) 'EVIDENCE'
    }
}
function Wait-B1Operation($Op,$Kind) {
    $scope = $collections[$Kind].Substring(0,$collections[$Kind].LastIndexOf('/'))
    for ($i=0; $i -lt 36; $i++) {
        if ($Op.targetId -and !$state.items[$Kind].targetId) {
            $state.items[$Kind].targetId=[string]$Op.targetId
            Save-B1State
        }
        Assert-B1 ($Op.name -cmatch '^[a-z0-9-]+$' -and $Op.targetLink -ceq ($prefix+(Get-B1Path $Kind))) 'OPERATION'
        if ($Op.status -eq 'DONE') { Assert-B1 (!$Op.error) 'OPERATION_FAILED'; return }
        Start-Sleep -Seconds 2
        $Op=Invoke-B1Cloud GET ("$scope/operations/"+$Op.name)
    }
    throw 'B1_TIMEOUT'
}
function Register-B1Identity($Kind,$Item) {
    Assert-B1Resource $Kind $Item
    $rec = $state.items[$Kind]
    if (!$rec.id) {
        Assert-B1 ($rec.intent -and $rec.targetId -and $rec.targetId -ceq $Item.id) 'UNKNOWN_CREATE'
        $rec.id=[string]$Item.id
        $rec.selfLink=$Item.selfLink
        $rec.created=$Item.creationTimestamp
        if ($Kind -eq 'vip') { $state.vip=$Item.address }
        Save-B1State
    }
}
function Add-B1Object($Kind) {
    Assert-B1 ($collections.Contains($Kind) -and !$state.items[$Kind] -and
        (Get-B1Time) -lt $cfg.deadline-300000) 'NEW_ONLY'
    $spec=Get-B1Spec $Kind
    $rec = [ordered]@{intent=[guid]::NewGuid().ToString();owner=$owner;at=(Get-B1Time)}
    $state.items[$Kind]=$rec
    Save-B1State
    $op=Invoke-B1Cloud POST ($collections[$Kind]+'?requestId='+$rec.intent) $spec
    $rec.operation=$op.name
    $rec.targetId=[string]$op.targetId
    Save-B1State
    Wait-B1Operation $op $Kind
    $item=Invoke-B1Cloud GET (Get-B1Path $Kind)
    Register-B1Identity $Kind $item
}
function Install-B1Objects {
    foreach ($kind in 'vip','deny','allow','target') { Add-B1Object $kind }
    Assert-B1Attached $false
    $state.phase='protected'
    Save-B1State
}
function Connect-B1Forward {
    Assert-B1 ($state.phase -ceq 'protected') 'NOT_PROTECTED'
    Assert-B1Tag
    Assert-B1NoRegionalRules
    Assert-B1Attached $false
    Add-B1Object forward
    Assert-B1Attached $true
    $state.phase='attached'
    Save-B1State
}
function Remove-B1Objects {
    $state.phase='cleaning'
    Save-B1State
    foreach ($kind in 'forward','target','allow','deny','vip') {
        $rec=$state.items[$kind]
        $path=Get-B1Path $kind
        $item=Invoke-B1Cloud GET $path -Optional
        if (!$rec) { Assert-B1 (!$item) 'FOREIGN'; continue }
        if (!$rec.id -and !$rec.rejected -and !$rec.targetId) {
            # Recover a lost insert response by provider operation UUID, never by name alone.
            $scope=$collections[$kind].Substring(0,$collections[$kind].LastIndexOf('/'))
            Assert-B1 ($rec.intent -cmatch '^[a-f0-9-]{36}$') 'INTENT'
            $ops=Invoke-B1Cloud GET ("$scope/operations?filter=clientOperationId%20%3D%20"+$rec.intent)
            $found=@($ops.items | Where-Object {
                $_.clientOperationId -ceq $rec.intent -and $_.operationType -eq 'insert' -and
                $_.targetLink -ceq ($prefix+$path) -and $_.status -ceq 'DONE'
            })
            Assert-B1 (!$ops.nextPageToken -and $found.Count -eq 1) 'AMBIGUOUS'
            $rec.operation=$found[0].name
            if ($found[0].error) { $rec.rejected=$true }
            else { $rec.targetId=[string]$found[0].targetId }
            Save-B1State
        }
        if ($item) {
            Assert-B1 (!$rec.removed -and !$rec.rejected) 'REPLACED'
            Register-B1Identity $kind $item
            if ($kind -eq 'vip') { Assert-B1 (!$item.users -and $item.status -eq 'RESERVED') 'STILL_BOUND' }
            # Never drop a guard while the forwarding rule may exist.
            if ($kind -ne 'forward') {
                Assert-B1 (!(Invoke-B1Cloud GET (Get-B1Path forward) -Optional)) 'STILL_EXPOSED'
            }
            $rec.deleteIntent=[guid]::NewGuid().ToString()
            Save-B1State
            $current=Invoke-B1Cloud GET $path
            Assert-B1Resource $kind $current
            $op=Invoke-B1Cloud DELETE ($path+'?requestId='+$rec.deleteIntent)
            Assert-B1 ($op.targetId -ceq $rec.id) 'DELETE_ID'
            Wait-B1Operation $op $kind
            Assert-B1 (!(Invoke-B1Cloud GET $path -Optional)) 'DELETE_PENDING'
        } elseif (!$rec.id -and !$rec.rejected) {
            # No proof of completion. Never claim cleanup or delete an unrecorded replacement.
            Assert-B1 ($rec.operation -cmatch '^[a-z0-9-]+$') 'AMBIGUOUS'
            $scope=$collections[$kind].Substring(0,$collections[$kind].LastIndexOf('/'))
            $op=Invoke-B1Cloud GET ("$scope/operations/"+$rec.operation)
            Assert-B1 ($op.status -eq 'DONE' -and $op.error -and
                $op.targetLink -ceq ($prefix+$path)) 'AMBIGUOUS'
        }
        if (!$rec.removed) { $rec.removed=Get-B1Time; Save-B1State }
    }
    Test-B1Restored
    $state.phase='removed'
    Save-B1State
}
function Test-B1Restored {
    foreach ($kind in $collections.Keys) {
        Assert-B1 (!(Invoke-B1Cloud GET (Get-B1Path $kind) -Optional)) 'RESIDUAL'
    }
    Assert-B1NoRegionalRules
    Assert-B1 ((Get-B1Baseline $false) -ceq $state.baseline) 'RESTORE_DRIFT'
}
function Get-B1Proof {
    Assert-B1 ($state.phase -eq 'attached' -and (Get-B1Time) -lt $cfg.deadline) 'NOT_ATTACHED'
    Assert-B1Tag
    Assert-B1Attached $true
    [ordered]@{id=$cfg.id;primary=$cfg.primary;vip=$state.vip;sourcePolicy=$cfg.sourcePolicy;egress=$cfg.egress;port=443;tier='STANDARD'
        state='attached';addressId=$state.items.vip.id;forwardId=$state.items.forward.id;vmId=$cfg.vmId
        checked=(Get-B1Time);deadline=$cfg.deadline}
}
