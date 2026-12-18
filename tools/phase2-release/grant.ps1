#requires -Version 7.5
param([Parameter(Mandatory)][string]$Workspace,[switch]$Issue)
$ErrorActionPreference='Stop'
$cli=Join-Path $PSScriptRoot 'grant.cjs'
$node=(Get-Command node.exe -CommandType Application).Source
if ($env:NODE_OPTIONS -or $env:NODE_PATH) { throw 'Unsafe environment' }
$plan=& $node $cli $Workspace plan
if ($LASTEXITCODE -or $plan -cnotmatch '^([a-z-]+) [0-9]+ [0-9]+ ([a-f0-9]{64})$') { throw 'Refused' }
$scope=$Matches[1]
$digest=$Matches[2]
$plan
if (!$Issue) { return }
$dir=Get-Item -LiteralPath $Workspace
$acl=Get-Acl -LiteralPath $dir.FullName
$sid=[Security.Principal.WindowsIdentity]::GetCurrent().User.Value
if ($dir.LinkType -or $dir.Parent.FullName -cne (Join-Path $env:LOCALAPPDATA 'RelayProductionAuthority') -or
    $acl.GetOwner([Security.Principal.SecurityIdentifier]).Value -cne $sid -or
    ($acl.Access | Where-Object {$_.AccessControlType -eq 'Allow' -and $_.IdentityReference.Translate([Security.Principal.SecurityIdentifier]).Value -ne $sid})) { throw 'Private owner-only folder required' }
if ((Read-Host 'Type the reviewed scope and decision digest separated by one space') -cne "$scope $digest") {throw 'Cancelled'}
$pass=Read-Host 'Production approver passphrase' -AsSecureString
$p=[Diagnostics.ProcessStartInfo]::new($node)
$p.UseShellExecute=$false
$p.RedirectStandardInput=$true
$p.StandardInputEncoding=[Text.UTF8Encoding]::new($false)
foreach($a in $cli,$dir.FullName,'issue'){$p.ArgumentList.Add($a)}
$child=[Diagnostics.Process]::Start($p)
try {
    $child.StandardInput.NewLine=[char]10
    $child.StandardInput.WriteLine($digest)
    $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($pass)
    try {
        for($i=0;$i -lt $pass.Length;$i++){
            $child.StandardInput.Write([char]([Runtime.InteropServices.Marshal]::ReadInt16($ptr,2*$i) -band 65535))
        }
    } finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr) }
} finally { $pass.Dispose();$child.StandardInput.Close() }
$child.WaitForExit()
if ($child.ExitCode) {throw 'Check local ledger before retry'}
