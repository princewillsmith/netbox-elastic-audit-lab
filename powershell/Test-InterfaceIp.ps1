<#
.SYNOPSIS
    PowerShell version of the interface_ip check: every IP that NetBox assigns
    to a device interface must be configured on that interface.

.DESCRIPTION
    Same logic as audit/checks.py (interface_ip), written for Windows-based ops
    teams that run checks from PowerShell. Reads NetBox over the REST API with
    Invoke-RestMethod, follows pagination, parses the running-config snapshot
    and outputs one object per check. Exit code 1 if any check fails.

.EXAMPLE
    $env:NETBOX_TOKEN = 'nbt_xxx.yyy'
    ./powershell/Test-InterfaceIp.ps1 -NetBoxUrl http://localhost:8000 -ConfigDir ./configs
#>
[CmdletBinding()]
param(
    [Parameter(Mandatory)] [string] $NetBoxUrl,
    [string] $Token = $env:NETBOX_TOKEN,
    [string] $ConfigDir = './configs',
    [string] $Status = 'active'
)

Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'

if (-not $Token) { throw 'Set -Token or $env:NETBOX_TOKEN' }

$scheme  = if ($Token.StartsWith('nbt_')) { 'Bearer' } else { 'Token' }
$headers = @{ Authorization = "$scheme $Token"; Accept = 'application/json' }
$base    = [Uri]$NetBoxUrl.TrimEnd('/')

function Get-NetBoxAll {
    param([string] $Path, [hashtable] $Query = @{})
    $Query['limit'] = 100
    $qs  = ($Query.GetEnumerator() | ForEach-Object { "$($_.Key)=$([Uri]::EscapeDataString([string]$_.Value))" }) -join '&'
    $url = "$($base.AbsoluteUri.TrimEnd('/'))/api/$Path/?$qs"
    $all = [System.Collections.Generic.List[object]]::new()
    while ($url) {
        $page = Invoke-RestMethod -Uri $url -Headers $headers -Method Get -TimeoutSec 10
        foreach ($r in $page.results) { $all.Add($r) }
        if ($page.next) {
            # keep our own host: NetBox behind a proxy can return the wrong one
            $n   = [Uri]$page.next
            $url = "$($base.Scheme)://$($base.Authority)$($n.PathAndQuery)"
        } else { $url = $null }
    }
    return $all
}

function Get-ConfigIps {
    # returns @{ eth1 = @('10.1.12.2/29'); ... }
    param([string] $File)
    $map = @{}; $current = $null
    foreach ($line in Get-Content -LiteralPath $File) {
        if ($line -match '^interface\s+(\S+)') { $current = $Matches[1]; $map[$current] = @(); continue }
        if ($line -match '^\S') { $current = $null; continue }
        if ($current -and $line -match '^\s+ip address\s+(\d+\.\d+\.\d+\.\d+)/(\d+)') {
            $map[$current] += "$($Matches[1])/$($Matches[2])"
        }
    }
    return $map
}

$results = [System.Collections.Generic.List[object]]::new()

foreach ($dev in Get-NetBoxAll -Path 'dcim/devices' -Query @{ status = $Status }) {
    $file = Join-Path $ConfigDir "$($dev.name).conf"
    if (-not (Test-Path -LiteralPath $file)) {
        $results.Add([pscustomobject]@{ Device = $dev.name; Interface = '-'; Expected = 'config file'; Actual = 'missing'; Status = 'fail' })
        continue
    }
    $running = Get-ConfigIps -File $file
    foreach ($ip in Get-NetBoxAll -Path 'ipam/ip-addresses' -Query @{ device_id = $dev.id }) {
        if ($ip.assigned_object_type -ne 'dcim.interface') { continue }
        $ifName = $ip.assigned_object.name
        # wrap in @() so an empty result stays an array (not $null) under StrictMode
        $have   = @(if ($running.ContainsKey($ifName)) { $running[$ifName] })
        $ok     = $have -contains $ip.address
        $results.Add([pscustomobject]@{
            Device    = $dev.name
            Interface = $ifName
            Expected  = $ip.address
            Actual    = if ($have.Count) { $have -join ', ' } else { 'none' }
            Status    = if ($ok) { 'pass' } else { 'fail' }
        })
    }
}

$results | Format-Table -AutoSize | Out-String -Width 200 | Write-Host
$failed = @($results | Where-Object Status -eq 'fail')
Write-Host ("{0} checks, {1} failed" -f $results.Count, $failed.Count)
if ($failed.Count) { exit 1 } else { exit 0 }
