# PowerShell 5.1. Forced command. Never inspect SSH_ORIGINAL_COMMAND.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
$WarningPreference = 'SilentlyContinue'
[Console]::OutputEncoding = [System.Text.UTF8Encoding]::new($false)
$env:PSModulePath = "$PSHOME\Modules"
function Read-Probe {
    $stream = [Console]::OpenStandardInput()
    $raw = [System.Text.StringBuilder]::new()
    for ($i=0; $i -lt 256; $i++) {
        $byte = $stream.ReadByte()
        if ($byte -eq 10) {
            $request = ConvertFrom-Json -InputObject ($raw.ToString())
            if ($request -isnot [PSCustomObject] -or @($request.PSObject.Properties).Count -ne 1 -or $request.op -isnot [string]) {
                throw 'invalid'
            }
            return $request.op
        }
        if ($byte -lt 0 -or $byte -gt 127) { throw 'invalid' }
        [void]$raw.Append([char]$byte)
    }
    throw 'invalid'
}
function Get-ProbeData([string]$Operation) {
    switch -CaseSensitive -Exact ($Operation) {
        'summary' {
            $os = Get-CimInstance -ClassName Win32_OperatingSystem -OperationTimeoutSec 4
            return @{
                ok=$true
                os=$os.Caption
                version=$os.Version
                available_mib=[int]($os.FreePhysicalMemory / 1024)
                total_mib=[int]($os.TotalVisibleMemorySize / 1024)
                uptime_s=[int64]([DateTime]::Now - $os.LastBootUpTime).TotalSeconds
            }
        }
        'disk' {
            $drive = [System.IO.DriveInfo]::new($env:SystemDrive)
            return @{ok=$true; total_mib=[int64]($drive.TotalSize / 1MB); free_mib=[int64]($drive.AvailableFreeSpace / 1MB)}
        }
        'processes' {
            $rows = @(Get-Process | Sort-Object -Property WorkingSet64 -Descending | Select-Object -First 20 | ForEach-Object {
                $name = $_.ProcessName
                @{pid=$_.Id; name=$name.Substring(0,[Math]::Min(64,$name.Length)); rss_kib=[int64]($_.WorkingSet64 / 1024)}
            })
            return @{ok=$true; rows=$rows; untrusted=$true}
        }
        'network' {
            $items = @([System.Net.NetworkInformation.NetworkInterface]::GetAllNetworkInterfaces() | Select-Object -First 48 | ForEach-Object {
                @{kind=$_.NetworkInterfaceType.ToString(); status=$_.OperationalStatus.ToString()}
            })
            return @{ok=$true; interfaces=$items}
        }
        'services' {
            $items = @{}
            foreach ($name in @('sshd','wuauserv','Dnscache','WinDefend','W32Time','Tailscale')) {
                $service = Get-Service -Name $name -ErrorAction SilentlyContinue
                $items[$name] = if ($null -eq $service) {'unavailable'} else {$service.Status.ToString()}
            }
            return @{ok=$true; services=$items}
        }
        default { return @{ok=$false;error='unsupported'} }
    }
}
try {
    $op = Read-Probe
    $response = Get-ProbeData $op
    [Console]::WriteLine((ConvertTo-Json -InputObject $response -Compress -Depth 5))
} catch {
    [Console]::WriteLine('{"ok":false,"error":"unavailable"}')
}
