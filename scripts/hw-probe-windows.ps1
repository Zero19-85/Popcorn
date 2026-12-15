# SPDX-License-Identifier: GPL-2.0-only
#
# Aetherion hardware probe, Windows collector (bundle schema aetherion-hw-probe/1,
# docs/hw-probe.md). Read-only: it reads firmware tables, PnP properties, adapter
# settings and two registry values, and writes only into the bundle folder.
# Nothing leaves the machine.
#
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File hw-probe-windows.ps1 [-Out DIR]
#
# Run it elevated (some adapter and DMA-protection queries need it); from WSL:
#   powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w scripts/hw-probe-windows.ps1)" \
#       -Out "$(wslpath -w ~/hw-probe)"
# The bundle is DIR\hw-probe-<UTC>-windows. Windows PowerShell 5.1, no modules
# beyond the in-box ones.

param([string]$Out = (Join-Path (Get-Location) 'hw-probe'))

$ErrorActionPreference = 'Continue'
$FormatEnumerationLimit = -1

$Schema = 'aetherion-hw-probe/1'
# Devices Aetherion bring-up cares about: vendor-device -> label.
$Targets = [ordered]@{
    '10ec-8125' = 'Realtek RTL8125 2.5GbE'
    '10ec-8922' = 'Realtek RTL8922AE Wi-Fi 7'
    '10de-2f04' = 'NVIDIA RTX 5070'
}
# Raw ACPI tables (Linux file names in /sys/firmware/acpi/tables).
$AcpiTables = @('IVRS', 'DMAR', 'APIC', 'MCFG', 'FACP', 'HPET', 'TPM2')

$utc = [DateTime]::UtcNow
$Bundle = Join-Path $Out ('hw-probe-{0}-windows' -f $utc.ToString('yyyyMMddTHHmmssZ'))
$null = New-Item -ItemType Directory -Force -Path $Bundle
$Notes = New-Object System.Collections.Generic.List[string]
$Utf8 = New-Object System.Text.UTF8Encoding $false

function Save([string]$rel, [string]$text) {
    $path = Join-Path $Bundle $rel
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $path)
    [IO.File]::WriteAllText($path, ($text -replace "`r`n", "`n"), $Utf8)
}
function SaveBytes([string]$rel, [byte[]]$bytes) {
    $path = Join-Path $Bundle $rel
    $null = New-Item -ItemType Directory -Force -Path (Split-Path $path)
    [IO.File]::WriteAllBytes($path, $bytes)
}
function Text($obj) { ($obj | Out-String -Width 4096).TrimEnd() + "`n" }
function Attempt([string]$what, [scriptblock]$body) {
    try { & $body } catch { $Notes.Add("$what failed: $($_.Exception.Message)") }
}

# --- ACPI: GetSystemFirmwareTable('ACPI', <signature as little-endian DWORD>) ---
Add-Type -TypeDefinition @'
using System;
using System.Runtime.InteropServices;
public static class AetherionFw {
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint EnumSystemFirmwareTables(uint provider, byte[] buf, uint size);
    [DllImport("kernel32.dll", SetLastError = true)]
    static extern uint GetSystemFirmwareTable(uint provider, uint id, byte[] buf, uint size);
    // 'ACPI' as the provider signature ('A' in the high byte).
    public const uint ACPI = 0x41435049;
    public static uint Id(string sig) {
        byte[] b = System.Text.Encoding.ASCII.GetBytes(sig);
        return BitConverter.ToUInt32(b, 0);
    }
    public static byte[] Get(string sig) {
        uint n = GetSystemFirmwareTable(ACPI, Id(sig), null, 0);
        if (n == 0) return null;
        byte[] b = new byte[n];
        return GetSystemFirmwareTable(ACPI, Id(sig), b, n) == n ? b : null;
    }
    public static string[] List() {
        uint n = EnumSystemFirmwareTables(ACPI, null, 0);
        if (n == 0) return new string[0];
        byte[] b = new byte[n];
        EnumSystemFirmwareTables(ACPI, b, n);
        string[] r = new string[n / 4];
        for (int i = 0; i < r.Length; i++) r[i] = System.Text.Encoding.ASCII.GetString(b, i * 4, 4);
        return r;
    }
}
'@

Attempt 'ACPI table list' {
    $list = [AetherionFw]::List()
    Save 'acpi/tables.txt' (($list | Sort-Object) -join "`n")
}
foreach ($sig in $AcpiTables) {
    Attempt "ACPI $sig" {
        $b = [AetherionFw]::Get($sig)
        if ($null -eq $b) { $Notes.Add("acpi/$sig absent"); return }
        $head = [Text.Encoding]::ASCII.GetString($b, 0, 4)
        $len = [BitConverter]::ToUInt32($b, 4)
        $sum = 0; foreach ($x in $b) { $sum = ($sum + $x) -band 0xff }
        if ($head -ne $sig -or $len -ne $b.Length -or $sum -ne 0) {
            $Notes.Add("acpi/$sig suspicious: signature '$head', length $len of $($b.Length), checksum residue $sum")
        }
        SaveBytes "acpi/$sig.bin" $b
    }
}

# --- System identity (no serial numbers) ---
Attempt 'system' {
    $cpu = Get-CimInstance Win32_Processor | Select-Object -First 1
    $board = Get-CimInstance Win32_BaseBoard
    $bios = Get-CimInstance Win32_BIOS
    $os = Get-CimInstance Win32_OperatingSystem
    Save 'system.txt' (Text ([ordered]@{
        cpu            = $cpu.Name.Trim()
        cpu_cores      = $cpu.NumberOfCores
        cpu_threads    = $cpu.NumberOfLogicalProcessors
        board          = "$($board.Manufacturer) $($board.Product) $($board.Version)"
        bios           = "$($bios.Manufacturer) $($bios.SMBIOSBIOSVersion) ($($bios.ReleaseDate))"
        bios_versions  = ($bios.BIOSVersion -join ' | ')
        os             = "$($os.Caption) $($os.Version) build $($os.BuildNumber)"
    } | Format-Table -HideTableHeaders -AutoSize))
}

# --- PCI functions ---
$pci = @()
Attempt 'PCI list' {
    $keys = 'DEVPKEY_Device_LocationInfo', 'DEVPKEY_Device_Service', 'DEVPKEY_Device_DriverVersion'
    $script:pci = Get-PnpDevice -PresentOnly | Where-Object { $_.InstanceId -like 'PCI\VEN_*' } | ForEach-Object {
        $id = $_.InstanceId
        $p = @{}
        Get-PnpDeviceProperty -InstanceId $id -KeyName $keys -ErrorAction SilentlyContinue |
            ForEach-Object { $p[$_.KeyName] = $_.Data }
        $m = [regex]::Match($id, 'VEN_([0-9A-F]{4})&DEV_([0-9A-F]{4})&SUBSYS_([0-9A-F]{8})&REV_([0-9A-F]{2})')
        [pscustomobject]@{
            Id       = ('{0}-{1}' -f $m.Groups[1].Value, $m.Groups[2].Value).ToLower()
            Subsys   = $m.Groups[3].Value.ToLower()
            Rev      = $m.Groups[4].Value.ToLower()
            Class    = $_.Class
            Status   = $_.Status
            Location = $p['DEVPKEY_Device_LocationInfo']
            Service  = $p['DEVPKEY_Device_Service']
            Driver   = $p['DEVPKEY_Device_DriverVersion']
            Name     = $_.FriendlyName
            Instance = $id
        }
    }
    Save 'pci/devices.txt' (Text ($pci | Sort-Object Location | Format-Table -AutoSize Id, Subsys, Rev, Class, Status, Location, Service, Driver, Name))
}

# --- Target devices: every PnP property, and the network adapter's view ---
foreach ($t in $Targets.Keys) {
    $devs = @($pci | Where-Object { $_.Id -eq $t })
    if ($devs.Count -eq 0) { $Notes.Add("pci/$t ($($Targets[$t])) not present"); continue }
    $i = 0
    foreach ($d in $devs) {
        $dir = if ($devs.Count -gt 1) { "pci/$t.$i" } else { "pci/$t" }
        $i++
        Attempt "$t properties" {
            $props = Get-PnpDeviceProperty -InstanceId $d.Instance -ErrorAction SilentlyContinue |
                Sort-Object KeyName | ForEach-Object {
                    $v = if ($_.Data -is [array]) { $_.Data -join ', ' } else { "$($_.Data)" }
                    '{0} = {1}' -f $_.KeyName, $v
                }
            Save "$dir/windows-properties.txt" (($props -join "`n") + "`n")
        }
        $nic = Get-NetAdapter -IncludeHidden -ErrorAction SilentlyContinue |
            Where-Object { $_.PnPDeviceID -eq $d.Instance } | Select-Object -First 1
        if ($null -eq $nic) { continue }
        Attempt "$t adapter" {
            $s = Text ($nic | Format-List Name, InterfaceDescription, Status, MediaConnectionState, LinkSpeed,
                    FullDuplex, MacAddress, MtuSize, DriverProvider, DriverVersionString, DriverDate,
                    NdisVersion, ComponentID)
            $s += "--- hardware info`n" + (Text (Get-NetAdapterHardwareInfo -Name $nic.Name -IncludeHidden -ErrorAction SilentlyContinue |
                    Format-List Segment, Bus, Device, Function, SlotNumber, NumaNode, PciExpressVersion,
                    PciExpressCurrentLinkSpeedEncoded, PciExpressCurrentLinkWidth, PciExpressMaxLinkSpeedEncoded,
                    PciExpressMaxLinkWidth, InterruptModeration, MsiXEnabled, MsiInterrupts))
            $s += "--- power management (WoL)`n" + (Text (Get-NetAdapterPowerManagement -Name $nic.Name -IncludeHidden -ErrorAction SilentlyContinue | Format-List *))
            $s += "--- advanced properties (EEE, WoL, offloads, ASPM where the driver exposes it)`n"
            $s += Text (Get-NetAdapterAdvancedProperty -Name $nic.Name -AllProperties -IncludeHidden -ErrorAction SilentlyContinue |
                    Sort-Object RegistryKeyword | Format-Table -AutoSize DisplayName, DisplayValue, RegistryKeyword, RegistryValue)
            Save "$dir/windows-adapter.txt" $s
        }
    }
}

# --- Power state that leaks into a bare-metal boot (Fast Startup = hybrid shutdown) ---
Attempt 'power' {
    $hb = (Get-ItemProperty 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager\Power' -ErrorAction SilentlyContinue).HiberbootEnabled
    $s = "fast_startup (HiberbootEnabled) = $hb`n"
    $s += "--- powercfg /a`n" + ((& powercfg.exe /a) -join "`n") + "`n"
    Save 'firmware/power.txt' $s
}
Attempt 'DMA protection' {
    $dg = Get-CimInstance -Namespace root\Microsoft\Windows\DeviceGuard -ClassName Win32_DeviceGuard -ErrorAction Stop
    $s = Text ($dg | Format-List AvailableSecurityProperties, RequiredSecurityProperties, SecurityServicesConfigured,
            SecurityServicesRunning, VirtualizationBasedSecurityStatus)
    $s += "(AvailableSecurityProperties: 1 hypervisor, 2 Secure Boot, 3 DMA protection, 4 Secure Memory Overwrite, 5 NX, 6 SMM mitigations, 7 MBEC/GMET, 8 APIC virtualization)`n"
    $dma = Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\Kernel DMA Protection' -ErrorAction SilentlyContinue
    if ($dma) { $s += "--- Kernel DMA Protection policy`n" + (Text ($dma | Format-List DeviceEnumerationPolicy)) }
    Save 'iommu/windows-dma-protection.txt' $s
}

# --- USB / HID (Track 3) ---
Attempt 'USB' {
    Save 'usb/devices.txt' (Text (Get-PnpDevice -PresentOnly -ErrorAction SilentlyContinue |
        Where-Object { $_.InstanceId -like 'USB\*' -or $_.InstanceId -like 'HID\*' } |
        Sort-Object InstanceId | Format-Table -AutoSize Class, Status, FriendlyName, InstanceId))
}

# --- MANIFEST (written last: covers every file) ---
$admin = ([Security.Principal.WindowsPrincipal][Security.Principal.WindowsIdentity]::GetCurrent()).IsInRole(
    [Security.Principal.WindowsBuiltInRole]::Administrator)
if (-not $admin) { $Notes.Add('not elevated: adapter hardware info and DMA-protection queries may be incomplete') }
$m = @("schema = $Schema", 'collector = windows', "utc = $($utc.ToString('yyyy-MM-ddTHH:mm:ssZ'))",
    "elevated = $admin", "powershell = $($PSVersionTable.PSVersion)")
foreach ($n in $Notes) { $m += "note = $n" }
Get-ChildItem -Recurse -File $Bundle | Sort-Object FullName | ForEach-Object {
    $rel = $_.FullName.Substring($Bundle.Length + 1) -replace '\\', '/'
    $h = (Get-FileHash -Algorithm SHA256 $_.FullName).Hash.ToLower()
    $m += "file = $h $($_.Length) $rel"
}
Save 'MANIFEST.txt' (($m -join "`n") + "`n")
Write-Output $Bundle
