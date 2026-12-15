# Hardware probe bundles (`aetherion-hw-probe/1`)

Aetherion's bare-metal bring-up is checked against ground truth from the same machine under other
operating systems. WSL2 cannot read the host's PCIe config space or `/sys/firmware/acpi/tables`,
so the facts come from three collectors. Each one writes one **bundle** folder with the same
layout, and the bundles can be diffed against each other:

| Collector | Runs on | Writes |
|-----------|---------|--------|
| `windows` | Windows on the target machine: `scripts/hw-probe-windows.ps1` (elevated PowerShell 5.1, or `powershell.exe` from WSL) | `hw-probe-<UTC>-windows/` |
| `linux` | A Linux live USB on the target machine: `sudo bash scripts/hw-probe-linux.sh [-o DIR]` (bash + coreutils; lspci / lsusb / ethtool when present) | `hw-probe-<UTC>-linux/` |
| `aetherion` | Aetherion on bare metal: the Sovereign OS `--dev-probe` flight recorder's `SOVLOGS` partition (see the last section) | `hw-probe-<UTC>-aetherion/` |

From WSL:

```sh
powershell.exe -NoProfile -ExecutionPolicy Bypass -File "$(wslpath -w scripts/hw-probe-windows.ps1)" \
    -Out "$(wslpath -w ~/hw-probe)"
```

For the live USB, add `amd_iommu_dump=1` to the kernel command line. Linux then logs every IVHD
device entry, aliases included, and they land in `log/kernel-match.txt`.

Both scripts are read-only. They read firmware tables, sysfs, PnP properties, adapter settings and
the kernel log. They never mount, unbind, rescan or write a device, and they touch no disk, so the
internal Windows NVMe stays untouched. They write only into the bundle, and nothing leaves the
machine. A bundle holds MAC addresses and the board identity, but no serial numbers and never
`MSDM`, which holds the Windows product key. Keep bundles out of the repository: `/hw-probe/` is
git-ignored, and the default output is `~/hw-probe`.

## Layout

The same fact sits at the same path in every collector's bundle. Paths marked with a collector
exist only for that one.

```
MANIFEST.txt                 key = value lines, written last:
                               schema = aetherion-hw-probe/1
                               collector = windows | linux | aetherion
                               utc = <ISO 8601>, elevated = True | False, kernel / powershell = <version>
                               note = <what was absent, unreadable or failed> (repeated)
                               file = <sha256> <bytes> <path> (one per file, sorted)
system.txt                   cpu, cpu_cores, cpu_threads, board, bios, os (+ linux: x2apic in CPUID)
acpi/tables.txt              signatures present
acpi/<SIG>.bin               raw tables, byte for byte: IVRS DMAR APIC MCFG FACP HPET TPM2
pci/devices.txt              one line per function: Id (vvvv-dddd) Subsys (ddddvvvv) Rev Class Location Service
pci/<vvvv-dddd>[.n]/         each target: 10ec-8125 (RTL8125), 10ec-8922 (RTL8922AE), 10de-2f04 (RTX 5070)
    windows-properties.txt     every PnP property
    windows-adapter.txt        NetAdapter: driver, link, hardware info (BDF, PCIe link), WoL, advanced
                               properties (EEE, ASPM, WoL link speed)
    config.bin                 linux: raw config space (4 KiB as root)
    upstream-config.bin        linux: the upstream port's config space (Aetherion clears ASPM there too)
    lspci-vvv.txt              linux: lspci -Dnnvvv -xxxx; upstream-lspci-vvv.txt for the port
    linux-sysfs.txt            linux: driver, irq, msi_irqs, link speed/width, ASPM link attributes, BARs
    linux-adapter.txt          linux: interface, ethtool (link, -i, --show-eee, -c, -S)
pci/lspci-Dnnvvv.txt         linux: every function (+ lspci-tree.txt, aspm-policy.txt)
log/kernel.txt               the kernel log (Linux dmesg; Aetherion's boot log)
log/kernel-match.txt         lines matching, case-insensitive (grep -Ei):
                               r8169|r8125|rtl8125|realtek|bring-up|amd-vi|amd_iommu|ivrs|ivhd|dmar|iommu|aspm|x2apic|xhci
                               (rtl8125 and bring-up: Aetherion's driver name and its `bring-up:` line)
iommu/                       linux: cmdline.txt, groups.txt, <unit>.txt; windows: windows-dma-protection.txt
firmware/power.txt           windows: Fast Startup (HiberbootEnabled), powercfg /a; linux: EFI, Secure Boot, sleep states
usb/devices.txt              USB and HID devices (+ linux: lsusb-tree.txt, lsusb-vvv.txt)
hid/<device>.rdesc           linux: raw HID report descriptors (+ <device>.debugfs.txt when debugfs is mounted)
```

Quick diffs:

```sh
diff <(grep '^file = .* acpi/' A/MANIFEST.txt | cut -d' ' -f3,5) <(grep '^file = .* acpi/' B/MANIFEST.txt | cut -d' ' -f3,5)
cmp A/acpi/IVRS.bin B/acpi/IVRS.bin
```

Windows reads ACPI tables with `GetSystemFirmwareTable('ACPI', id)`. The id is the signature read
as a little-endian DWORD: `IVRS` is 0x53525649, which prints as 'SRVI'. The bytes are the same as
Linux's `/sys/firmware/acpi/tables/<SIG>`, and the scripts check the signature, length and
checksum.

## The `aetherion` collector

The Sovereign OS `--dev-probe` image records an Aetherion boot onto its `SOVLOGS` partition.
Those files should follow this layout, so they diff against the Windows and Linux bundles:

- `MANIFEST.txt` with `collector = aetherion`.
- `log/kernel.txt`: the boot log.
- `log/kernel-match.txt`: the same filter as above.
- `inventory.txt`: the inventory screen, including the RTL8125's `bring-up:` line.
- `acpi/<SIG>.bin`: the tables Aetherion copied.
- `pci/devices.txt`: the same columns as the other collectors.

Until Ring 3 can write USB storage (Sovereign OS PUI-26), the flight recorder keeps its record in
the RAM root, and `SOVLOGS` holds placeholders.
