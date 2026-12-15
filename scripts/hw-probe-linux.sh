#!/usr/bin/env bash
# SPDX-License-Identifier: GPL-2.0-only
#
# Aetherion hardware probe, Linux collector (bundle schema aetherion-hw-probe/1,
# docs/hw-probe.md). Run it from a Linux live USB on the bare-metal machine:
#
#   sudo bash hw-probe-linux.sh [-o DIR]      # bundle: DIR/hw-probe-<UTC>-linux
#
# Read-only: it reads sysfs, the kernel log and (when installed) lspci, lsusb
# and ethtool, and writes only into the bundle folder. It never mounts,
# unbinds, rescans or writes a device; no disk is touched. Nothing leaves the
# machine. Needs only bash and coreutils; pciutils / usbutils / ethtool add
# detail when present. Run as root: unprivileged reads get 64 bytes of PCI
# config space, no ACPI tables and maybe no kernel log.
#
# For Linux's view of the IVRS device entries (aliases included), boot the
# live USB with `amd_iommu_dump=1` on the kernel command line.

set -u
export LC_ALL=C

out=./hw-probe
while getopts "o:h" opt; do
    case $opt in
    o) out=$OPTARG ;;
    *) sed -n '4,17p' "$0"; exit 2 ;;
    esac
done

SCHEMA=aetherion-hw-probe/1
# Devices Aetherion bring-up cares about (vendor-device): RTL8125, RTL8922AE
# Wi-Fi 7, RTX 5070.
TARGETS="10ec-8125 10ec-8922 10de-2f04"
# Raw ACPI tables. Never MSDM (it holds the Windows product key).
ACPI_TABLES="IVRS DMAR APIC MCFG FACP HPET TPM2"
MATCH='r8169|r8125|rtl8125|realtek|bring-up|amd-vi|amd_iommu|ivrs|ivhd|dmar|iommu|aspm|x2apic|xhci'

utc=$(date -u +%Y%m%dT%H%M%SZ)
bundle="$out/hw-probe-$utc-linux"
mkdir -p "$bundle" || exit 1
notes=()
note() { notes+=("$*"); }
has() { command -v "$1" >/dev/null 2>&1; }
# save REL < text
save() { mkdir -p "$(dirname "$bundle/$1")" && cat >"$bundle/$1"; }
rd() { cat "$1" 2>/dev/null | tr -d '\n'; }

[ "$(id -u)" = 0 ] && elevated=True || { elevated=False; note "not root: ACPI tables, full config space and the kernel log may be missing"; }

# --- ACPI ---
if [ -d /sys/firmware/acpi/tables ]; then
    ls /sys/firmware/acpi/tables | grep -v '^dynamic$\|^data$' | sort | save acpi/tables.txt
    for sig in $ACPI_TABLES; do
        if [ -r "/sys/firmware/acpi/tables/$sig" ]; then
            mkdir -p "$bundle/acpi" && cat "/sys/firmware/acpi/tables/$sig" >"$bundle/acpi/$sig.bin"
        elif [ -e "/sys/firmware/acpi/tables/$sig" ]; then
            note "acpi/$sig unreadable"
        else
            note "acpi/$sig absent"
        fi
    done
else
    note "no /sys/firmware/acpi/tables"
fi

# --- System identity (no serial numbers) ---
{
    printf '%-14s%s\n' cpu "$(grep -m1 '^model name' /proc/cpuinfo | sed 's/.*: //')"
    printf '%-14s%s\n' cpu_cores "$(grep -m1 '^cpu cores' /proc/cpuinfo | sed 's/.*: //')"
    printf '%-14s%s\n' cpu_threads "$(grep -c '^processor' /proc/cpuinfo)"
    printf '%-14s%s\n' board "$(rd /sys/class/dmi/id/board_vendor) $(rd /sys/class/dmi/id/board_name) $(rd /sys/class/dmi/id/board_version)"
    printf '%-14s%s\n' bios "$(rd /sys/class/dmi/id/bios_vendor) $(rd /sys/class/dmi/id/bios_version) ($(rd /sys/class/dmi/id/bios_date))"
    printf '%-14s%s\n' os "$(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-?}") kernel $(uname -r)"
    printf '%-14s%s\n' x2apic "$(grep -qw x2apic /proc/cpuinfo && echo 'in CPUID' || echo 'not in CPUID')"
} | save system.txt

# --- PCI: one line per function (same columns as the Windows collector) ---
{
    printf '%-10s %-9s %-3s %-6s %-14s %s\n' Id Subsys Rev Class Location Service
    for d in /sys/bus/pci/devices/*; do
        v=$(rd "$d/vendor"); dv=$(rd "$d/device")
        sv=$(rd "$d/subsystem_vendor"); sd=$(rd "$d/subsystem_device")
        drv=$(basename "$(readlink "$d/driver" 2>/dev/null)" 2>/dev/null)
        printf '%-10s %-9s %-3s %-6s %-14s %s\n' "${v#0x}-${dv#0x}" "${sd#0x}${sv#0x}" "$(rd "$d/revision" | sed 's/0x//')" \
            "$(rd "$d/class" | sed 's/0x//; s/..$//')" "$(basename "$d")" "${drv:--}"
    done
} | save pci/devices.txt
if has lspci; then
    lspci -Dnnvvv 2>&1 | save pci/lspci-Dnnvvv.txt
    lspci -Dtv 2>&1 | save pci/lspci-tree.txt
else
    note "lspci missing: pci/<id>/config.bin is the ground truth (decode offline)"
fi

# --- Target devices: config space, BARs, interrupts, driver, upstream port ---
for t in $TARGETS; do
    found=0
    for d in /sys/bus/pci/devices/*; do
        v=$(rd "$d/vendor"); dv=$(rd "$d/device")
        [ "${v#0x}-${dv#0x}" = "$t" ] || continue
        bdf=$(basename "$d")
        dir="pci/$t"; [ $found -gt 0 ] && dir="pci/$t.$found"
        found=$((found + 1))
        mkdir -p "$bundle/$dir"
        cat "$d/config" >"$bundle/$dir/config.bin" 2>/dev/null
        {
            echo "location $bdf"
            echo "driver   $(basename "$(readlink "$d/driver" 2>/dev/null)" 2>/dev/null)"
            echo "irq      $(rd "$d/irq")"
            echo "msi_irqs $(ls "$d/msi_irqs" 2>/dev/null | tr '\n' ' ')"
            for f in current_link_speed current_link_width max_link_speed max_link_width d3cold_allowed power_state; do
                [ -r "$d/$f" ] && printf '%-18s %s\n' "$f" "$(rd "$d/$f")"
            done
            for f in "$d"/link/*; do [ -r "$f" ] && printf 'link/%-13s %s\n' "$(basename "$f")" "$(rd "$f")"; done
            echo "--- resource (start end flags per BAR)"
            cat "$d/resource" 2>/dev/null
        } | save "$dir/linux-sysfs.txt"
        has lspci && lspci -Dnnvvv -xxxx -s "$bdf" 2>&1 | save "$dir/lspci-vvv.txt"
        # The upstream port: Aetherion turns ASPM off there too.
        up=$(dirname "$(readlink -f "$d")")
        if [ -r "$up/config" ]; then
            cat "$up/config" >"$bundle/$dir/upstream-config.bin" 2>/dev/null
            has lspci && lspci -Dnnvvv -s "$(basename "$up")" 2>&1 | save "$dir/upstream-lspci-vvv.txt"
        fi
        for n in "$d"/net/*; do
            [ -d "$n" ] || continue
            ifc=$(basename "$n")
            {
                echo "interface $ifc"
                for f in address operstate speed duplex mtu carrier; do printf '%-10s %s\n' "$f" "$(rd "$n/$f")"; done
                if has ethtool; then
                    echo "--- ethtool"; ethtool "$ifc" 2>&1
                    echo "--- ethtool -i"; ethtool -i "$ifc" 2>&1
                    echo "--- ethtool --show-eee"; ethtool --show-eee "$ifc" 2>&1
                    echo "--- ethtool -c (coalescing)"; ethtool -c "$ifc" 2>&1
                    echo "--- ethtool -S"; ethtool -S "$ifc" 2>&1
                fi
            } | save "$dir/linux-adapter.txt"
        done
    done
    [ $found -eq 0 ] && note "pci/$t not present"
done
[ -r /sys/module/pcie_aspm/parameters/policy ] && echo "pcie_aspm policy: $(rd /sys/module/pcie_aspm/parameters/policy)" | save pci/aspm-policy.txt

# --- Kernel log ---
if dmesg >/dev/null 2>&1; then log() { dmesg; }
elif has journalctl; then log() { journalctl -k -b --no-pager -o short-monotonic; }
else log() { :; }; note "no readable kernel log"; fi
log 2>&1 | save log/kernel.txt
grep -Ei "$MATCH" "$bundle/log/kernel.txt" | save log/kernel-match.txt

# --- IOMMU ---
cat /proc/cmdline | save iommu/cmdline.txt
grep -qw amd_iommu_dump=1 /proc/cmdline || note "amd_iommu_dump=1 not on the command line: IVHD entries (aliases) are not in the log"
{
    for g in /sys/kernel/iommu_groups/*; do
        [ -d "$g" ] || continue
        echo "group $(basename "$g"): $(ls "$g/devices" | tr '\n' ' ')"
    done
} | sort -V | save iommu/groups.txt
for u in /sys/class/iommu/*; do
    [ -d "$u" ] || continue
    { for f in "$u"/amd-iommu/* "$u"/intel-iommu/*; do [ -r "$f" ] && printf '%-10s %s\n' "$(basename "$f")" "$(rd "$f")"; done; } |
        save "iommu/$(basename "$u").txt"
done

# --- Firmware / power ---
{
    echo "efi            $([ -d /sys/firmware/efi ] && echo yes || echo no)"
    sb=$(ls /sys/firmware/efi/efivars/SecureBoot-* 2>/dev/null | head -1)
    [ -n "$sb" ] && echo "secure_boot    $(od -An -tu1 -j4 -N1 "$sb" | tr -d ' ')"
    echo "sleep_states   $(rd /sys/power/state)"
    echo "mem_sleep      $(rd /sys/power/mem_sleep)"
} | save firmware/power.txt

# --- USB / HID (Track 3) ---
if has lsusb; then
    lsusb 2>&1 | save usb/devices.txt
    lsusb -t 2>&1 | save usb/lsusb-tree.txt
    lsusb -vvv 2>&1 | save usb/lsusb-vvv.txt
else
    for u in /sys/bus/usb/devices/*; do
        [ -r "$u/idVendor" ] && echo "$(basename "$u") $(rd "$u/idVendor"):$(rd "$u/idProduct") $(rd "$u/product")"
    done | save usb/devices.txt
    note "lsusb missing: usb/devices.txt from sysfs"
fi
for h in /sys/bus/hid/devices/*; do
    [ -r "$h/report_descriptor" ] || continue
    mkdir -p "$bundle/hid" && cat "$h/report_descriptor" >"$bundle/hid/$(basename "$h").rdesc" 2>/dev/null
done
if [ -d /sys/kernel/debug/hid ]; then
    for h in /sys/kernel/debug/hid/*; do
        [ -r "$h/rdesc" ] && cat "$h/rdesc" 2>/dev/null | save "hid/$(basename "$h").debugfs.txt"
    done
else
    note "debugfs not mounted: hid/*.rdesc are raw descriptors only"
fi

# --- MANIFEST (written last: covers every file) ---
{
    echo "schema = $SCHEMA"
    echo "collector = linux"
    echo "utc = $(date -u -d "${utc:0:8} ${utc:9:2}:${utc:11:2}:${utc:13:2}" +%Y-%m-%dT%H:%M:%SZ 2>/dev/null || echo "$utc")"
    echo "elevated = $elevated"
    echo "kernel = $(uname -r)"
    for n in "${notes[@]}"; do echo "note = $n"; done
    (cd "$bundle" && find . -type f ! -name MANIFEST.txt | sed 's|^\./||' | sort | while read -r f; do
        echo "file = $(sha256sum "$f" | cut -d' ' -f1) $(stat -c %s "$f") $f"
    done)
} >"$bundle/MANIFEST.txt"
echo "$bundle"
