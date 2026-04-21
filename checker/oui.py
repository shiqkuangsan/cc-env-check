"""
Hand-curated OUI prefix lookup for common network hardware vendors.

Categories:
- home-router: consumer-grade home Wi-Fi / broadband routers
- enterprise: enterprise switches / access points / firewalls
- virtual-machine: hypervisor virtual NICs
- consumer: laptop / desktop / phone on-board NICs
- carrier: ISP CPE / mobile operator equipment
- unknown: not in our table

This is intentionally incomplete (~60 entries covering popular brands).
For exhaustive lookups use the IEEE official database (~5MB CSV).
"""

from __future__ import annotations

_OUI_TABLE: dict[str, tuple[str, str]] = {
    # ---------- Home routers (consumer Wi-Fi / broadband) ----------
    "A4:2B:B0": ("TP-Link", "home-router"),
    "50:C7:BF": ("TP-Link", "home-router"),
    "B0:BE:76": ("TP-Link", "home-router"),
    "98:DA:C4": ("TP-Link", "home-router"),
    "EC:08:6B": ("TP-Link", "home-router"),
    "60:32:B1": ("TP-Link", "home-router"),
    "00:9E:C8": ("Xiaomi", "home-router"),
    "28:E3:1F": ("Xiaomi", "home-router"),
    "64:64:4A": ("Xiaomi", "home-router"),
    "68:AB:BC": ("Xiaomi", "home-router"),
    "D4:97:0B": ("Xiaomi", "home-router"),
    "E4:46:DA": ("Xiaomi", "home-router"),
    "00:25:9E": ("Huawei (consumer)", "home-router"),
    "78:A1:06": ("Huawei (consumer)", "home-router"),
    "E4:68:A3": ("Huawei (consumer)", "home-router"),
    "F4:DB:E6": ("Huawei (consumer)", "home-router"),
    "00:1D:AA": ("ASUS", "home-router"),
    "E0:3F:49": ("ASUS", "home-router"),
    "AC:22:0B": ("ASUS", "home-router"),
    "04:D4:C4": ("ASUS", "home-router"),
    "2C:B0:5D": ("Netgear", "home-router"),
    "A0:04:60": ("Netgear", "home-router"),
    "C4:04:15": ("Netgear", "home-router"),
    "E0:91:F5": ("Netgear", "home-router"),
    "B0:39:56": ("Linksys", "home-router"),
    "20:AA:4B": ("Linksys", "home-router"),
    "14:91:82": ("Linksys", "home-router"),
    "14:D6:4D": ("D-Link", "home-router"),
    "00:1B:11": ("D-Link", "home-router"),
    "1C:AF:F7": ("D-Link", "home-router"),
    "C8:3A:35": ("Tenda", "home-router"),
    "00:B0:0C": ("Tenda", "home-router"),
    "80:37:73": ("Tenda", "home-router"),
    "50:3E:AA": ("Mercury (水星)", "home-router"),
    "CC:34:29": ("FAST (迅捷)", "home-router"),
    "F0:9F:C2": ("Ubiquiti", "home-router"),
    "80:2A:A8": ("Ubiquiti", "home-router"),
    "74:83:C2": ("Ubiquiti", "home-router"),
    "04:18:D6": ("Ubiquiti", "home-router"),

    # ---------- Enterprise networking ----------
    "00:1B:54": ("Cisco", "enterprise"),
    "F4:1F:C2": ("Cisco", "enterprise"),
    "00:1F:9E": ("Cisco", "enterprise"),
    "D0:C7:89": ("Cisco Meraki", "enterprise"),
    "E0:55:3D": ("Cisco Meraki", "enterprise"),
    "00:0C:CC": ("Aruba / HPE", "enterprise"),
    "24:DE:C6": ("Aruba / HPE", "enterprise"),
    "94:B4:0F": ("Aruba / HPE", "enterprise"),
    "2C:6B:F5": ("Juniper", "enterprise"),
    "30:B6:4F": ("Juniper", "enterprise"),
    "00:09:0F": ("Fortinet", "enterprise"),
    "08:5B:0E": ("Fortinet", "enterprise"),
    "00:1B:17": ("Palo Alto Networks", "enterprise"),
    "00:16:41": ("Extreme Networks", "enterprise"),

    # ---------- Virtual-machine NICs ----------
    "00:50:56": ("VMware", "virtual-machine"),
    "00:0C:29": ("VMware", "virtual-machine"),
    "00:05:69": ("VMware", "virtual-machine"),
    "00:1C:14": ("VMware", "virtual-machine"),
    "08:00:27": ("VirtualBox", "virtual-machine"),
    "0A:00:27": ("VirtualBox", "virtual-machine"),
    "00:1C:42": ("Parallels", "virtual-machine"),
    "00:15:5D": ("Microsoft Hyper-V", "virtual-machine"),
    "52:54:00": ("QEMU / KVM", "virtual-machine"),
    "00:16:3E": ("Xen", "virtual-machine"),

    # ---------- ISP / carrier CPE ----------
    "00:0E:5C": ("ZTE (家宽 CPE)", "carrier"),
    "00:1F:D6": ("ZTE (家宽 CPE)", "carrier"),
    "00:1D:82": ("ZTE (家宽 CPE)", "carrier"),
    "00:23:89": ("Huawei (家宽 CPE)", "carrier"),
    "00:25:9E": ("Huawei (家宽 CPE)", "carrier"),
    "00:18:82": ("Huawei (家宽 CPE)", "carrier"),
    "00:E0:FC": ("Huawei (家宽 CPE)", "carrier"),
    "00:1A:6B": ("Comcast / Arris", "carrier"),
    "00:23:50": ("Verizon Fios", "carrier"),

    # ---------- Consumer endpoints (phones / laptops) ----------
    "A4:5E:60": ("Apple", "consumer"),
    "F8:FF:C2": ("Apple", "consumer"),
    "00:03:93": ("Apple", "consumer"),
    "28:CF:E9": ("Apple", "consumer"),
    "3C:15:C2": ("Apple", "consumer"),
    "A8:20:66": ("Apple", "consumer"),
    "50:EB:F6": ("Apple", "consumer"),
    "00:1F:3B": ("Intel", "consumer"),
    "00:1B:77": ("Intel", "consumer"),
    "8C:16:45": ("Intel", "consumer"),
    "AC:DE:48": ("Intel", "consumer"),
    "00:E0:4C": ("Realtek", "consumer"),
    "00:E1:8C": ("Realtek", "consumer"),
}


def _normalize(mac: str) -> str | None:
    if not mac:
        return None
    cleaned = mac.strip().upper().replace("-", ":")
    # Drop any trailing noise ("(incomplete)" / zone id)
    cleaned = cleaned.split(" ", 1)[0]
    parts = cleaned.split(":")
    if len(parts) < 3:
        return None
    return ":".join(parts[:3])


def lookup_oui(mac: str) -> dict[str, str] | None:
    prefix = _normalize(mac)
    if not prefix:
        return None
    entry = _OUI_TABLE.get(prefix)
    if not entry:
        return None
    vendor, category = entry
    return {"prefix": prefix, "vendor": vendor, "category": category}
