#!/usr/bin/env python3
"""Print the host-specific EXT-12 receipt without allocating a large VM."""
import argparse
import ctypes
import json
import subprocess


def receipt(maximum=False):
    hv = ctypes.CDLL("/System/Library/Frameworks/Hypervisor.framework/Hypervisor")
    api = "hv_vm_config_get_max_ipa_size" if maximum else "hv_vm_config_get_default_ipa_size"
    query = getattr(hv, api)
    query.argtypes = [ctypes.POINTER(ctypes.c_uint32)]
    query.restype = ctypes.c_int32
    bits = ctypes.c_uint32()
    status = query(ctypes.byref(bits))
    return {
        "chip_brand": subprocess.check_output(["sysctl", "-n", "machdep.cpu.brand_string"], text=True).strip(),
        "buildVersion": subprocess.check_output(["sw_vers", "-buildVersion"], text=True).strip(),
        "api": api,
        "status": status,
        "ipa_bits": bits.value if status == 0 else None,
    }


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--max", action="store_true", help="Query the platform maximum IPA width")
    result = receipt(parser.parse_args().max)
    print(json.dumps(result, indent=2))
    raise SystemExit(int(result["status"] != 0))
