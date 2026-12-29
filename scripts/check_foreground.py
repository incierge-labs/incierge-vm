#!/usr/bin/env python3
"""Ensure the hardware gate and the assurance publisher run in the foreground."""
import sys
if sys.version_info < (3, 10):
    sys.exit("FAIL: Python 3.10+ required. Check python3 on PATH (found %s)." % sys.version.split()[0])
if sys.platform == "darwin":
    import ctypes
    libc = ctypes.CDLL(None, use_errno=True)
    # <sys/resource.h> defines PRIO_DARWIN_THREAD (3) and PRIO_DARWIN_PROCESS (4).
    # A thread can have foreground QoS while its process is in Darwin-BG.
    policies = (libc.getpriority(3, 0), libc.getpriority(4, 0))
    if 1 in policies or libc.qos_class_self() == 0x09:  # QOS_CLASS_BACKGROUND
        sys.exit("FAIL: Darwin-BG active. Run this script in a foreground shell without taskpolicy -b.")
    if policies != (0, 0):
        sys.exit("FAIL: cannot verify foreground QoS via getpriority: %r" % (policies,))
