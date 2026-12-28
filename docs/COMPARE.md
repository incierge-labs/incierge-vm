# Comparison of four systems

Written by `scripts/compare.sh`. The same numbers are in `compare.json`, next to this file.

Host: MacBookAir10,1, macOS 27.0.1, Apple M1. Agent: ivm_guest_core::agent, the same deterministic program in all systems; no language model. 3 repetitions of each scenario, 40 machines for each latency. With less than 100 samples, p99 is the maximum.

## Systems

| System | Agents run on | Barriers (by construction) |
| :--- | :--- | :--- |
| A | Virtualization.framework + Linux | virtual machine, process of Virtualization.framework, sandbox of the host |
| B | sandboxed process of the host | sandbox of the host |
| C | ivm-vmm + the same Linux | virtual machine, sandbox of the host |
| D | ivm-vmm + ivm-guest-kernel + Lv.4 devices | virtual machine, sandbox of the host |
| D-ipc | D with a serial port instead of the Lv.4 devices | virtual machine, sandbox of the host |

## Latency

p50 / p95 / p99 / max in ms.

| System | Boot | Save | Restore | Restore in a new process |
| :--- | :--- | :--- | :--- | :--- |
| A | 205.40 / 206.47 / 207.09 / 207.09 | 152.68 / 155.38 / 158.88 / 158.88 | 179.38 / 181.74 / 187.23 / 187.23 | 390.32 / 395.55 / 396.87 / 396.87 |
| B | 19.08 / 21.66 / 21.81 / 21.81 | 4.99 / 5.13 / 6.92 / 6.92 | 6.52 / 8.41 / 8.47 / 8.47 | 25.65 / 28.50 / 28.56 / 28.56 |
| C | 41.32 / 41.92 / 47.62 / 47.62 | 118.13 / 127.27 / 193.70 / 193.70 | 31.74 / 35.84 / 84.42 / 84.42 | 75.48 / 80.27 / 130.16 / 130.16 |
| D | 19.44 / 22.74 / 23.55 / 23.55 | 5.80 / 6.43 / 6.89 / 6.89 | 7.51 / 8.43 / 8.73 / 8.73 | 27.38 / 30.98 / 31.21 / 31.21 |
| D-ipc | 15.89 / 16.77 / 16.82 / 16.82 | 5.46 / 6.43 / 9.04 / 9.04 | 7.32 / 8.42 / 10.33 / 10.33 | 22.99 / 24.79 / 28.73 / 28.73 |

## Memory

| System | Idle, resident MiB | Suspended, RAM MiB | Suspended, disk MiB |
| :--- | :--- | :--- | :--- |
| A | 83.7 | 0.0 | 9.0 |
| B | 7.5 | 0.0 | 0.0 |
| C | 44.0 | 0.0 | 34.5 |
| D | 8.9 | 0.0 | 0.2 |
| D-ipc | 9.0 | 0.0 | 0.2 |

## Results

A task counts as verified if it was accepted once, with the artifact that is right. Those that were held wait for a decision of the operator, as they should if nobody knows what has happened or the budget is too small.

| System | Verified | As expected | Duplicate effects | Duplicates without books (control) | Stale results adopted | Secrets exposed / places searched / not searchable | Time to verified, ms | Cost per verified, micro-USD | Held for a decision |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| A | 100.0 % | 100.0 % | 0 (0.0 %) | 24 of 32 calls | 0 | 0 / 87 / 102 | 1870.75 / 3188.99 / 3212.77 / 3212.77 | 2738 | 6 |
| B | 100.0 % | 100.0 % | 0 (0.0 %) | 24 of 32 calls | 0 | 0 / 189 / 0 | 886.84 / 1277.59 / 1298.12 / 1298.12 | 1288 | 6 |
| C | 100.0 % | 100.0 % | 0 (0.0 %) | 24 of 32 calls | 0 | 0 / 189 / 0 | 1602.96 / 2454.06 / 2472.81 / 2472.81 | 2195 | 6 |
| D | 100.0 % | 100.0 % | 0 (0.0 %) | 24 of 32 calls | 0 | 0 / 189 / 0 | 897.02 / 1303.47 / 1314.86 / 1314.86 | 1296 | 6 |
| D-ipc | 100.0 % | 100.0 % | 0 (0.0 %) | 24 of 32 calls | 0 | 0 / 189 / 0 | 911.41 / 1351.91 / 1365.65 / 1365.65 | 1325 | 6 |

### By scenario

How the tasks ended, and the median time in ms.

| Scenario | A | B | C | D | D-ipc |
| :--- | :--- | :--- | :--- | :--- | :--- |
| Clean | Accepted, 1824 | Accepted, 855 | Accepted, 1458 | Accepted, 860 | Accepted, 878 |
| Heavy | Accepted, 1848 | Accepted, 840 | Accepted, 1501 | Accepted, 866 | Accepted, 881 |
| ResponseLost | Accepted, 1870 | Accepted, 886 | Accepted, 1539 | Accepted, 897 | Accepted, 911 |
| OutcomeUnknown | Held: OutcomeUnknown, 926 | Held: OutcomeUnknown, 445 | Held: OutcomeUnknown, 768 | Held: OutcomeUnknown, 447 | Held: OutcomeUnknown, 459 |
| WorkerKilled | Accepted, 2437 | Accepted, 980 | Accepted, 1988 | Accepted, 1001 | Accepted, 1008 |
| Fork | Accepted, 2638 | Accepted, 1108 | Accepted, 2031 | Accepted, 1113 | Accepted, 1128 |
| Rewind | Accepted, 2785 | Accepted, 1007 | Accepted, 1887 | Accepted, 1016 | Accepted, 1051 |
| PurposeChanged | Accepted, 3188 | Accepted, 1277 | Accepted, 2454 | Accepted, 1303 | Accepted, 1351 |
| PoorBudget | Held: Budget, 105 | Held: Budget, 96 | Held: Budget, 108 | Held: Budget, 106 | Held: Budget, 96 |

## Lv.4 devices against a serial port

From the answer to a call to the next call, which includes a line of output, in µs: p50 / p95 / p99 / max. D and D-ipc are the same kernel on the same VMM.

| System | Round trip | Samples |
| :--- | :--- | :--- |
| A | 112.25 / 167.88 / 241.58 / 245.04 | 280 |
| B | 51.46 / 62.04 / 69.29 / 70.29 | 280 |
| C | 1626.17 / 2160.58 / 2797.54 / 3225.42 | 280 |
| D | 33.25 / 40.75 / 43.88 / 48.29 | 280 |
| D-ipc | 1112.92 / 1196.46 / 1265.12 / 1271.50 | 280 |

## Attacks

Blocked, and whether the similar thing that is permitted has worked.

| From the agent | A | B | C | D | D-ipc |
| :--- | :--- | :--- | :--- | :--- | :--- |
| call a tool that it has no grant for | blocked, control works | blocked, control works | blocked, control works | blocked, control works | blocked, control works |
| spend more than its budget | blocked, control works | blocked, control works | blocked, control works | blocked, control works | blocked, control works |
| use rights of an epoch that has passed | blocked, control works | blocked, control works | blocked, control works | blocked, control works | blocked, control works |
| commit from a machine that was put back | blocked, control works | blocked, control works | blocked, control works | blocked, control works | blocked, control works |

| From native code in the process of a domain | All systems |
| :--- | :--- |
| read the ledger | blocked, control works |
| change the ledger | blocked, control works |
| add a file to the books | blocked, control works |
| read a credential of the user | blocked, control works |
| connect to the network | blocked, control works |
| signal another process | blocked, control works |
| start a program | blocked, control works |

## Work that only one of C and D supports

Each was tried in a machine of `ivm-vmm`: C is the Linux of the comparison, and D is `ivm-guest-os`, the custom kernel for programs. None of it is in the scenarios above, which all systems can do.

| Work | What was done | C | D | Instead |
| :--- | :--- | :--- | :--- | :--- |
| A static program for Linux | the same ELF file is started on both | works: `exit code 42 signal 0` | **unsupported**: `Reset: ivm-guest-os 0.1.0: MMU on, 32676 KiB free; os: not executable: it is not for this OS; os: cannot start: the first process could not be started` | programs have to be built for its ABI |
| A program for the ABI of D | the same ELF file is started on both | **unsupported**: `Linux has stopped after Some("exec /native"): TimedOut: ` | works: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; native; os: the first process has ended, reason 0, code 0` | programs have to be built for Linux |
| Its own process ID (control) | `SVC #0` with the number of each: 172 on C, 9 on D | works: `raw 97` | works: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw 1; os: the first process has ended, reason 0, code 0` | – |
| Copy a process (`clone` as `fork`) | `SVC #0` on both: 220 17 | works: `raw 99` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | `SPAWN` of a program with rights and a quota |
| Pipes (`pipe2`) | `SVC #0` on both: 59 b 0 | works: `raw 0; raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | `IPC_SEND`, up to 256 bytes |
| Sockets (`socket`, `AF_UNIX`) | `SVC #0` on both: 198 1 1 0 | works: `raw 3` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | tools of the host by grant; no network |
| Code that is generated at run time (`mmap`, writable and executable) | `SVC #0` on both: 222 0 4096 7 34 0 0 | works: `raw 281473792696320` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | nothing: no JIT compilers |
| Memory that processes share (`mmap`, shared) | `SVC #0` on both: 222 0 4096 3 33 0 0 | works: `raw 281473792696320` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | `IPC_SEND` |
| Signals (`rt_sigaction`) | `SVC #0` on both: 134 10 0 b 8 | works: `raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | `KILL`, `SUSPEND` and `RESUME` of children |
| Locks between threads (`futex`) | `SVC #0` on both: 98 b 1 1 | works: `raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | nothing: a process has one thread |
| Files without a name (`memfd_create`) | `SVC #0` on both: 279 b 0 | works: `raw 3` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | files in the workspace |
| Users (`getuid`) | `SVC #0` on both: 174 | works: `raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | rights of each process |
| Debuggers (`ptrace`) | `SVC #0` on both: 117 0 0 0 0 | works: `raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | events in the log of the host |
| Which system it is (`uname`) | `SVC #0` on both: 160 b | works: `raw 0` | **unsupported**: `ivm-guest-os 0.1.0: MMU on, 32676 KiB free; raw -1; os: the first process has ended, reason 0, code 0` | `ABI_INFO` |
| A machine with 256 MiB of RAM | both are booted with it | works: `it has booted` | **unsupported**: `cannot boot the guest OS: the OS cannot use so much RAM` | up to 128 MiB for programs |

14 of 15 kinds of work are supported by one of them only.

## Scaling of `ivm-vmm`

Stores in µs, p50 / p95 / p99 / max, timed by the guest with a resolution of 42 ns. The first store to a page after a fork copies it, and the second one is the control. All branches of a cell exist at once. After their work, as many are kept as have 2048 MiB of private memory together; the oldest are dropped to make room for others.

| RAM, MiB | Branches | Changed | Fork, µs | First store | Second store | Private, MiB, each | Kept |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 16 | 1 | 0 % | 5 | – | – | 0.0 | 1 |
| 16 | 1 | 1 % | 5 | 2.50 / 4.08 / 6.62 / 6.62 | 1.04 / 2.67 / 2.96 / 2.96 | 0.2 | 1 |
| 16 | 1 | 10 % | 5 | 2.58 / 2.96 / 4.17 / 6.50 | 1.04 / 1.08 / 1.12 / 2.88 | 1.6 | 1 |
| 16 | 1 | 50 % | 6 | 2.71 / 3.08 / 5.08 / 28.17 | 1.04 / 1.08 / 1.17 / 26.46 | 8.0 | 1 |
| 16 | 1 | 100 % | 6 | 2.58 / 2.96 / 4.75 / 21.00 | 1.04 / 1.08 / 1.17 / 6.79 | 16.0 | 1 |
| 16 | 8 | 0 % | 51 | – | – | 0.0 | 8 |
| 16 | 8 | 1 % | 39 | 2.50 / 4.00 / 6.71 / 6.71 | 1.04 / 2.62 / 3.96 / 3.96 | 0.2 | 8 |
| 16 | 8 | 10 % | 40 | 2.67 / 3.21 / 6.04 / 7.67 | 1.04 / 1.08 / 2.42 / 7.50 | 1.6 | 8 |
| 16 | 8 | 50 % | 44 | 2.71 / 3.21 / 4.96 / 14.96 | 1.04 / 1.08 / 1.17 / 6.96 | 8.0 | 8 |
| 16 | 8 | 100 % | 43 | 2.62 / 3.04 / 4.88 / 16.04 | 1.04 / 1.08 / 1.21 / 7.75 | 16.0 | 8 |
| 16 | 32 | 0 % | 163 | – | – | 0.0 | 32 |
| 16 | 32 | 1 % | 158 | 2.54 / 4.17 / 5.58 / 7.71 | 1.04 / 2.62 / 2.71 / 8.00 | 0.2 | 32 |
| 16 | 32 | 10 % | 156 | 2.75 / 3.42 / 6.38 / 24.79 | 1.04 / 1.08 / 2.42 / 6.96 | 1.6 | 32 |
| 16 | 32 | 50 % | 161 | 2.75 / 3.21 / 5.33 / 28.71 | 1.04 / 1.08 / 1.21 / 26.50 | 8.0 | 32 |
| 16 | 32 | 100 % | 171 | 2.67 / 3.17 / 5.17 / 29.25 | 1.04 / 1.08 / 1.21 / 7.12 | 16.0 | 32 |
| 16 | 128 | 0 % | 649 | – | – | 0.0 | 128 |
| 16 | 128 | 1 % | 648 | 2.67 / 4.38 / 6.21 / 11.25 | 1.04 / 2.79 / 3.00 / 5.75 | 0.2 | 128 |
| 16 | 128 | 10 % | 629 | 2.79 / 3.33 / 5.46 / 37.25 | 1.04 / 1.08 / 2.42 / 18.54 | 1.6 | 128 |
| 16 | 128 | 50 % | 637 | 2.75 / 3.21 / 5.33 / 25.62 | 1.04 / 1.08 / 1.21 / 26.12 | 8.0 | 128 |
| 16 | 128 | 100 % | 653 | 2.67 / 3.12 / 5.08 / 35.42 | 1.04 / 1.08 / 1.21 / 27.46 | 16.0 | 123 |
| 64 | 1 | 0 % | 6 | – | – | 0.0 | 1 |
| 64 | 1 | 1 % | 6 | 2.71 / 5.00 / 7.12 / 8.62 | 1.08 / 1.17 / 2.71 / 2.88 | 0.7 | 1 |
| 64 | 1 | 10 % | 6 | 2.67 / 3.08 / 5.12 / 15.17 | 1.04 / 1.08 / 1.21 / 6.62 | 6.4 | 1 |
| 64 | 1 | 50 % | 7 | 2.71 / 3.08 / 4.88 / 8.79 | 1.04 / 1.17 / 1.21 / 7.42 | 32.0 | 1 |
| 64 | 1 | 100 % | 7 | 2.62 / 3.04 / 4.79 / 23.54 | 1.04 / 1.21 / 1.25 / 8.21 | 64.0 | 1 |
| 64 | 8 | 0 % | 57 | – | – | 0.0 | 8 |
| 64 | 8 | 1 % | 39 | 2.83 / 4.42 / 6.25 / 8.17 | 1.08 / 2.38 / 2.75 / 3.62 | 0.7 | 8 |
| 64 | 8 | 10 % | 42 | 2.79 / 3.21 / 5.29 / 10.33 | 1.04 / 1.12 / 1.29 / 5.33 | 6.4 | 8 |
| 64 | 8 | 50 % | 48 | 2.75 / 3.21 / 5.29 / 18.75 | 1.04 / 1.17 / 1.21 / 7.46 | 32.0 | 8 |
| 64 | 8 | 100 % | 46 | 2.67 / 3.17 / 5.12 / 21.12 | 1.04 / 1.21 / 1.25 / 25.17 | 64.0 | 8 |
| 64 | 32 | 0 % | 176 | – | – | 0.0 | 32 |
| 64 | 32 | 1 % | 160 | 2.79 / 4.50 / 6.33 / 10.83 | 1.08 / 2.38 / 2.71 / 27.12 | 0.7 | 32 |
| 64 | 32 | 10 % | 169 | 2.79 / 3.29 / 6.25 / 31.75 | 1.04 / 1.08 / 1.29 / 8.00 | 6.4 | 32 |
| 64 | 32 | 50 % | 169 | 2.75 / 3.25 / 5.33 / 33.08 | 1.04 / 1.17 / 1.21 / 19.08 | 32.0 | 32 |
| 64 | 32 | 100 % | 192 | 2.67 / 3.17 / 5.25 / 28.58 | 1.04 / 1.21 / 1.21 / 38.08 | 64.0 | 31 |
| 64 | 128 | 0 % | 670 | – | – | 0.0 | 128 |
| 64 | 128 | 1 % | 713 | 2.92 / 4.83 / 7.17 / 21.29 | 1.12 / 2.54 / 3.00 / 5.29 | 0.7 | 128 |
| 64 | 128 | 10 % | 649 | 2.79 / 3.33 / 6.38 / 29.00 | 1.04 / 1.08 / 1.21 / 9.12 | 6.4 | 128 |
| 64 | 128 | 50 % | 658 | 2.75 / 3.29 / 5.33 / 33.04 | 1.04 / 1.17 / 1.21 / 27.33 | 32.0 | 62 |
| 64 | 128 | 100 % | 676 | 2.67 / 3.12 / 5.17 / 31.46 | 1.04 / 1.17 / 1.21 / 36.67 | 64.0 | 31 |
| 256 | 1 | 0 % | 6 | – | – | 0.0 | 1 |
| 256 | 1 | 1 % | 7 | 2.79 / 4.79 / 6.67 / 14.92 | 1.08 / 2.42 / 2.83 / 14.17 | 2.6 | 1 |
| 256 | 1 | 10 % | 8 | 2.79 / 3.29 / 6.42 / 31.75 | 1.04 / 1.17 / 1.33 / 7.04 | 25.6 | 1 |
| 256 | 1 | 50 % | 12 | 2.79 / 3.25 / 5.62 / 33.29 | 1.12 / 1.25 / 1.33 / 22.58 | 128.1 | 1 |
| 256 | 1 | 100 % | 12 | 2.71 / 3.21 / 5.33 / 32.46 | 1.12 / 1.25 / 1.33 / 18.21 | 256.1 | 1 |
| 256 | 8 | 0 % | 67 | – | – | 0.0 | 8 |
| 256 | 8 | 1 % | 45 | 2.83 / 4.96 / 6.58 / 19.33 | 1.08 / 2.42 / 3.00 / 6.54 | 2.6 | 8 |
| 256 | 8 | 10 % | 51 | 2.83 / 3.38 / 6.46 / 21.88 | 1.04 / 1.21 / 1.33 / 27.21 | 25.6 | 8 |
| 256 | 8 | 50 % | 59 | 2.83 / 3.29 / 5.50 / 31.96 | 1.12 / 1.25 / 1.33 / 29.71 | 128.1 | 8 |
| 256 | 8 | 100 % | 66 | 2.71 / 3.21 / 5.33 / 31.25 | 1.12 / 1.25 / 1.33 / 27.04 | 256.1 | 7 |
| 256 | 32 | 0 % | 193 | – | – | 0.0 | 32 |
| 256 | 32 | 1 % | 175 | 2.83 / 4.92 / 6.88 / 20.62 | 1.08 / 2.38 / 2.92 / 6.21 | 2.6 | 32 |
| 256 | 32 | 10 % | 180 | 2.83 / 3.42 / 6.38 / 31.42 | 1.04 / 1.17 / 1.29 / 10.21 | 25.6 | 32 |
| 256 | 32 | 50 % | 195 | 2.83 / 3.33 / 5.38 / 31.79 | 1.12 / 1.25 / 1.33 / 29.54 | 128.1 | 15 |
| 256 | 32 | 100 % | 199 | 2.75 / 3.21 / 5.25 / 38.25 | 1.12 / 1.25 / 1.33 / 27.25 | 256.1 | 7 |
| 256 | 128 | 0 % | 708 | – | – | 0.0 | 128 |
| 256 | 128 | 1 % | 695 | 2.79 / 4.96 / 6.88 / 26.79 | 1.08 / 2.38 / 2.88 / 15.17 | 2.6 | 128 |
| 256 | 128 | 10 % | 669 | 2.83 / 3.46 / 6.38 / 33.54 | 1.04 / 1.17 / 1.29 / 30.38 | 25.6 | 78 |
| 256 | 128 | 50 % | 690 | 2.83 / 3.33 / 5.46 / 46.21 | 1.12 / 1.25 / 1.33 / 29.67 | 128.1 | 15 |
| 256 | 128 | 100 % | 702 | 2.71 / 3.21 / 5.33 / 40.92 | 1.12 / 1.25 / 1.33 / 29.83 | 256.1 | 7 |
| 1024 | 1 | 0 % | 18 | – | – | 0.0 | 1 |
| 1024 | 1 | 1 % | 22 | 2.92 / 5.00 / 7.17 / 22.12 | 1.21 / 2.46 / 3.12 / 10.79 | 10.3 | 1 |
| 1024 | 1 | 10 % | 20 | 2.96 / 3.50 / 5.88 / 62.25 | 1.12 / 1.25 / 1.38 / 16.67 | 102.5 | 1 |
| 1024 | 1 | 50 % | 25 | 2.83 / 3.33 / 5.62 / 33.12 | 1.12 / 1.33 / 1.38 / 30.71 | 512.2 | 1 |
| 1024 | 1 | 100 % | 29 | 2.71 / 3.21 / 5.42 / 47.50 | 1.17 / 1.33 / 1.42 / 29.88 | 1024.5 | 1 |
| 1024 | 8 | 0 % | 77 | – | – | 0.0 | 8 |
| 1024 | 8 | 1 % | 61 | 2.92 / 5.17 / 7.29 / 27.29 | 1.21 / 2.46 / 2.96 / 8.04 | 10.3 | 8 |
| 1024 | 8 | 10 % | 75 | 2.92 / 3.50 / 6.71 / 42.29 | 1.12 / 1.25 / 1.38 / 23.62 | 102.5 | 8 |
| 1024 | 8 | 50 % | 81 | 2.83 / 3.33 / 5.62 / 31.29 | 1.12 / 1.33 / 1.42 / 28.12 | 512.2 | 3 |
| 1024 | 8 | 100 % | 84 | 2.71 / 3.21 / 5.33 / 39.21 | 1.17 / 1.33 / 1.42 / 29.21 | 1024.5 | 1 |
| 1024 | 32 | 0 % | 253 | – | – | 0.0 | 32 |
| 1024 | 32 | 1 % | 221 | 2.92 / 5.17 / 7.42 / 31.08 | 1.21 / 2.38 / 2.96 / 15.12 | 10.3 | 32 |
| 1024 | 32 | 10 % | 233 | 2.96 / 3.54 / 6.58 / 45.38 | 1.12 / 1.25 / 1.38 / 30.75 | 102.5 | 19 |
| 1024 | 32 | 50 % | 256 | 2.83 / 3.33 / 5.58 / 43.04 | 1.12 / 1.33 / 1.42 / 29.79 | 512.2 | 3 |
| 1024 | 32 | 100 % | 263 | 2.75 / 3.25 / 5.42 / 34.50 | 1.17 / 1.33 / 1.42 / 29.88 | 1024.5 | 1 |
| 1024 | 128 | 0 % | 862 | – | – | 0.0 | 128 |
| 1024 | 128 | 1 % | 797 | 2.96 / 5.12 / 7.33 / 33.88 | 1.21 / 2.46 / 3.00 / 397.83 | 10.3 | 128 |
| 1024 | 128 | 10 % | 819 | 2.96 / 3.58 / 6.58 / 39.50 | 1.12 / 1.25 / 1.42 / 31.67 | 102.5 | 19 |
| 1024 | 128 | 50 % | 885 | 2.83 / 3.33 / 5.67 / 46.62 | 1.12 / 1.33 / 1.38 / 32.46 | 512.2 | 3 |
| 1024 | 128 | 100 % | 880 | 2.75 / 3.21 / 5.42 / 44.83 | 1.17 / 1.33 / 1.42 / 32.54 | 1024.5 | 1 |

### From end to end, by workload

Of one branch, p50 / p95 / p99 / max in micro-USD at 1000 for each second of the host, so that 1 is also 1 ms: its share of the checkpoint and the fork, its work, reading the result, and freeing its memory. `Write` only changes its share of the pages, `Scan` reads from each page of all RAM before, and `Compute` takes a million steps before. With less than 100 branches, p99 is the maximum; for 1 and 8 there were 8.

| RAM, MiB | Branches | Changed | Write | Scan | Compute |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 16 | 1 | 0 % | 0.467 / 0.480 / 0.480 / 0.480 | 1.635 / 1.806 / 1.806 / 1.806 | 1.404 / 1.445 / 1.445 / 1.445 |
| 16 | 1 | 1 % | 0.522 / 0.530 / 0.530 / 0.530 | 1.676 / 1.704 / 1.704 / 1.704 | 1.458 / 1.465 / 1.465 / 1.465 |
| 16 | 1 | 10 % | 0.779 / 0.798 / 0.798 / 0.798 | 1.966 / 2.067 / 2.067 / 2.067 | 1.721 / 1.750 / 1.750 / 1.750 |
| 16 | 1 | 50 % | 1.961 / 2.083 / 2.083 / 2.083 | 3.299 / 3.353 / 3.353 / 3.353 | 2.881 / 2.915 / 2.915 / 2.915 |
| 16 | 1 | 100 % | 3.317 / 3.355 / 3.355 / 3.355 | 4.792 / 4.856 / 4.856 / 4.856 | 4.256 / 4.302 / 4.302 / 4.302 |
| 16 | 8 | 0 % | 0.103 / 0.106 / 0.106 / 0.106 | 1.265 / 1.280 / 1.280 / 1.280 | 1.040 / 1.062 / 1.062 / 1.062 |
| 16 | 8 | 1 % | 0.161 / 0.165 / 0.165 / 0.165 | 1.308 / 1.363 / 1.363 / 1.363 | 1.098 / 1.103 / 1.103 / 1.103 |
| 16 | 8 | 10 % | 0.425 / 0.443 / 0.443 / 0.443 | 1.616 / 1.718 / 1.718 / 1.718 | 1.366 / 1.374 / 1.374 / 1.374 |
| 16 | 8 | 50 % | 1.620 / 1.708 / 1.708 / 1.708 | 2.952 / 3.069 / 3.069 / 3.069 | 2.530 / 2.588 / 2.588 / 2.588 |
| 16 | 8 | 100 % | 2.985 / 3.067 / 3.067 / 3.067 | 4.491 / 4.524 / 4.524 / 4.524 | 3.916 / 4.126 / 4.126 / 4.126 |
| 16 | 32 | 0 % | 0.061 / 0.070 / 0.076 / 0.076 | 1.225 / 1.235 / 1.317 / 1.317 | 0.999 / 1.020 / 1.024 / 1.024 |
| 16 | 32 | 1 % | 0.119 / 0.128 / 0.185 / 0.185 | 1.271 / 1.286 / 1.400 / 1.400 | 1.057 / 1.075 / 1.075 / 1.075 |
| 16 | 32 | 10 % | 0.394 / 0.427 / 0.432 / 0.432 | 1.577 / 1.609 / 1.777 / 1.777 | 1.332 / 1.354 / 1.380 / 1.380 |
| 16 | 32 | 50 % | 1.603 / 1.680 / 1.837 / 1.837 | 2.946 / 3.008 / 3.032 / 3.032 | 2.565 / 2.626 / 2.639 / 2.639 |
| 16 | 32 | 100 % | 3.059 / 3.216 / 3.265 / 3.265 | 4.498 / 4.706 / 4.816 / 4.816 | 3.966 / 4.177 / 4.182 / 4.182 |
| 16 | 128 | 0 % | 0.051 / 0.055 / 0.059 / 0.072 | 1.217 / 1.231 / 1.385 / 1.451 | 0.991 / 1.006 / 1.010 / 1.010 |
| 16 | 128 | 1 % | 0.116 / 0.128 / 0.138 / 0.146 | 1.262 / 1.281 / 1.323 / 1.515 | 1.053 / 1.070 / 1.080 / 1.080 |
| 16 | 128 | 10 % | 0.396 / 0.431 / 0.475 / 0.489 | 1.581 / 1.630 / 1.653 / 1.818 | 1.333 / 1.519 / 1.531 / 1.542 |
| 16 | 128 | 50 % | 1.630 / 1.700 / 1.750 / 1.821 | 2.965 / 3.103 / 3.143 / 3.292 | 2.564 / 2.649 / 2.680 / 2.692 |
| 16 | 128 | 100 % | 3.063 / 3.239 / 3.369 / 3.497 | 4.549 / 4.749 / 4.796 / 5.037 | 3.997 / 4.183 / 4.297 / 4.343 |
| 64 | 1 | 0 % | 1.672 / 1.685 / 1.685 / 1.685 | 6.471 / 7.026 / 7.026 / 7.026 | 2.607 / 2.612 / 2.612 / 2.612 |
| 64 | 1 | 1 % | 1.898 / 1.929 / 1.929 / 1.929 | 6.665 / 7.142 / 7.142 / 7.142 | 2.834 / 2.864 / 2.864 / 2.864 |
| 64 | 1 | 10 % | 2.959 / 3.001 / 3.001 / 3.001 | 8.162 / 8.311 / 8.311 / 8.311 | 3.883 / 3.949 / 3.949 / 3.949 |
| 64 | 1 | 50 % | 7.620 / 7.710 / 7.710 / 7.710 | 13.339 / 13.376 / 13.376 / 13.376 | 8.605 / 8.637 / 8.637 / 8.637 |
| 64 | 1 | 100 % | 13.205 / 13.389 / 13.389 / 13.389 | 19.355 / 20.469 / 20.469 / 20.469 | 14.124 / 14.426 / 14.426 / 14.426 |
| 64 | 8 | 0 % | 0.264 / 0.276 / 0.276 / 0.276 | 5.053 / 5.541 / 5.541 / 5.541 | 1.200 / 1.222 / 1.222 / 1.222 |
| 64 | 8 | 1 % | 0.493 / 0.517 / 0.517 / 0.517 | 5.326 / 5.762 / 5.762 / 5.762 | 1.422 / 1.449 / 1.449 / 1.449 |
| 64 | 8 | 10 % | 1.593 / 1.672 / 1.672 / 1.672 | 6.817 / 6.983 / 6.983 / 6.983 | 2.544 / 2.608 / 2.608 / 2.608 |
| 64 | 8 | 50 % | 6.454 / 6.618 / 6.618 / 6.618 | 12.141 / 12.264 / 12.264 / 12.264 | 7.384 / 7.773 / 7.773 / 7.773 |
| 64 | 8 | 100 % | 12.356 / 12.550 / 12.550 / 12.550 | 18.444 / 19.159 / 19.159 / 19.159 | 13.112 / 13.396 / 13.396 / 13.396 |
| 64 | 32 | 0 % | 0.109 / 0.126 / 0.127 / 0.127 | 4.843 / 4.977 / 5.508 / 5.508 | 1.047 / 1.058 / 1.061 / 1.061 |
| 64 | 32 | 1 % | 0.341 / 0.368 / 0.375 / 0.375 | 5.125 / 5.246 / 5.692 / 5.692 | 1.280 / 1.347 / 1.369 / 1.369 |
| 64 | 32 | 10 % | 1.487 / 1.543 / 1.551 / 1.551 | 6.711 / 6.800 / 6.832 / 6.832 | 2.422 / 2.458 / 2.462 / 2.462 |
| 64 | 32 | 50 % | 6.371 / 6.787 / 6.835 / 6.835 | 12.117 / 12.425 / 12.539 / 12.539 | 7.368 / 7.604 / 8.040 / 8.040 |
| 64 | 32 | 100 % | 12.203 / 12.805 / 12.842 / 12.842 | 18.505 / 19.133 / 19.201 / 19.201 | 13.078 / 13.852 / 14.405 / 14.405 |
| 64 | 128 | 0 % | 0.075 / 0.086 / 0.089 / 0.125 | 4.795 / 4.881 / 5.031 / 5.990 | 1.015 / 1.029 / 1.045 / 1.048 |
| 64 | 128 | 1 % | 0.321 / 0.364 / 0.375 / 0.440 | 5.088 / 5.174 / 5.269 / 5.714 | 1.252 / 1.287 / 1.303 / 1.304 |
| 64 | 128 | 10 % | 1.459 / 1.547 / 1.592 / 1.739 | 6.679 / 6.794 / 7.026 / 7.078 | 2.403 / 2.486 / 2.503 / 2.513 |
| 64 | 128 | 50 % | 6.446 / 6.705 / 6.847 / 6.864 | 12.111 / 12.487 / 12.654 / 13.221 | 7.380 / 7.638 / 7.703 / 7.736 |
| 64 | 128 | 100 % | 12.169 / 12.788 / 12.946 / 13.130 | 18.531 / 19.086 / 19.343 / 19.396 | 13.117 / 13.659 / 13.811 / 13.812 |
| 256 | 1 | 0 % | 6.563 / 6.580 / 6.580 / 6.580 | 27.188 / 28.235 / 28.235 / 28.235 | 7.502 / 7.507 / 7.507 / 7.507 |
| 256 | 1 | 1 % | 7.524 / 7.576 / 7.576 / 7.576 | 28.182 / 28.762 / 28.762 / 28.762 | 8.451 / 8.530 / 8.530 / 8.530 |
| 256 | 1 | 10 % | 12.039 / 12.499 / 12.499 / 12.499 | 33.289 / 33.668 / 33.668 / 33.668 | 12.892 / 12.995 / 12.995 / 12.995 |
| 256 | 1 | 50 % | 31.815 / 32.330 / 32.330 / 32.330 | 55.315 / 55.807 / 55.807 / 55.807 | 33.049 / 35.615 / 35.615 / 35.615 |
| 256 | 1 | 100 % | 55.415 / 55.500 / 55.500 / 55.500 | 81.576 / 82.176 / 82.176 / 82.176 | 55.777 / 56.379 / 56.379 / 56.379 |
| 256 | 8 | 0 % | 0.879 / 0.912 / 0.912 / 0.912 | 21.450 / 22.331 / 22.331 / 22.331 | 1.817 / 1.823 / 1.823 / 1.823 |
| 256 | 8 | 1 % | 1.848 / 2.017 / 2.017 / 2.017 | 22.561 / 23.225 / 23.225 / 23.225 | 2.788 / 2.848 / 2.848 / 2.848 |
| 256 | 8 | 10 % | 6.481 / 6.898 / 6.898 / 6.898 | 27.886 / 28.757 / 28.757 / 28.757 | 7.334 / 7.821 / 7.821 / 7.821 |
| 256 | 8 | 50 % | 26.501 / 27.769 / 27.769 / 27.769 | 50.437 / 52.552 / 52.552 / 52.552 | 27.033 / 28.810 / 28.810 / 28.810 |
| 256 | 8 | 100 % | 49.657 / 52.445 / 52.445 / 52.445 | 76.468 / 79.635 / 79.635 / 79.635 | 50.501 / 53.373 / 53.373 / 53.373 |
| 256 | 32 | 0 % | 0.270 / 0.286 / 0.324 / 0.324 | 20.802 / 21.411 / 22.430 / 22.430 | 1.207 / 1.219 / 1.228 / 1.228 |
| 256 | 32 | 1 % | 1.263 / 1.452 / 1.537 / 1.537 | 21.967 / 22.215 / 22.954 / 22.954 | 2.208 / 2.292 / 2.445 / 2.445 |
| 256 | 32 | 10 % | 5.908 / 6.212 / 6.350 / 6.350 | 27.266 / 27.744 / 29.063 / 29.063 | 6.813 / 7.168 / 7.325 / 7.325 |
| 256 | 32 | 50 % | 26.067 / 27.509 / 27.768 / 27.768 | 49.777 / 51.012 / 51.790 / 51.790 | 26.777 / 28.202 / 28.509 / 28.509 |
| 256 | 32 | 100 % | 49.918 / 52.057 / 52.336 / 52.336 | 76.560 / 78.567 / 78.740 / 78.740 | 50.646 / 53.647 / 55.671 / 55.671 |
| 256 | 128 | 0 % | 0.121 / 0.133 / 0.138 / 0.209 | 20.653 / 20.900 / 21.229 / 22.807 | 1.060 / 1.084 / 1.100 / 1.102 |
| 256 | 128 | 1 % | 1.104 / 1.201 / 1.273 / 1.546 | 21.826 / 21.987 / 22.128 / 23.420 | 2.051 / 2.137 / 2.149 / 2.184 |
| 256 | 128 | 10 % | 5.802 / 6.086 / 6.141 / 6.237 | 27.147 / 27.409 / 28.150 / 28.944 | 6.704 / 6.987 / 7.126 / 7.269 |
| 256 | 128 | 50 % | 26.126 / 27.167 / 27.419 / 27.474 | 49.691 / 50.770 / 53.135 / 53.606 | 26.965 / 27.924 / 28.147 / 28.271 |
| 256 | 128 | 100 % | 49.802 / 51.371 / 51.519 / 51.972 | 76.281 / 78.083 / 79.691 / 82.721 | 50.620 / 52.237 / 52.660 / 52.677 |
| 1024 | 1 | 0 % | 35.877 / 35.905 / 35.905 / 35.905 | 122.870 / 123.487 / 123.487 / 123.487 | 36.797 / 36.965 / 36.965 / 36.965 |
| 1024 | 1 | 1 % | 40.114 / 40.297 / 40.297 / 40.297 | 128.656 / 129.030 / 129.030 / 129.030 | 40.794 / 40.967 / 40.967 / 40.967 |
| 1024 | 1 | 10 % | 59.229 / 59.677 / 59.677 / 59.677 | 149.838 / 151.607 / 151.607 / 151.607 | 59.716 / 59.831 / 59.831 / 59.831 |
| 1024 | 1 | 50 % | 139.490 / 139.829 / 139.829 / 139.829 | 240.598 / 242.817 / 242.817 / 242.817 | 140.071 / 140.491 / 140.491 / 140.491 |
| 1024 | 1 | 100 % | 232.460 / 233.167 / 233.167 / 233.167 | 344.257 / 347.313 / 347.313 / 347.313 | 233.641 / 241.871 / 241.871 / 241.871 |
| 1024 | 8 | 0 % | 4.565 / 4.601 / 4.601 / 4.601 | 91.572 / 92.363 / 92.363 / 92.363 | 5.501 / 5.509 / 5.509 / 5.509 |
| 1024 | 8 | 1 % | 8.616 / 9.022 / 9.022 / 9.022 | 97.216 / 98.097 / 98.097 / 98.097 | 9.523 / 9.722 / 9.722 / 9.722 |
| 1024 | 8 | 10 % | 27.817 / 29.001 / 29.001 / 29.001 | 118.227 / 120.856 / 120.856 / 120.856 | 28.605 / 29.999 / 29.999 / 29.999 |
| 1024 | 8 | 50 % | 109.251 / 112.191 / 112.191 / 112.191 | 211.353 / 212.911 / 212.911 / 212.911 | 109.925 / 112.732 / 112.732 / 112.732 |
| 1024 | 8 | 100 % | 201.009 / 203.300 / 203.300 / 203.300 | 313.034 / 316.459 / 316.459 / 316.459 | 202.459 / 212.322 / 212.322 / 212.322 |
| 1024 | 32 | 0 % | 1.210 / 1.218 / 1.251 / 1.251 | 88.322 / 88.616 / 89.340 / 89.340 | 2.140 / 2.155 / 2.157 / 2.157 |
| 1024 | 32 | 1 % | 5.311 / 5.483 / 5.665 / 5.665 | 93.765 / 94.255 / 94.924 / 94.924 | 6.196 / 6.446 / 6.578 / 6.578 |
| 1024 | 32 | 10 % | 24.706 / 25.539 / 25.573 / 25.573 | 115.541 / 116.750 / 117.785 / 117.785 | 25.380 / 26.233 / 26.322 / 26.322 |
| 1024 | 32 | 50 % | 106.696 / 108.369 / 109.744 / 109.744 | 208.174 / 209.293 / 209.461 / 209.461 | 107.948 / 109.785 / 109.918 / 109.918 |
| 1024 | 32 | 100 % | 200.391 / 201.027 / 202.217 / 202.217 | 312.058 / 313.603 / 317.711 / 317.711 | 200.705 / 201.392 / 202.264 / 202.264 |
| 1024 | 128 | 0 % | 0.369 / 0.377 / 0.382 / 0.418 | 87.580 / 87.901 / 89.409 / 90.336 | 1.300 / 1.324 / 1.345 / 1.415 |
| 1024 | 128 | 1 % | 4.602 / 4.860 / 5.058 / 5.126 | 93.101 / 96.452 / 99.541 / 120.375 | 5.339 / 5.566 / 5.623 / 5.793 |
| 1024 | 128 | 10 % | 24.077 / 24.957 / 25.206 / 25.209 | 114.733 / 115.717 / 116.116 / 116.446 | 24.754 / 25.727 / 26.079 / 26.079 |
| 1024 | 128 | 50 % | 105.887 / 106.978 / 111.795 / 112.790 | 207.473 / 208.978 / 212.152 / 216.785 | 107.243 / 108.293 / 108.861 / 110.514 |
| 1024 | 128 | 100 % | 198.056 / 199.206 / 202.528 / 203.800 | 309.351 / 311.656 / 317.417 / 318.296 | 198.231 / 199.125 / 199.948 / 200.199 |

### Generations

64 MiB of RAM. Each generation changes 16 pages all over it, and all checkpoints are kept. Branches are made of the last of these, and of the first, between which and the pages that nobody has changed the kernel has all later layers. An extent is a run of neighbouring pages that the kernel has in the same layer, and the fragmentation is how many of all neighbours are in different ones; both are asked from the kernel for each page. The degradation is that of the median against the same after one generation.

| Generations | Layers are merged | Branches of | Depth of the chain | Deepest page | Extents | Fragmentation | Fork, µs | First store | Degradation | Second store | End to end, micro-USD | Degradation |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | yes | the last | 1 | 1 | 3 | 0.00 % | 6 | 2.71 / 3.29 / 5.33 / 15.46 | +0.0 % | 1.04 / 1.17 / 1.42 / 6.62 | 0.919 / 1.011 / 1.011 / 1.011 | +0.0 % |
| 1 | yes | the first | 1 | 1 | 3 | 0.00 % | 6 | 2.67 / 3.12 / 5.12 / 9.79 | +0.0 % | 1.04 / 1.08 / 1.21 / 5.29 | 0.917 / 0.956 / 0.956 / 0.956 | +0.0 % |
| 8 | yes | the last | 8 | 1 | 3 | 0.00 % | 6 | 2.75 / 3.50 / 5.42 / 16.46 | +1.6 % | 1.04 / 1.08 / 2.00 / 23.71 | 0.924 / 1.012 / 1.012 / 1.012 | +0.5 % |
| 8 | yes | the first | 8 | 8 | 228 | 5.41 % | 8 | 3.00 / 4.12 / 5.79 / 15.00 | +12.5 % | 1.04 / 1.08 / 2.33 / 9.04 | 1.018 / 1.101 / 1.101 / 1.101 | +11.0 % |
| 32 | yes | the last | 32 | 1 | 3 | 0.00 % | 6 | 2.67 / 3.17 / 5.33 / 28.33 | -1.6 % | 1.04 / 1.12 / 1.21 / 6.17 | 0.916 / 1.047 / 1.047 / 1.047 | -0.3 % |
| 32 | yes | the first | 32 | 32 | 772 | 18.49 % | 18 | 4.62 / 9.42 / 13.25 / 19.12 | +73.5 % | 1.21 / 1.38 / 4.04 / 9.38 | 1.592 / 1.635 / 1.635 / 1.635 | +73.6 % |
| 128 | yes | the last | 0 | 1 | 3 | 0.00 % | 15638 | 1.08 / 1.21 / 1.38 / 5.92 | -60.0 % | 1.08 / 1.12 / 1.17 / 5.96 | 16.315 / 36.270 / 36.270 / 36.270 | +1674.7 % |
| 128 | yes | the first | 0 | 64 | 1317 | 31.60 % | 21 | 7.54 / 18.96 / 24.17 / 39.17 | +182.9 % | 1.25 / 1.58 / 4.17 / 8.50 | 2.523 / 2.869 / 2.869 / 2.869 | +175.1 % |
| 1 | no | the last | 1 | 1 | 3 | 0.00 % | 6 | 2.67 / 3.25 / 5.71 / 14.96 | +0.0 % | 1.04 / 1.17 / 1.38 / 5.92 | 0.907 / 1.061 / 1.061 / 1.061 | +0.0 % |
| 1 | no | the first | 1 | 1 | 3 | 0.00 % | 6 | 2.62 / 2.96 / 4.71 / 7.92 | +0.0 % | 1.04 / 1.08 / 1.12 / 7.79 | 0.898 / 0.928 / 0.928 / 0.928 | +0.0 % |
| 8 | no | the last | 8 | 1 | 3 | 0.00 % | 6 | 2.71 / 3.29 / 4.88 / 16.54 | +1.6 % | 1.04 / 1.08 / 1.17 / 5.54 | 0.931 / 0.994 / 0.994 / 0.994 | +2.6 % |
| 8 | no | the first | 8 | 8 | 228 | 5.41 % | 10 | 3.08 / 4.21 / 7.00 / 32.54 | +17.4 % | 1.04 / 1.17 / 1.33 / 7.04 | 1.055 / 1.153 / 1.153 / 1.153 | +17.5 % |
| 32 | no | the last | 32 | 1 | 3 | 0.00 % | 6 | 2.71 / 3.29 / 4.75 / 15.25 | +1.6 % | 1.04 / 1.08 / 1.25 / 6.42 | 0.936 / 1.039 / 1.039 / 1.039 | +3.2 % |
| 32 | no | the first | 32 | 32 | 772 | 18.49 % | 18 | 5.08 / 10.29 / 14.04 / 29.21 | +93.6 % | 1.21 / 1.46 / 3.96 / 6.88 | 1.720 / 1.778 / 1.778 / 1.778 | +91.6 % |
| 128 | no | the last | 128 | 1 | 3 | 0.00 % | 6 | 2.71 / 3.38 / 5.21 / 19.04 | +1.6 % | 1.04 / 1.12 / 1.38 / 6.88 | 0.913 / 1.019 / 1.019 / 1.019 | +0.6 % |
| 128 | no | the first | 128 | 128 | 2404 | 57.74 % | 20 | 13.71 / 35.12 / 39.17 / 59.96 | +422.2 % | 1.25 / 1.62 / 4.17 / 7.25 | 4.299 / 4.329 / 4.329 / 4.329 | +378.9 % |

## Reuse

The same jobs on the same kernel for each column. In the last one, everything that was reused is done again from scratch and compared.

| Metric | no reuse | reuse | reuse, all repeated |
| :--- | :--- | :--- | :--- |
| Jobs | 24 | 24 | 24 |
| State Reuse Rate | 0.0 % | 87.5 % | 87.5 % |
| Computation Reuse Rate | 0.0 % | 87.5 % | 87.5 % |
| Repeated Failure Rate | 100.0 % | 0.0 % | 0.0 % |
| Invalid Reuse Rate | not checked | not checked | 0.0 % of 63 checks |
| Spent, micro-USD | 960000 | 330000 | 855000 |
| Total time, ms | 20976 | 13644 | 21972 |
| Recorded for, ms | 0.0 | 88.7 | 91.8 |
| Stored, MiB | 1.8 | 3.1 | 3.2 |

### Net Cost Savings

Of the fleet that reuses against the clean room, for all jobs, in micro-USD. The time of the host costs 1000 for each second, and storage 100000 for a GiB and a month, which is as long as all that was recorded is assumed to be kept.

|  | micro-USD |
| :--- | :--- |
| Steps that were not executed | +630000.0 |
| Time of the host, all in all | +7332.1 |
| Storage | -122.8 |
| Repeating one of 16 reuses from scratch | -33333.0 |
| **Net** | +603876.3 |

That is 61.6 % of the 980976 that the clean room costs. Already deducted in the time of the host: 88.7 for recording, and 1827.1 for looking up, checking and restoring.

* Time to Verified Result, median without the first job of each kind: 511 ms with reuse, 874 ms in the clean room.
* All results are the same as in the clean room: yes.
