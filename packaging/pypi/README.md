# Portable ledger viewer, experience store and offline stage

<!-- mcp-name: io.github.incierge-labs/incierge-vm -->

Download `SHA256SUMS` and the matching wheel, native archive or MCP bundle from
[GitHub Releases](https://github.com/incierge-labs/incierge-vm/releases).
The wheel needs Python 3.11+ and includes all three native tools. The archive and
MCP bundle run without Python. None of these artifacts starts a VM.

| Host | Archive and bundle target | Wheel tag |
| --- | --- | --- |
| Linux x64, glibc 2.39+ | linux-x86_64 | manylinux_2_39_x86_64 |
| Linux ARM64, glibc 2.39+ | linux-aarch64 | manylinux_2_39_aarch64 |
| macOS 14+ Apple Silicon | macos-arm64 | macosx_14_0_arm64 |
| macOS 14+ Intel | macos-x86_64 | macosx_14_0_x86_64 |
| Windows x64 | windows-x86_64 | win_amd64 |

## Verify and run

In a directory containing the downloaded checksum file and one or more
artifacts, run `sha256sum --check --ignore-missing SHA256SUMS` on Linux.
On macOS use `shasum -a 256 <filename>`, or on Windows use
`Get-FileHash -Algorithm SHA256 <filename>`. Compare the result with the line
for that exact filename in `SHA256SUMS`. A match checks downloaded bytes.
Verify the release source and tag separately.

With one wheel in the current directory, run these commands in a POSIX shell.

```sh
uvx --from ./incierge_vm-*.whl incierge-vm viewer --help
uvx --from ./incierge_vm-*.whl incierge-vm experience --help
uvx --from ./incierge_vm-*.whl ivm-stage --help
uvx --from ./incierge_vm-*.whl ivm-viewer replay-json --help
```

In PowerShell, use the wheel's full path.

```powershell
$wheel = (Get-Item .\incierge_vm-*.whl).FullName
uvx --from $wheel incierge-vm viewer --help
uvx --from $wheel incierge-vm experience --help
uvx --from $wheel ivm-stage --help
uvx --from $wheel ivm-viewer replay-json --help
```

For persistent installation use `uv tool install <wheel-path>`. This installs
`incierge-vm`, `ivm-viewer`, `ivm-experience` and `ivm-stage`. Alternatively, unpack the
`.tar.gz` with `tar -xzf <archive>` and run the tools from `bin/`.

- Run `ivm-viewer verify LEDGER --json` with the adjacent `LEDGER.control`
  directory. See the [viewer integrity limits](https://github.com/incierge-labs/incierge-vm/blob/main/extensions/ivm-viewer/README.md).
- Use `ivm-viewer replay-json LEDGER` or `ivm-viewer replay-html LEDGER`
  to reconstruct flight history. Replay requires a separate `ivm doctor`
  on PATH to authenticate the ledger. Help works without it.
- Run `ivm-stage validate SPEC` and `ivm-stage build SPEC --out tour.html`
  to create a [local interactive tour](https://github.com/incierge-labs/incierge-vm/blob/main/extensions/ivm-stage/README.md).
  The dispatcher also accepts `incierge-vm stage`.
- Run `ivm-experience verify STORE` to verify an existing store. The
  [experience guide](https://github.com/incierge-labs/incierge-vm/blob/main/extensions/ivm-experience/README.md) covers indexing,
  reuse and the million-record workload.
- Import the platform's `.mcpb` into a compatible client and select the ledger
  file when prompted. The server runs `ivm-viewer mcp LEDGER` over stdio.
  It exposes eight named read-only tools and the generic `query` dispatcher.
  The experience and stage binaries are also included in the bundle.

## Maintainer checks

Layer 1 runs the Rust and Python contracts on Linux, Windows and macOS.
Windows uses the same protocol source modules via
`crates/ivm-proto/portable`, excluding the Unix WAG file ledger. Its Cargo
resolution starts from the workspace lock and runs offline. On Windows the
viewer checks ledger file handles. The experience store rejects reparse points
and multiple hard links on the chain, `index.sqlite` and `index.sqlite-journal`.
It pins the index and rollback journal without delete sharing until SQLite
closes. SQLite recovers any pending transaction and uses `TRUNCATE` mode to
leave an empty journal after commit.

Layer 2 builds the bare-metal guest and Apple Silicon workspace, compiles
the workspace tests and runs only the host board, filesystem and guest-core
units. Hosted runners cannot supply the nested HVF boot evidence.

A `vX.Y.Z` or `vX.Y.Z-rcN` tag runs both layers before building all five
targets. Each runner validates the archived manifest with the
[MCPB 0.3 validator](https://github.com/modelcontextprotocol/mcpb/blob/main/CLI.md)
and lists the tools through both the bundled server and the offline `uvx`
installation. It checks stage and replay help, verifies the snapshot's inline
CSS and JavaScript hashes after HTML newline normalization, and tests a
populated store and an incomplete log record.
The final job checks all 15 assets against the per-target digests and creates
a **draft** GitHub Release. Only this job has repository write permission.

On bare-metal Apple Silicon, run `bash scripts/verify_gate.sh` at the tagged
commit and seal the Linux microVM boot receipts. Check the source binding,
attach the sealed receipts to the draft and complete the existing release
approval gate before publication. A hosted build alone cannot satisfy this
gate. The workflow does not publish to PyPI. After separately approved PyPI
publication the same commands can use `uvx --from incierge-vm==VERSION`
in place of the wheel path option.

For a local build, stage ordinary executable copies of all three native binaries
in a clean directory. On Windows include the `.exe` suffix. From the repository
root run the following with the target and version matching the binaries.
The schema check needs Node.js and npm. The smoke test needs `uvx` and a wheel
built for the current machine.

```sh
python3 -B scripts/package_mcpb.py --target linux-x86_64 --version v1.2.3 --bin-dir stage --out-dir dist
python3 -B scripts/tests/test_ci_release_pipeline.py
python3 -m zipfile -e dist/*.mcpb bundle
npx --yes --package=@anthropic-ai/mcpb@2.1.2 mcpb validate bundle/manifest.json
python3 -B scripts/tests/smoke_release_wheel.py dist/*.whl dist/*.mcpb
```

The output directory must be empty. For a wheel-only PEP 517 build, set
`IVM_TARGET` and `IVM_BIN_DIR` (absolute path) and run
`python -m pip wheel --no-deps ./packaging/pypi` from the source checkout.
The version comes from `pyproject.toml`. If set, `IVM_VERSION` must match it.
Keep the root `server.json` and its PyPI package version in sync with this value.
This README is the PyPI description. The MCP registry reads its `mcp-name`
comment to confirm who owns the package, so keep it equal to `name` in
`server.json`.
