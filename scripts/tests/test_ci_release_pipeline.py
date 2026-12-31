#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Portable release contracts, including offline checks in the dev guest."""
import ast
import base64
import csv
from email import message_from_bytes
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tarfile
import tempfile
import tomllib
import unittest
from urllib.request import urlopen
import zipfile

ROOT = Path(__file__).resolve().parents[2]
PYPI = ROOT / "packaging/pypi"
PACK = ROOT / "scripts/package_mcpb.py"
MCP_SCHEMA = "https://static.modelcontextprotocol.io/schemas/2025-10-17/server.schema.json"
TARGETS = {
    "linux-x86_64": ("x86_64-unknown-linux-gnu", "manylinux_2_39_x86_64"),
    "linux-aarch64": ("aarch64-unknown-linux-gnu", "manylinux_2_39_aarch64"),
    "macos-arm64": ("aarch64-apple-darwin", "macosx_14_0_arm64"),
    "macos-x86_64": ("x86_64-apple-darwin", "macosx_14_0_x86_64"),
    "windows-x86_64": ("x86_64-pc-windows-msvc", "win_amd64"),
}


def offline_workflow(text):
    """Only the block mappings, mapping lists and JSON scalars used here."""
    lines = [s for s in text.splitlines() if s.strip() and not s.lstrip().startswith("#")]
    stack = [(-2, {})]
    for i, line in enumerate(lines):
        key = line.lstrip()
        indent = len(line) - len(key)
        while indent <= stack[-1][0]:
            stack.pop()
        _, parent = stack[-1]
        if isinstance(parent, list) and key.startswith("- "):
            parent.append({})
            parent = parent[-1]
            stack.append((indent, parent))
            key = key[2:]
            indent += 2
        if isinstance(parent, list):
            raise ValueError(line)
        if isinstance(parent, str):
            continue  # body of a literal script
        name, sep, raw = key.partition(":")
        name = name.strip('"')
        raw = raw.strip()
        if not sep or name in parent:
            raise ValueError(line)
        if not raw:
            obj = [] if lines[i+1].lstrip().startswith("- ") else {}
            stack.append((indent, obj))
        elif raw == "|":
            body = []
            for following in lines[i+1:]:
                if not following.startswith(" " * (indent + 2)):
                    break
                body.append(following[indent+2:])
            obj = "\n".join(body) + "\n"
            stack.append((indent, obj))
        elif raw.startswith(('"', '[', '{')) or raw in ("false", "true"):
            obj = json.loads(raw)
        else:
            obj = raw
        parent[name] = obj
    return stack[0][1]


def workflow(name):
    text = (ROOT / ".github/workflows" / name).read_text(encoding="utf-8")
    result = offline_workflow(text)
    try:
        import yaml
    except ModuleNotFoundError:
        if os.environ.get("GITHUB_ACTIONS"):
            raise
    else:
        if yaml.safe_load(text) != result:
            raise ValueError(f"unsupported or ambiguous YAML in {name}")
    return result


def commands(job):
    return "\n".join(step.get("run", "") for step in job["steps"])


def permissions(data, release=False):
    if data.get("permissions") != {"contents": "read"}:
        raise ValueError("expected explicit read-only permissions")
    for name, job in data["jobs"].items():
        if release and name == "release":
            if job.get("permissions") != {"contents": "write"}:
                raise ValueError("only contents: write may create the draft")
        elif "permissions" in job:
            raise ValueError("unexpected job permission override")
        for step in job.get("steps", []):
            if "uses" in step and not re.fullmatch(r"actions/[\w-]+@[0-9a-f]{40}", step["uses"]):
                raise ValueError("unlocked action")


def launch(package, ledger):
    """Build the command as a registry client does, with the package between both lists."""
    def values(field):
        for arg in package.get(field, []):
            if arg["type"] != "positional":
                raise ValueError("unexpected named argument")
            if "value" in arg:
                yield arg["value"]
            elif arg["valueHint"] == "ledger" and arg["isRequired"] and arg["format"] == "filepath":
                yield ledger
            else:
                raise ValueError("undeclared input")
    return [package["runtimeHint"], *values("runtimeArguments"),
            f"{package['identifier']}=={package['version']}", *values("packageArguments")]


def registry(server, project, readme):
    """Registry rules that need neither its schema nor PyPI."""
    for field in ("title", "description"):
        if not 1 <= len(server[field]) <= 100:
            raise ValueError(f"{field} must have 1 to 100 characters")
    package, = server["packages"]
    if not server["version"] == package["version"] == project["version"]:
        raise ValueError("version differs from pyproject.toml")
    if launch(package, "LEDGER") != ["uvx", f"{project['name']}=={project['version']}",
                                     "viewer", "mcp", "LEDGER"]:
        raise ValueError("command does not start the server")
    if f"<!-- mcp-name: {server['name']} -->" not in readme.splitlines():
        raise ValueError("PyPI description does not name the server")


class Pipeline(unittest.TestCase):
    def test_layers(self):
        ci = workflow("ci.yml")
        permissions(ci)
        self.assertEqual(set(ci["on"]), {"push", "pull_request", "workflow_call"})
        portable = ci["jobs"]["portable"]
        self.assertCountEqual(portable["strategy"]["matrix"]["os"],
                              ["ubuntu-latest", "windows-latest", "macos-latest"])
        self.assertEqual(portable["runs-on"], "${{ matrix.os }}")
        runs = commands(portable)
        for path in ("crates/ivm-proto", "extensions/ivm-viewer",
                     "extensions/ivm-experience", "extensions/ivm-stage"):
            self.assertIn(f"cargo test --locked --manifest-path {path}/Cargo.toml", runs)
        self.assertIn("cargo test --offline --manifest-path crates/ivm-proto/portable/Cargo.toml", runs)
        proto = ROOT / "crates/ivm-proto"
        modules = set(re.findall(r"^pub mod (\w+);", (proto / "src/lib.rs").read_text(), re.M))
        paths = re.findall(r'#\[path = "../src/(\w+).rs"\]', (proto / "portable/lib.rs").read_text())
        self.assertCountEqual(paths, modules - {"ledger"})
        self.assertIn("jsonschema[format-nongpl]==", runs)
        self.assertIn("test_ci_release_pipeline.py", runs)
        self.assertIn("ExperienceContract.test_metrology", runs)
        self.assertNotIn("--workspace", runs)
        host = ci["jobs"]["apple"]
        self.assertEqual(host.get("needs"), "portable")
        self.assertIn(host["runs-on"], ("macos-14", "macos-latest"))
        steps = commands(host)
        for cmd in ('test "$(uname -m)" = arm64', "cargo build --locked --workspace",
                    "cargo metadata --locked --format-version 1 --manifest-path fuzz/Cargo.toml",
                    "crates/ivm-guest-kernel/Cargo.toml --target aarch64-unknown-none",
                    "-p ivm-vmm --lib board::tests::", "-p ivm-driver --lib tree::tests::"):
            self.assertIn(cmd, steps)
        for line in steps.splitlines():
            if line.startswith("cargo test"):
                self.assertRegex(line, r"--no-run|--lib (board|tree)::tests:: \| tee ")
        self.assertNotIn("verify_gate.sh", steps + runs)

    def test_macos_runner_peak(self):
        # workflow() compares the entire offline parse with PyYAML when available.
        jobs = workflow("ci.yml")["jobs"]
        host = jobs["apple"]

        def peak():
            portable = jobs["portable"]["strategy"]["matrix"]["os"].count("macos-latest")
            apple = int(host["runs-on"] == "macos-latest")
            if host.get("needs") == "portable":
                return max(portable, apple)
            return portable + apple

        self.assertEqual(peak(), 1)
        del host["needs"]
        self.assertEqual(peak(), 2)

    def test_viewer_checkout_uses_lf(self):
        attributes = (ROOT / ".gitattributes").read_text(encoding="utf-8")
        # The private projection must carry the checkout rules into the
        # standalone export. Normalize the rules file itself on CRLF checkouts.
        manifest = ROOT / "state/v0_1_release_manifest.json"
        if manifest.is_file():
            files = json.loads(manifest.read_bytes())["public"]["files"]
            self.assertEqual(files.get(".gitattributes"), hashlib.sha256(attributes.encode()).hexdigest())
        for name in ("style.css", "page.js"):
            path = "extensions/ivm-viewer/src/assets/" + name
            self.assertIn(path + " text eol=lf", attributes.splitlines())
            self.assertNotIn(b"\r", (ROOT / path).read_bytes())

    def test_release(self):
        data = workflow("release.yml")
        permissions(data, release=True)
        self.assertEqual(data["on"], {"push": {"tags": ["v*"]}})
        jobs = data["jobs"]
        self.assertEqual(jobs["verify"]["uses"], "./.github/workflows/ci.yml")
        build = jobs["build"]
        self.assertEqual(build["needs"], "verify")
        rows = build["strategy"]["matrix"]["include"]
        self.assertEqual([r["target"] for r in rows if r["runner"] == "macos-latest"],
                         ["macos-arm64"])
        self.assertCountEqual([(r["target"], r["triple"]) for r in rows],
                              [(name, t[0]) for name, t in TARGETS.items()])
        self.assertEqual(build["runs-on"], "${{ matrix.runner }}")
        for cmd in ("cargo build --release --locked", "for tool in ivm-viewer ivm-experience ivm-stage; do",
                    "scripts/package_mcpb.py", "uvx --offline --from"):
            self.assertIn(cmd, commands(build))
        self.assertIn("python -m zipfile -e dist/*.mcpb bundle", commands(build))
        self.assertIn("@anthropic-ai/mcpb@2.1.2 mcpb validate bundle/manifest.json", commands(build))
        self.assertIn("smoke_release_wheel.py dist/*.whl dist/*.mcpb", commands(build))
        self.assertEqual(jobs["release"]["needs"], "build")
        for cmd in ("sha256sum --strict --check SHA256SUMS", "gh release create", "--draft",
                    "*.whl *.tar.gz *.mcpb", "scripts/verify_gate.sh", "bare-metal"):
            self.assertIn(cmd, commands(jobs["release"]))

    def test_reject_unpinned_permissions(self):
        for name in ("ci.yml", "release.yml"):
            data = workflow(name)
            for bad in ("write-all", {}, {"contents": "write"}, {"contents": "read", "actions": "write"}):
                with self.assertRaises(ValueError):
                    permissions(dict(data, permissions=bad), name == "release.yml")
        for job in ("build", "release"):
            data = workflow("release.yml")
            data["jobs"][job]["permissions"] = {"contents": "write", "id-token": "write"}
            with self.assertRaises(ValueError):
                permissions(data, True)

    def test_reject_mutable_action(self):
        ci = workflow("ci.yml")
        ci["jobs"]["portable"]["steps"][0]["uses"] = "actions/checkout@main"
        with self.assertRaises(ValueError):
            permissions(ci)

    def test_official_registry_schema(self):
        """All three CI runners must validate the entire manifest, including URI formats."""
        try:
            import jsonschema
        except ModuleNotFoundError:
            if os.environ.get("GITHUB_ACTIONS"):
                raise
            self.skipTest("official MCP schema check needs jsonschema[format-nongpl] and network")

        # Only the versioned registry URL is trusted, even for a changed manifest.
        with urlopen(MCP_SCHEMA, timeout=30) as response:
            schema = json.load(response)
        validator_type = jsonschema.validators.validator_for(schema)
        validator_type.check_schema(schema)
        validator = validator_type(schema, format_checker=validator_type.FORMAT_CHECKER)
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        validator.validate(server)
        with self.assertRaises(jsonschema.ValidationError):
            validator.validate(dict(server, websiteUrl=42))

    def test_registry_manifest(self):
        project = tomllib.loads((PYPI / "pyproject.toml").read_text(encoding="utf-8"))["project"]
        server = json.loads((ROOT / "server.json").read_text(encoding="utf-8"))
        self.assertEqual(server["$schema"], MCP_SCHEMA)
        self.assertEqual(server["websiteUrl"], "https://incierge.jp/incierge-vm/")
        self.assertEqual(server["title"], "incierge-vm Ledger Viewer & Experience Server")
        self.assertEqual(server["name"], "io.github.incierge-labs/incierge-vm")
        self.assertEqual(server["repository"], {
            "url": "https://github.com/incierge-labs/incierge-vm", "source": "github",
        })
        readme = (PYPI / project["readme"]).read_text(encoding="utf-8")
        registry(server, project, readme)
        package, = server["packages"]
        self.assertEqual(package["registryType"], "pypi")
        self.assertEqual(package["registryBaseUrl"], "https://pypi.org")
        self.assertEqual(package["identifier"], project["name"])
        self.assertEqual(package["transport"], {"type": "stdio"})
        self.assertEqual(package.get("environmentVariables", []), [])
        arguments = package["packageArguments"]
        optional = [*arguments[:-1], dict(arguments[-1], isRequired=False)]
        repeated = [{"type": "positional", "value": v} for v in ("--from", "incierge-vm", "incierge-vm")]
        for bad in (dict(server, description="x" * 101), dict(server, version="0.0.0"),
                    dict(server, name=server["name"] + "-other"),
                    dict(server, packages=[dict(package, version="0.0.0")]),
                    dict(server, packages=[dict(package, runtimeArguments=repeated)]),
                    dict(server, packages=[dict(package, packageArguments=arguments[:-1])]),
                    dict(server, packages=[dict(package, packageArguments=optional)])):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                registry(bad, project, readme)
        with self.assertRaises(ValueError):
            registry(server, project, "")
        build = commands(workflow("release.yml")["jobs"]["build"])
        self.assertIn('Path("server.json")', build)
        self.assertIn('release_version(os.environ["GITHUB_REF_NAME"])', build)

    def test_entry_points(self):
        project = tomllib.loads((PYPI / "pyproject.toml").read_text())
        self.assertEqual(project["build-system"], {
            "requires": [], "build-backend": "build_backend", "backend-path": ["."],
        })
        self.assertEqual(project["project"]["name"], "incierge-vm")
        self.assertEqual(project["project"]["scripts"], {
            "incierge-vm": "ivm_tools:main", "ivm-viewer": "ivm_tools:viewer",
            "ivm-experience": "ivm_tools:experience", "ivm-stage": "ivm_tools:stage",
        })
        for path in (PACK, PYPI / "ivm_tools/__init__.py", PYPI / "build_backend.py",
                     ROOT / "scripts/tests/smoke_release_wheel.py"):
            ast.parse(path.read_text(encoding="utf-8"), filename=str(path))


class Bundles(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.stage = self.root / "stage"
        self.stage.mkdir()
        for name in ("ivm-viewer", "ivm-experience", "ivm-stage",
                     "ivm-viewer.exe", "ivm-experience.exe", "ivm-stage.exe"):
            path = self.stage / name
            path.write_bytes(name.encode() + b"\0\n")
            path.chmod(0o755)

    def generate(self, target="linux-x86_64", version="v1.2.3-rc1", directory=None, out="dist", ok=True):
        dest = self.root / out
        proc = subprocess.run([sys.executable, "-B", PACK, "--target", target, "--version", version,
                               "--bin-dir", directory or self.stage, "--out-dir", dest],
                              capture_output=True, text=True)
        if ok:
            self.assertEqual(proc.returncode, 0, proc.stderr)
        else:
            self.assertEqual(proc.returncode, 2, proc.stderr)
            self.assertFalse(dest.exists())
        return dest

    def check_hashes(self, manifest, files):
        self.assertCountEqual(manifest.decode().splitlines(),
                              [hashlib.sha256(data).hexdigest() + "  " + name
                               for name, data in files.items()])

    def test_five_distributions(self):
        for target, (_, platform) in TARGETS.items():
            with self.subTest(target=target):
                dist = self.generate(target, out=target)
                exe = ".exe" if target == "windows-x86_64" else ""
                names = ["bin/ivm-viewer" + exe, "bin/ivm-experience" + exe, "bin/ivm-stage" + exe]
                sums = dist / ("SHA256SUMS-" + target)
                assets = {p.name: p.read_bytes() for p in dist.iterdir() if p != sums}
                self.assertEqual(len(assets), 3)
                self.check_hashes(sums.read_bytes(), assets)
                bundle, = dist.glob("*.mcpb")
                with zipfile.ZipFile(bundle) as z:
                    self.assertCountEqual(z.namelist(), names + ["manifest.json", "SHA256SUMS", "LICENSE", "NOTICE"])
                    self.check_hashes(z.read("SHA256SUMS"), {n: z.read(n) for n in z.namelist() if n != "SHA256SUMS"})
                    manifest = json.loads(z.read("manifest.json"))
                    self.assertEqual(set(manifest), {
                        "manifest_version", "name", "version", "description", "author",
                        "license", "compatibility", "user_config", "server",
                    })
                    self.assertEqual(manifest["manifest_version"], "0.3")
                    self.assertEqual(manifest["version"], "1.2.3-rc1")
                    os_name = {"windows": "win32", "macos": "darwin", "linux": "linux"}
                    self.assertEqual(manifest["compatibility"], {"platforms": [os_name[target.split("-")[0]]]})
                    self.assertEqual(manifest["user_config"]["ledger"]["type"], "file")
                    self.assertTrue(manifest["user_config"]["ledger"]["required"])
                    self.assertEqual(manifest["server"], {
                        "type": "binary", "entry_point": names[0],
                        "mcp_config": {"command": "${__dirname}/" + names[0],
                                       "args": ["mcp", "${user_config.ledger}"]},
                    })
                    for n in z.namelist():
                        self.assertEqual((z.getinfo(n).external_attr >> 16) & 0o7777,
                                         0o755 if n in names else 0o644)
                    for n in names:
                        self.assertEqual(z.read(n), (self.stage / Path(n).name).read_bytes())
                native, = dist.glob("*.tar.gz")
                with tarfile.open(native) as archive:
                    self.assertCountEqual(archive.getnames(), names + ["LICENSE", "NOTICE"])
                    for n in names:
                        self.assertEqual(archive.getmember(n).mode, 0o755)
                        self.assertEqual(archive.extractfile(n).read(), (self.stage / Path(n).name).read_bytes())
                wheel, = dist.glob("*.whl")
                self.assertEqual(wheel.name, f"incierge_vm-1.2.3rc1-py3-none-{platform}.whl")
                with zipfile.ZipFile(wheel) as z:
                    record, = [n for n in z.namelist() if n.endswith("/RECORD")]
                    rows = list(csv.reader(z.read(record).decode().splitlines()))
                    self.assertCountEqual([row[0] for row in rows], z.namelist())
                    for name, digest, size in rows:
                        if name != record:
                            data = z.read(name)
                            want = base64.urlsafe_b64encode(hashlib.sha256(data).digest()).rstrip(b"=")
                            self.assertEqual((digest, size), ("sha256=" + want.decode(), str(len(data))))
                    for n in names:
                        self.assertEqual(z.read("ivm_tools/" + n), (self.stage / Path(n).name).read_bytes())
                        self.assertEqual((z.getinfo("ivm_tools/" + n).external_attr >> 16) & 0o7777, 0o755)
                    metadata = message_from_bytes(z.read(record[:-6] + "METADATA"))
                    self.assertEqual(metadata["Version"], "1.2.3rc1")
                    self.assertEqual(metadata["Description-Content-Type"], "text/markdown")
                    self.assertEqual(metadata.get_payload(decode=True).decode("utf-8"),
                                     (PYPI / "README.md").read_text(encoding="utf-8"))
                    self.assertIn(f"Tag: py3-none-{platform}\n", z.read(record[:-6] + "WHEEL").decode())
                    scripts = z.read(record[:-6] + "entry_points.txt").splitlines()
                    self.assertIn(b"ivm-experience = ivm_tools:experience", scripts)
                    self.assertIn(b"ivm-stage = ivm_tools:stage", scripts)
                    self.assertIn(b"ivm-viewer = ivm_tools:viewer", scripts)
                if target == "linux-x86_64":
                    again = self.generate(target, out="again")
                    for name, data in assets.items():
                        self.assertEqual((again / name).read_bytes(), data)
                    assets[bundle.name] += b"changed"
                    with self.assertRaises(AssertionError):
                        self.check_hashes(sums.read_bytes(), assets)

    def test_reject_missing_and_empty_binaries(self):
        for tool in ("ivm-viewer", "ivm-experience", "ivm-stage"):
            path = self.stage / tool
            path.unlink()
            self.generate(ok=False)
            path.touch(mode=0o755)
            self.generate(ok=False)
            path.write_bytes(b"restored")

    def test_reject_traversal_and_links(self):
        self.generate(version="../1.0.0", ok=False)
        self.generate(target="linux-x86_64/../../other", ok=False)
        self.generate(directory=self.stage / ".." / "stage", ok=False)
        self.generate(out="stage/../outside", ok=False)
        path = self.stage / "ivm-viewer"
        os.link(path, self.root / "alias")
        self.generate(ok=False)
        if os.name == "posix":
            path.unlink()
            path.symlink_to("../alias")
            self.generate(ok=False)

    @unittest.skipUnless(os.name == "posix", "Unix permission bits")
    def test_reject_untrusted_mode(self):
        for mode in (0o777, 0o4755, 0o644):
            (self.stage / "ivm-viewer").chmod(mode)
            self.generate(ok=False)

    def test_dispatch(self):
        # Real subprocesses prove argument boundaries and exit-code propagation.
        script = self.root / "__init__.py"
        shutil.copyfile(PYPI / "ivm_tools/__init__.py", script)
        (self.root / "bin").mkdir()

        def invoke(*args):
            env = dict(os.environ, PYTHONHOME=sys.base_prefix)
            env["PATH"] = str(Path(sys.executable).parent) + os.pathsep + env["PATH"]
            return subprocess.run([sys.executable, "-B", script, *args], env=env, capture_output=True)

        self.assertEqual(invoke("../viewer").returncode, 2)
        self.assertEqual(invoke("viewer").returncode, 127)
        for tool in ("viewer", "experience", "stage"):
            binary = self.root / "bin" / ("ivm-" + tool + (".exe" if os.name == "nt" else ""))
            if os.name == "nt":
                shutil.copy(sys.executable, binary)
            else:
                import shlex
                binary.write_text(f'#!/bin/sh\nexec {shlex.quote(sys.executable)} "$@"\n')
                binary.chmod(0o755)
            result = invoke(tool, "-c", "import sys; print(sys.argv[1]); sys.exit(9)", "two words & $arg")
            self.assertEqual(result.returncode, 9, result.stderr)
            self.assertEqual(result.stdout.strip(), b"two words & $arg")
            binary.unlink()


if __name__ == "__main__":
    unittest.main()
