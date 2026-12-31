# ivm-stage

An offline director for agent-built web apps and simulators. This independent Rust 1.83 workspace has no registry dependencies. The output is one HTML file that opens locally in a modern browser.

## Try Parcel shift

From `extensions/ivm-stage` run

```sh
cargo build --offline --locked
target/debug/ivm-stage validate examples/dispatch/stage.json
target/debug/ivm-stage build examples/dispatch/stage.json --out parcel.html
target/debug/ivm-stage bundle-gallery examples --out morning.html
```

Open `parcel.html`. Six couriers move 108 of 120 parcels. A seventh clears the backlog. The third act removes all couriers and then restores the original inputs. The app computes each result as its sliders change.

- **Take Over** or interact with the app to pause the director. The current app stays mounted. Edit either its controls or the director fields. Changed fields show their original values. Resume and recovery also restore editable controls discovered at startup that the playbook omitted. Any interaction with the app or director fields removes the Verified badge until the app reloads, because restoring inputs cannot restore internal state.
- **Compare baseline** opens another sandbox with the original inputs. This runs a fresh instance, so random or time-dependent results can differ.
- Click an act to explore it manually. **Restore baseline inputs** runs recovery in the same instance. **Reset** reloads the current work at its baseline and clears the interaction state. **Resume Tour** reapplies the current preset and continues the clock. After the final act it starts a fresh tour.

## Playbook

[The example](examples/dispatch/stage.json) is a complete spec. CLI paths use native OS strings, including non-UTF-8 paths on Unix. Invalid inputs and missing files produce an error on stderr and exit code 1. Validation and building use the same loader. Output is replaced by rename after successful generation.

| Field | Meaning |
| --- | --- |
| `title` | Optional display name |
| `artifact_dir` | Optional directory relative to the spec, defaulting to its parent |
| `artifact_path` or `html` | Exactly one self-contained HTML file relative to the artifact directory or its inline UTF-8 contents |
| `acts` | Three objects in baseline, what-if, boundary order |
| `verification_receipt` | Optional reference shared by acts or overridden on one act |
| `incomplete_items` | Work or act array of non-empty strings displayed as limitations |

Each act needs an `inputs` object with 1–64 named strings, numbers or booleans. Keep keys and types constant. Change exactly one value for the what-if. Choose a boundary different from both previous presets. Recovery uses the baseline. The director checks the input difference. The application determines the outcome.

Optional act fields include `title`, `why`, `verified` (defaults to false), `verification_receipt`, `incomplete_items`, and either `command_output` or `command_output_path`. Captured output is displayed as text. The builder never executes commands from an artifact.

### Test evidence

For a verified act set `"verified": true` and supply a reference of this form, using the actual lowercase digest of the receipt file including any trailing newline.

```json
{
  "verification_receipt": {
    "path": "receipts/verdict_run.json",
    "receipt_sha256": "<64 lowercase hex digits>"
  }
}
```

The receipt must report a passing execution and bind it to the exact HTML bytes before the bridge is added. The following illustrates the fields.

```json
{
  "verdict": "pass",
  "tests_executed": 2,
  "artifact_sha256": "<SHA-256 of the tested HTML>",
  "tests_failed": 0,
  "exit_code": 0
}
```

A missing or mismatched digest, failed result, nonpositive or fractional test count, nonzero failure count or exit code, or incomplete receipt prevents verification. An incomplete act cannot declare itself verified. Work-wide limitations stay visible even for acts with passing evidence. The badge describes supplied app tests. The builder checks consistency and integrity of the record. It cannot authenticate the issuer, establish test coverage, or certify a human's edits. Use receipts from a trusted verifier.

### Connecting an app

The injected bridge matches editable input, select and textarea controls by name or ID, sets values and dispatches bubbling input and change events. A radio group is one control matched by its shared name. Its value is the selected option's `value`, or the option's ID when values repeat. Give other controls that share a name distinct IDs to target them individually. For a canvas or custom simulator, handle the preset message in the app itself.

```js
window.addEventListener("message", event => {
  if (event.source !== parent || event.data?.type !== "ivm-stage:preset") return;
  const {inputs, act, recovery} = event.data;
  simulator.setParameters(inputs);
  simulator.render();
});
```

Act numbers are 1 through 3. Recovery sends act 3 with `recovery` set to true. The director reports matched controls separately from message delivery. An unmapped input needs an app listener to affect the simulation.

## Morning Showcase

Give `bundle-gallery` a directory containing one folder per model. Folders are sorted by name. Each gets an equal part of the 60-second timeline, split into thirds with recovery in the second half of the last third. Tabs switch directly to manual control.

An authored `stage.json` takes precedence. Otherwise the loader uses `index.html`, an optional `README.md` heading and limitation sections, optional `sample_io.json`, and local `receipts/verdict_*.json`. A sample can supply all three presets and limitations.

```json
{
  "baseline": {"couriers": 6, "parcels": 120},
  "what_if": {"couriers": 7, "parcels": 120},
  "boundary": {"couriers": 0, "parcels": 120},
  "incomplete_items": ["No traffic model"]
}
```

Without a full triple, the bridge reads live controls and tries one variable, optionally using an `input` object for initial values. For a discovered multiple select, the director shows the selected values as a JSON array and restores the whole selection on recovery. Binary controls can share the what-if and limit. Apps without discoverable controls need authored presets for automatic changes. A missing verdict yields an unverified badge. Failed, insufficient or inconsistent records and known limitations suppress automatic verification. The gallery computes the digest of the selected passing receipt from disk.

For discovered works the loader recognizes Markdown headings such as `Known limitations`, `Known issues`, `Untested`, `未完了` and `未確認`. It collects the headings and their text through nested subsections until a heading of the same or higher level. A recognized heading alone suppresses automatic verification. Use `incomplete_items` to declare limitations explicitly, especially when authoring a `stage.json` or using other headings.

## Isolation and checks

Use a stable, local artifact tree. Input files must be regular UTF-8 files up to 8 MiB each. Paths beneath a playbook cannot be absolute, contain parent traversals or follow symlinks. Place scripts and styles directly in the document. The validator rejects script sources and linked stylesheets, including `data:` versions, because the exported CSP only allows inline scripts and styles. CSS in style elements and attributes may use data URLs and fragments. Inline data favicons are supported. JavaScript can use local canvas and URL APIs, including blob URLs for images and media.

Literal HTTP(S) URLs, even in comments, normally fail validation. Standard XML namespace identifiers in quoted `xmlns` declarations, JavaScript variable declarations such as `const NS = 'http://www.w3.org/2000/svg'`, and direct DOM namespace calls such as `document.createElementNS('http://www.w3.org/2000/svg', 'svg')` are allowed. Validation also rejects literal WebRTC peer connection APIs and STUN/TURN server URLs.

The export embeds HTML-escaped documents in sandboxed `srcdoc` frames with only scripts enabled. The CSP specifies `connect-src 'none'` and `webrtc 'block'` and denies external scripts and form submissions. The bridge disables common WebRTC constructors before the app runs. WebRTC directive support varies by browser. Static inspection cannot resolve arbitrary computed JavaScript or guarantee complete network isolation. Use a network-disabled environment if that guarantee is required. Inline scripts are needed for live apps. The parent renders metadata as text and accepts control messages only from the active frames. App messages cannot assign verification badges. Browser sandboxing provides no CPU quota or independent attestation.

`cargo test --offline --locked` runs the JSON, CLI, artifact-boundary, receipt, output and five-work gallery checks. `python3 tests/browser.py` additionally exercises verified badges, radio groups, apps that rebuild their controls, actual sliders, takeover, independent comparison, reset, recovery, and timed gallery transitions where Python Playwright and Chromium are installed.
