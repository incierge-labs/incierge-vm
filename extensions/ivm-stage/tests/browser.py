"""Optional end-to-end checks. Run with Python Playwright and its Chromium installed."""
from hashlib import sha256
import json
from pathlib import Path
import shutil
import subprocess
from tempfile import TemporaryDirectory

from playwright.sync_api import expect, sync_playwright


ROOT = Path(__file__).resolve().parents[1]
DEMO = ROOT / "examples" / "dispatch"


def build(command, source, target):
    subprocess.run(["cargo", "run", "--offline", "--locked", "--", command,
                    source, "--out", target], cwd=ROOT, check=True)


# Every input event rebuilds all controls from state, as small vanilla apps often do.
CONTROLS = """<!doctype html><main></main><button>Boost</button><output></output><script>
const state = {qty: "1", size: "2", plan: "basic"};
let boost = 0;
function render() {
  document.querySelector("main").innerHTML =
    ["qty", "size"].map(k => `<input type=range name=${k} max=9 value=${state[k]}>`).join("") +
    ["basic", "pro"].map(v => `<input type=radio name=plan value=${v}
      ${state.plan === v ? "checked" : ""}>`).join("");
  document.querySelector("output").textContent =
    [state.qty, state.size, state.plan, boost].join(" ");
}
document.addEventListener("input", e => { state[e.target.name] = e.target.value; render(); });
document.querySelector("button").onclick = () => { boost++; render(); };
render();
</script>"""


def verified_work(folder):
    """Write a playbook with a passing receipt for CONTROLS and return the receipt hash."""
    folder.mkdir(parents=True)
    app = CONTROLS.encode()
    (folder / "index.html").write_bytes(app)
    receipt = json.dumps({"verdict": "pass", "tests_executed": 3,
                          "artifact_sha256": sha256(app).hexdigest()}).encode()
    (folder / "verdict.json").write_bytes(receipt)
    digest = sha256(receipt).hexdigest()
    base = {"qty": 1, "size": 2, "plan": "basic"}
    acts = [{"inputs": inputs, "verified": True} for inputs in
            (base, {**base, "size": 5}, {**base, "plan": "pro"})]
    acts[2]["verified"] = False
    (folder / "stage.json").write_text(json.dumps({
        "title": folder.name, "artifact_path": "index.html", "acts": acts,
        "verification_receipt": {"path": "verdict.json", "receipt_sha256": digest}}))
    return digest


def exercise_verified(page, directory):
    works = directory / "verified"
    for name in "AB":
        digest = verified_work(works / name)
    output = directory / "verified.html"
    build("bundle-gallery", works, output)
    page.goto(output.as_uri())
    live = page.frame_locator("#live iframe")
    state, badge = live.locator("output"), page.locator("#badge")

    # Handlers replace the DOM during injection. Later controls must still apply.
    page.locator("#acts button").nth(1).click()
    expect(state).to_have_text("1 5 basic 0")
    expect(page.locator("#status")).to_contain_text("3 of 3 controls matched")
    expect(badge).to_have_text("Verified · 3 tests")
    expect(page.locator("#hash")).to_contain_text(digest)
    page.locator("#acts button").last.click()
    expect(state).to_have_text("1 2 pro 0")
    expect(badge).to_have_text("Unverified")
    expect(page.locator("#hash")).to_be_empty()
    page.locator("#recover").click()
    expect(state).to_have_text("1 2 basic 0")

    # Mapped edits, unmapped buttons and director fields all void the badge
    # until the app is reloaded, even when a preset restores the inputs.
    plan = page.locator("#params label").filter(has_text="plan").locator("input")
    for edit, result in [
        (lambda: live.locator("input[value=pro]").click(), "1 2 pro 0"),
        (lambda: live.locator("button").click(), "1 2 basic 1"),
        (lambda: plan.fill("pro"), "1 2 pro 0"),
    ]:
        page.locator("#reset").click()
        expect(page.locator("#status")).to_contain_text("3 of 3 controls matched")
        expect(badge).to_have_text("Verified · 3 tests")
        edit()
        expect(state).to_have_text(result)
        expect(plan).to_have_value(result.split()[2])
        expect(page.locator("#mode")).to_have_text("Human control")
        expect(badge).to_contain_text("Unverified after human interaction")
        page.locator("#acts button").first.click()
        expect(state).to_contain_text("1 2 basic")
        expect(badge).to_contain_text("Unverified after human interaction")
        expect(badge).not_to_have_class("pass")
    page.locator("#reset").click()
    expect(badge).to_have_text("Verified · 3 tests")

    # Force the first resumed frame to predate the click at a work boundary.
    page.locator("#tabs button").last.click()
    expect(page.locator("#status")).to_contain_text("3 of 3 controls matched")
    page.locator("#compare").click()
    page.evaluate("""() => {
      window.titles = [];
      new MutationObserver(() => titles.push(document.querySelector("#title").textContent))
        .observe(document.querySelector("#title"), {childList: true});
      const now = performance.now.bind(performance);
      performance.now = () => now() + 100;
      document.querySelector("#resume").click();
      performance.now = now;
    }""")
    page.wait_for_timeout(300)
    assert page.evaluate("titles.every(title => title === 'B')")
    expect(page.locator("#title")).to_have_text("B")
    expect(page.locator("#original")).to_be_visible()


def exercise_discovery(page, directory):
    works = directory / "discovery"
    cases = [
        ('<input type="number" name="qty" min="0" max="10">',
         {"qty": 5}, ("5", "0", "10")),
        ('<select name="level"><option>1</option><option>2</option><option>3</option></select>',
         {"level": 1}, ("1", "2", "3")),
        ('<input type="range" name="rate" min="0.1" max="0.3" step="0.1" value="0.1">',
         None, ("0.1", "0.2", "0.3")),
        ('<select multiple name="items"><option selected>A</option><option selected>B</option>'
         '<option>C</option></select>', None, (["A", "B"], ["B"], ["A", "B", "C"])),
    ]
    for i, (html, sample, _) in enumerate(cases):
        folder = works / str(i)
        folder.mkdir(parents=True)
        (folder / "index.html").write_text(html)
        if sample:
            (folder / "sample_io.json").write_text(json.dumps({"input": sample}))
    output = directory / "discovery.html"
    build("bundle-gallery", works, output)
    page.goto(output.as_uri())
    live = page.frame_locator("#live iframe").locator("input,select")
    for i, (_, _, (base, alternative, limit)) in enumerate(cases):
        page.locator("#tabs button").nth(i).click()
        check = expect(live).to_have_values if isinstance(base, list) else expect(live).to_have_value
        for button, expected in [(None, base), ("#acts button:nth-child(2)", alternative),
                                 ("#acts button:nth-child(3)", limit), ("#recover", base)]:
            if button:
                page.locator(button).click()
            expect(page.locator("#status")).to_contain_text("1 of 1 controls matched")
            check(expected)
            expect(page.locator("#params .changed")).to_have_count(int(expected != base))
    # Use a trusted keyboard event so the bridge reports the human edit.
    live.press("End")
    expect(page.locator("#params input")).to_have_value('["C"]')
    page.locator("#params input").fill('["B","C"]')
    expect(live).to_have_values(["B", "C"])
    page.locator("#acts button").first.click()
    expect(live).to_have_values(["A", "B"])


def exercise(page, directory):
    output = directory / "demo.html"
    build("build", DEMO / "stage.json", output)
    page.goto(output.as_uri())
    live = page.frame_locator("#live iframe")
    expect(page.locator("#status")).to_contain_text("2 of 2 controls matched")
    expect(live.locator("#left")).to_have_text("12")
    expect(page.locator("#badge")).to_contain_text("unverified")
    assert live.locator("body").evaluate("""() => [
        "RTCPeerConnection", "webkitRTCPeerConnection", "mozRTCPeerConnection", "RTCIceGatherer"
    ].every(name => typeof window[name] === "undefined")""")
    page.locator("#take").click()
    expect(page.locator("#resume")).to_be_visible()
    page.locator("#acts button").nth(1).click()
    expect(live.locator("#left")).to_have_text("0")
    page.locator("#compare").click()
    baseline = page.frame_locator("#original iframe")
    expect(baseline.locator("#left")).to_have_text("12")
    page.locator("#resume").click()
    live.locator("#couriers").press("ArrowLeft")
    expect(page.locator("#mode")).to_have_text("Human control")
    expect(live.locator("#left")).to_have_text("12")
    page.locator("#params input").first.fill("3")
    expect(live.locator("#left")).to_have_text("66")
    expect(baseline.locator("#left")).to_have_text("12")
    page.locator("#acts button").last.click()
    expect(live.locator("#left")).to_have_text("120")
    page.locator("#recover").click()
    expect(live.locator("#left")).to_have_text("12")
    page.locator("#reset").click()
    expect(page.locator("#original")).to_be_hidden()
    expect(live.locator("#couriers")).to_have_value("6")
    expect(page.locator("#progress")).to_have_attribute("value", "0")

    works = directory / "works"
    for name in "ABCDE":
        folder = works / name
        folder.mkdir(parents=True)
        shutil.copyfile(DEMO / "index.html", folder / "index.html")
        (folder / "sample_io.json").write_text(
            '{"baseline":{"couriers":6},"what_if":{"couriers":7},"boundary":{"couriers":0}}'
        )
    (works / "C" / "sample_io.json").write_text('{"input":{"couriers":12}}')
    (works / "D" / "sample_io.json").unlink()
    (works / "D" / "index.html").write_text("""
        <input type=checkbox name=feature value=a checked>
        <input type=checkbox name=feature value=b>
        <canvas width=8 height=8></canvas><img alt="preview">
        <script>
        document.querySelector('canvas').toBlob(blob => {
          document.querySelector('img').src = URL.createObjectURL(blob);
        });
        </script>
    """)
    gallery = directory / "gallery.html"
    build("bundle-gallery", works, gallery)
    page.goto(gallery.as_uri())
    expect(page.locator("#tabs button")).to_have_count(5)
    expect(live.locator("#left")).to_have_text("0", timeout=7000)
    expect(live.locator("#left")).to_have_text("120", timeout=6000)
    expect(live.locator("#left")).to_have_text("12", timeout=4000)
    expect(page.locator("#title")).to_have_text("B", timeout=4000)

    # The playbook only names couriers. Direct parcel edits must stay visible
    # and must not leak into a resumed comparison or recovery.
    expect(page.locator("#status")).to_contain_text("2 of 2 controls matched")
    live.locator("#parcels").press("End")
    expect(page.locator("#mode")).to_have_text("Human control")
    expect(live.locator("#left")).to_have_text("72")
    parcels = page.locator("#params label").filter(has_text="parcels").locator("input")
    expect(parcels).to_have_value("180")
    page.locator("#compare").click()
    expect(baseline.locator("#left")).to_have_text("12")
    page.locator("#resume").click()
    expect(live.locator("#left")).to_have_text("12")
    expect(parcels).to_have_value("120")
    page.locator("#acts button").nth(1).click()
    expect(live.locator("#left")).to_have_text("0")
    expect(baseline.locator("#left")).to_have_text("12")
    page.locator("#acts button").last.click()
    expect(live.locator("#left")).to_have_text("120")
    live.locator("#parcels").press("End")
    expect(live.locator("#left")).to_have_text("180")
    page.locator("#recover").click()
    expect(live.locator("#left")).to_have_text("12")
    expect(live.locator("#parcels")).to_have_value("120")

    page.locator("#tabs button").nth(2).click()
    expect(live.locator("#couriers")).to_have_value("12")
    page.locator("#acts button").nth(1).click()
    expect(live.locator("#couriers")).to_have_value("6")
    page.locator("#acts button").last.click()
    expect(live.locator("#couriers")).to_have_value("0")
    page.locator("#recover").click()
    expect(live.locator("#couriers")).to_have_value("12")

    page.locator("#tabs button").nth(3).click()
    expect(page.locator("#status")).to_contain_text("2 of 2 controls matched")
    boxes = live.locator("input[name=feature]")
    expect(boxes.first).to_be_checked()
    expect(boxes.last).not_to_be_checked()
    expect(live.locator("img")).to_have_js_property("naturalWidth", 8)
    boxes.last.check()
    expect(page.locator("#params input").last).to_be_checked()
    page.locator("#acts button").nth(1).click()
    expect(boxes.first).not_to_be_checked()
    expect(boxes.last).not_to_be_checked()

    page.locator("#tabs button").last.click()
    expect(page.locator("#title")).to_have_text("E")
    expect(page.locator("#mode")).to_have_text("Human control")
    page.locator("#resume").click()
    expect(page.locator("#mode")).to_have_text("Tour complete", timeout=15000)
    expect(live.locator("#left")).to_have_text("12")


if __name__ == "__main__":
    (ROOT / "target").mkdir(exist_ok=True)
    with TemporaryDirectory(dir=ROOT / "target") as temp, sync_playwright() as runtime:
        browser = runtime.chromium.launch()
        page = browser.new_page()
        errors = []
        page.on("pageerror", lambda exc: errors.append(str(exc)))
        page.on("request", lambda req: errors.append(req.url) if req.url.startswith("http") else None)
        exercise(page, Path(temp))
        exercise_verified(page, Path(temp))
        exercise_discovery(page, Path(temp))
        assert not errors, errors
        browser.close()
