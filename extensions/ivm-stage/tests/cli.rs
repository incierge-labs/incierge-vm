use std::fs;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicUsize, Ordering};

// Receipt digests cover the LF example, including on CRLF checkouts.
fn app() -> &'static str {
    static APP: std::sync::LazyLock<String> = std::sync::LazyLock::new(|| {
        include_str!("../examples/dispatch/index.html").replace("\r\n", "\n")
    });
    &APP
}

const SPEC: &str = include_str!("../examples/dispatch/stage.json");
// Fixture digests generated independently with Python hashlib.
const APP_HASH: &str = "55c1135a84930805dce0b8b3f31b22fd29a756d45ca1108e2f7cd95c12d53efa";
const PASS: &str = "6deafa782d68f735d1b0298af579770e296fc6b811243f276299763011d82816";
const EMPTY: &str = "4d931520f0bc2776cf54801aeb20d062f6d1f1cfa68219cb9e6500aa2e6dfc16";

fn receipt(n: impl std::fmt::Display) -> String {
    format!(r#"{{"verdict":"pass","tests_executed":{n},"artifact_sha256":"{APP_HASH}"}}"#)
}

fn verified(hash: &str) -> String {
    SPEC.replace("null", &format!(r#"{{"path":"proof.json","receipt_sha256":"{hash}"}}"#))
        .replace("false","true")
}

struct Fixture(PathBuf);

impl Fixture {
    fn new() -> Self {
        static ID: AtomicUsize = AtomicUsize::new(0);
        let dir = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("target")
            .join(format!("fixture-{}-{}",std::process::id(),ID.fetch_add(1, Ordering::Relaxed)));
        fs::create_dir_all(&dir).unwrap();
        let f = Self(dir);
        f.put("stage.json",SPEC);
        f.put("index.html", app());
        f
    }

    fn put(&self, path: &str, text: &str) {
        let target = self.0.join(path);
        fs::create_dir_all(target.parent().unwrap()).unwrap();
        fs::write(target,text).unwrap();
    }

    fn run(&self, cmd: &str, ok: bool) -> String {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_ivm-stage"));
        cli.current_dir(&self.0).arg(cmd)
            .arg(if cmd == "bundle-gallery" { "works" } else { "stage.json" });
        if cmd != "validate" { cli.args(["--out","show.html"]); }
        let out = cli.output().unwrap();
        let err = String::from_utf8(out.stderr).unwrap();
        assert_eq!(out.status.code(),Some(if ok {0} else {1}),"{cmd}: {err}");
        if ok && cmd != "validate" {
            fs::read_to_string(self.0.join("show.html")).unwrap()
        } else { err }
    }

    fn invalid(&self, spec: &str, reason: &str) {
        self.put("stage.json",spec);
        let err = self.run("validate",false);
        assert!(err.contains(reason),"{err}");
    }
}

impl Drop for Fixture {
    fn drop(&mut self) { fs::remove_dir_all(&self.0).unwrap(); }
}

#[test]
fn help_lists_all_commands_without_input() {
    let output = Command::new(env!("CARGO_BIN_EXE_ivm-stage"))
        .arg("--help")
        .output()
        .unwrap();
    assert!(output.status.success());
    let help = String::from_utf8(output.stdout).unwrap();
    for command in ["ivm-stage validate", "build SPEC", "bundle-gallery ROOT"] {
        assert!(help.contains(command), "{help}");
    }
}

fn check_stage(page: &str, count: usize) {
    assert_eq!(page.matches("<iframe sandbox=\"allow-scripts\"").count(),count);
    assert_eq!(page.matches("srcdoc=\"").count(),count);
    assert_eq!(page.matches("<script>").count(),1);
    assert!(!page.contains("allow-same-origin"));
    assert_eq!(page.matches("webrtc &#39;block&#39;").count(), count);
    assert_eq!(page.matches("Object.defineProperty(window, name").count(), count);
    let director = fs::read_to_string("src/director.js").unwrap();
    assert!(page.contains(&director), "stale director in exported page");
    for call in director.split("$(\"").skip(1) {
        let id = call.split('"').next().unwrap();
        assert_eq!(page.matches(&format!("id=\"{id}\"")).count(),1,"director needs {id}");
    }
    for needle in ["Content-Security-Policy","default-src 'none'","connect-src 'none'","webrtc 'block'",
        "img-src data: blob:;", "media-src data: blob:;",
        "自分で触る / Take Over","Resume Tour","Reset","Compare baseline","未完了 / 未確認",
        "ivm-stage:preset","pointerdown","requestAnimationFrame","Boundary &amp; Recovery",
        "ivm:edit","ivm:ready","Unverified","Verified · ","60000","&lt;script&gt;"] {
        assert!(page.contains(needle),"missing {needle}");
    }
}

#[test]
fn builds_real_app_with_scoped_receipt_and_captured_text() {
    let f = Fixture::new();
    f.put("proof.json",&receipt(2));
    f.put("result.txt","2 passed <checked>");
    f.put("stage.json",&verified(PASS).replace("\"verified\": true",
        "\"verified\": true, \"command_output_path\":\"result.txt\""));
    f.run("validate",true);
    let page = f.run("build",true);
    check_stage(&page,1);
    assert!(page.contains("Math.min(team * 18, parcels)"));
    assert!(page.contains("2 passed &lt;checked&gt;"));
    assert_eq!(page.matches(PASS).count(),1);
    assert_eq!(page.matches("&quot;receipt&quot;:null").count(),2);
    assert!(page.contains("Travel time"));
    assert!(page.contains("&quot;couriers&quot;:7"));
    assert_eq!(page,f.run("build",true));
}

#[test]
fn no_bluff_or_stale_proof_and_no_partial_output() {
    let f = Fixture::new();
    let original = f.run("build",true);
    f.invalid(&SPEC.replace("false","true"),"receipt_sha256");
    f.invalid(&verified(" "),"non-empty");
    f.put("proof.json",&receipt(0));
    f.invalid(&verified(EMPTY),"executed tests");
    f.invalid(&verified(PASS),"mismatch");
    f.put("proof.json",&receipt(2));
    f.invalid(&verified(PASS).replace("\"verified\": true",
        "\"verified\": true, \"incomplete_items\":[\"unfinished\"]"),"incomplete");
    f.put("index.html",&format!("{} ", app()));
    f.invalid(&verified(PASS),"exact artifact");
    f.run("build",false);
    assert_eq!(original,fs::read_to_string(f.0.join("show.html")).unwrap());
}

#[test]
fn receipt_counts_must_be_integral_before_rounding() {
    let f = Fixture::new();
    for (count, hash) in [
        ("1.0000000000000001", "261f9adaefa22a34cc1afc8a189687bbeb2a54ef1e6edaa2cba02d7e8911469d"),
        ("10000000000000001e-16", "c127bab87bcc0cd2ccfa46bb8fba79d553cb8b23f1daeda4baa28a13bc7331a7"),
    ] {
        f.put("proof.json", &receipt(count));
        f.invalid(&verified(hash), "integer");
    }
    f.put("proof.json", &receipt("10.00e-1"));
    f.put("stage.json", &verified("3c5867d41612e852b8299ab0df61cc857368c8168aff62b74f60f1303ce821b9"));
    f.run("validate",true);
}

#[test]
fn rejects_invalid_comparisons_and_ambiguous_claims() {
    let f = Fixture::new();
    f.invalid(&SPEC.replace(": 7,",": 6,"),"exactly one");
    f.invalid(&SPEC.replace("7, \"parcels\": 120","7, \"parcels\": 100"),"exactly one");
    f.invalid(&SPEC.replace(": 0,",": 6,"),"boundary");
    f.invalid(&SPEC.replace("false","\"false\""),"boolean");
    f.invalid(&SPEC.replace("false","true,\"verified\":false"),"duplicate");
}

#[test]
fn confines_artifacts_and_supplementary_files() {
    let f = Fixture::new();
    f.put("app/index.html", app());
    let rooted = SPEC.replace("\"artifact_path\"", "\"artifact_dir\":\"app\",\"artifact_path\"");
    f.put("stage.json",&rooted);
    f.run("validate",true);
    for name in ["../index.html","/etc/passwd","sub/../../index.html"] {
        f.invalid(&rooted.replace("index.html",name),"relative artifact path");
    }
    f.invalid(&rooted.replace("\"verified\"", "\"command_output_path\":\"../stage.json\",\"verified\""),
        "relative artifact path");
    f.invalid(&verified(PASS).replace("proof.json","../proof.json"),"relative artifact path");
}

#[test]
#[cfg(unix)]
fn refuses_links_at_any_depth_and_in_gallery() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.put("works/A/index.html", app());
    symlink("works/A/index.html",f.0.join("link")).unwrap();
    symlink("works/A",f.0.join("alias")).unwrap();
    for name in ["link","alias/index.html"] {
        f.invalid(&SPEC.replace("index.html",name),"symlink");
    }
    f.run("bundle-gallery",true);
    symlink("index.html",f.0.join("works/A/sample_io.json")).unwrap();
    assert!(f.run("bundle-gallery",false).contains("symlink"));
}

#[cfg(unix)]
#[test]
fn permits_system_aliases_above_cli_inputs_only() {
    use std::os::unix::fs::symlink;
    let f = Fixture::new();
    f.put("real/demo/stage.json", SPEC);
    f.put("real/demo/index.html", app());
    symlink("real", f.0.join("tmp")).unwrap();
    let run = |cmd: &str, path: &str, expected| {
        let mut cli = Command::new(env!("CARGO_BIN_EXE_ivm-stage"));
        cli.arg(cmd).arg(f.0.join(path));
        if cmd != "validate" { cli.arg("--out").arg(f.0.join("show.html")); }
        let out = cli.output().unwrap();
        assert_eq!(out.status.code(), Some(expected), "{out:?}");
    };
    run("validate", "tmp/demo/stage.json", 0);
    run("build", "tmp/demo/stage.json", 0);
    f.put("real/demo/A/index.html", app());
    run("bundle-gallery", "tmp/demo", 0);
    run("bundle-gallery", "tmp", 1);
    run("bundle-gallery", "tmp/", 1);
    symlink("A", f.0.join("real/demo/nested")).unwrap();
    f.put("real/demo/stage.json", &SPEC.replace("index.html", "nested/index.html"));
    run("validate", "tmp/demo/stage.json", 1);
    run("bundle-gallery", "tmp/demo", 1);
}

#[test]
fn rejects_remote_and_unresolved_resources() {
    let f = Fixture::new();
    for app in ["<script src='https://example.invalid/app.js'></script>",
        "<style>div{background:url(HTTP://example.invalid)}</style>",
        "<script>fetch('hTTps://example.invalid')</script>", "<img src='//example.invalid'>",
        "<style>p{background:url(../external.png)}</style>",
        "<script src='../outside.js'></script>", "<link href='local.css'>"] {
        f.put("index.html",app);
        f.run("validate",false);
        f.run("build",false);
        f.put("works/A/index.html",app);
        f.run("bundle-gallery",false);
    }
    let inline = SPEC.replace("\"artifact_path\": \"index.html\"","\"html\":\"<input id='couriers'>\"");
    f.put("stage.json",&inline);
    f.run("validate",true);
    f.invalid(&inline.replace("<input","<img src='https://example.invalid'><input"),"network");
}

#[test]
fn untrusted_content_cannot_become_director_markup() {
    let f = Fixture::new();
    let text = "</div></script><script>bad()</script><img onerror='bad()'>&";
    f.put("stage.json",&SPEC.replace("Parcel shift",text).replace("Travel time",text));
    f.put("index.html",&format!("{}</iframe></template>{text}", app()));
    let page = f.run("build",true);
    assert!(!page.contains("<script>bad()"));
    assert!(!page.contains("<img onerror"));
    assert_eq!(page.matches("</template>").count(),1);
    assert_eq!(page.matches("&lt;script&gt;bad()&lt;/script&gt;").count(),3);
    assert!(!page.contains("innerHTML"));
}

#[test]
fn morning_gallery_discovers_five_works_and_withholds_unsupported_badges() {
    let f = Fixture::new();
    for name in ["E","B","A","D","C"] {
        let dir = format!("works/{name}");
        f.put(&format!("{dir}/index.html"), app());
        f.put(&format!("{dir}/README.md"),&format!("# Model {name} <demo>"));
        f.put(&format!("{dir}/sample_io.json"),
            r#"{"baseline":{"couriers":5},"what_if":{"couriers":9},"boundary":{"couriers":0}}"#);
        f.put(&format!("{dir}/receipts/verdict_test.json"),
            &receipt(if name == "A" || name == "B" {2} else {0}));
    }
    f.put("works/B/receipts/verdict_fail.json",
        r#"{"verdict":"fail","incomplete_items":["Keyboard navigation"]}"#);
    f.put("works/C/README.md","# Model C\n## Limitations\n- Requires manual calibration");
    let page = f.run("bundle-gallery",true);
    check_stage(&page,5);
    assert!(page.contains("Morning Showcase"));
    assert!(page.contains("Requires manual calibration"));
    assert!(page.contains("Keyboard navigation"));
    assert_eq!(page.matches(PASS).count(),3);
    assert_eq!(page.matches("&quot;couriers&quot;:9").count(),5);
    assert_eq!(page.matches("insufficient test evidence").count(),4);
    assert!(page.find("Model A &lt;demo&gt;").unwrap() < page.find("Model E").unwrap());
    f.put("works/E/sample_io.json",r#"{"baseline":{"x":1},"what_if":{"x":1},"boundary":{"x":0}}"#);
    assert!(f.run("bundle-gallery",false).contains("exactly one"));
}

#[test]
fn gallery_keeps_known_and_nested_limitations_until_peer_heading() {
    let f = Fixture::new();
    f.put("works/A/index.html", app());
    f.put("works/A/receipts/verdict_run.json", &receipt(2));
    for (section, item) in [
        ("## Known Limitations\n- Payment flow is not implemented", "Payment flow"),
        ("## Limitations\n### Performance\n- Untested above 10 rows", "Untested above"),
        ("## 未確認\n### 表示\n- 小画面での動作", "小画面での動作"),
        ("Known issues\n------------\n* Missing export", "Missing export"),
        ("## Known limitations\n### No keyboard navigation\n### Export is not implemented",
            "No keyboard navigation&quot;,&quot;Export is not implemented"),
        ("## Not implemented: export", "Not implemented: export"),
        ("## Limitations\n### Safari\nNot tested.", "Safari&quot;,&quot;Not tested."),
        ("## Known issues\n#42 export crashes on empty input", "#42 export crashes"),
        ("## Known issues\n1. Export crashes\n---", "1. Export crashes"),
        ("## Known issues\n- Export crashes\n  on empty input\n---\n- No undo", "No undo"),
        ("## Known issues\n```sh\n# crashes\n```\n- No undo", "No undo"),
        ("```sh\n# setup\n```\n## Known issues\n- No undo", "No undo"),
    ] {
        f.put("works/A/README.md", &format!("# App\n{section}\n## Usage\nUnrelated text"));
        let page = f.run("bundle-gallery", true);
        assert!(page.contains(item), "{section}");
        assert!(!page.contains("Unrelated text"));
        assert!(!page.contains(PASS));
        assert_eq!(page.matches("&quot;receipt&quot;:null").count(), 3);
    }
    f.put("works/A/README.md", "# App\n## Usage\n### Performance\nOpen the app");
    assert_eq!(f.run("bundle-gallery", true).matches(PASS).count(), 3);
}

#[test]
fn accepts_offline_javascript_svg_and_entities_in_all_commands() {
    let f = Fixture::new();
    for (name, app) in [
        ("A", r#"<canvas></canvas><script>
            'use strict'
// setup
            const player = "A", n = 1, compute = x => x;
            const label = 'Turn: ' + player;
            const display = `Turn: ${n}`;
            compute(
	// first argument
                42);
            const canvas = document.querySelector("canvas");
            const state = {turn: 1, turns: 5};
            const data = canvas.toDataURL();
            const link = new URL(data);
            URL.revokeObjectURL(URL.createObjectURL(new Blob([data])));
        </script>"#),
        ("B", r#"<svg xmlns="http://www.w3.org/2000/svg"></svg>
            <svg
              xmlns = "http://www.w3.org/2000/svg"
              xmlns:xlink="http://www.w3.org/1999/xlink"></svg>"#),
        ("C", r#"<script>document.createElementNS('http://www.w3.org/2000/svg','svg');
            const NS = 'http://www.w3.org/2000/svg';
            let size = 4, XLINK="http://www.w3.org/1999/xlink";
            document.createElementNS(NS, 'svg');</script>"#),
        ("D", r#"<link rel="icon" href="data:,">
            <link href="data:image/png;base64,AA==" rel="shortcut icon">
            <meta http-equiv="X-UA-Compatible" content="IE=edge"><button>&#9654;</button>"#),
        ("E", r#"<style>p{background:url(data:image/png;base64,AA==)}</style>
            <p style="filter:url(#blur)">Test</p>"#),
    ] {
        f.put("index.html", app);
        f.run("validate", true);
        f.run("build", true);
        f.put(&format!("works/{name}/index.html"), app);
    }
    let page = f.run("bundle-gallery", true);
    check_stage(&page, 5);
    for marker in ["toDataURL()", "createElementNS", "&amp;#9654;", "url(#blur)"] {
        assert!(page.contains(marker), "{marker}");
    }
}

#[test]
fn refuses_csp_incompatible_resources_and_network_references() {
    let f = Fixture::new();
    for app in [
        r#"<script src="data:text/javascript;base64,YWxlcnQoMSk="></script>"#,
        r#"<link rel="stylesheet" href="data:text/css;base64,YXt9">"#,
        r#"<link href="data:text/css,body{}" rel="alternate stylesheet">"#,
        r#"<link rel="icon" href="icon.png">"#,
        r#"<script>fetch('//example.invalid')</script>"#,
        "<script>fetch('ht\ntps://example.invalid')</script>",
        r#"<script>const server = "turn:relay.invalid:3478"</script>"#,
        r#"<script>const server = "TURN:[::1]:3478"</script>"#,
        r#"<SCRIPT type="text/javascript" data-label="a > b" SRC = 'data:,x'></SCRIPT>"#,
        r#"<div style="background-image:url('sibling.png')"></div>"#,
        r#"<style>@import "other.css";</style>"#,
        r#"<script>fetch('http://www.w3.org/2000/svg')</script>"#,
        r#"<img src="http://www.w3.org/2000/svg">"#,
        r#"<script>const i = new Image(); i.src = 'http://www.w3.org/2000/svg'</script>"#,
        r#"<script>var location = 'http://www.w3.org/2000/svg'</script>"#,
        r#"<script>const NS = 'http://example.invalid/2000/svg'</script>"#,
        r#"<svg xmlns="http://www.w3.org/2000/svg/other"></svg>"#,
        r#"<a href="h&#116;tps&#58;//example.invalid">link</a>"#,
        r#"<button onclick="fetch('h&#x74;tps&#58;//example.invalid')">open</button>"#,
        r#"<script>const p = new RTCPeerConnection()</script>"#,
        r#"<script>const servers = ['stun:example.invalid']</script>"#,
        r#"<script>const servers = ['turns:example.invalid']</script>"#,
    ] {
        f.put("index.html", app);
        f.run("validate", false);
        f.run("build", false);
        f.put("works/A/index.html", app);
        f.run("bundle-gallery", false);
    }
}

#[cfg(unix)]
#[test]
fn cli_preserves_non_unicode_paths_and_reports_errors_without_panicking() {
    use std::ffi::OsStr;
    use std::os::unix::ffi::OsStrExt;
    let f = Fixture::new();
    let path = OsStr::from_bytes(b"play\xff.json");
    let out = OsStr::from_bytes(b"show\xfe.html");
    let root = OsStr::from_bytes(b"works\xfd");
    let run = |args: &[&OsStr], code| {
        let result = Command::new(env!("CARGO_BIN_EXE_ivm-stage"))
            .current_dir(&f.0).args(args).output().unwrap();
        assert_eq!(result.status.code(), Some(code), "{result:?}");
        if code == 1 {
            assert!(result.stderr.starts_with(b"ivm-stage: "), "{result:?}");
        }
    };
    let exercise = |spec: &OsStr, output: &OsStr, gallery: &OsStr| {
        run(&["validate".as_ref(), spec], 0);
        run(&["build".as_ref(), spec, "--out".as_ref(), output], 0);
        let page = || fs::read_to_string(f.0.join(output)).unwrap();
        assert!(page().contains("Parcel shift"));
        f.put("works/A/index.html", app());
        fs::rename(f.0.join("works"), f.0.join(gallery)).unwrap();
        run(&["bundle-gallery".as_ref(), gallery, "--out".as_ref(), output], 0);
        assert!(page().contains("Morning Showcase"));
    };

    // Always exercise successful non-ASCII paths, including on APFS.
    f.put("実演 台本.json", SPEC);
    exercise("実演 台本.json".as_ref(), "舞台.html".as_ref(), "作品".as_ref());

    run(&["validate".as_ref(), path], 1);
    run(&[path, path, "--out".as_ref(), out], 1);
    match fs::write(f.0.join(path), SPEC) {
        Ok(()) => exercise(path, out, root),
        // Darwin EILSEQ. The volume rejects the filename before the CLI can read it.
        Err(e) if cfg!(target_os = "macos") && e.raw_os_error() == Some(92) => {
            run(&["build".as_ref(), "stage.json".as_ref(), "--out".as_ref(), out], 1);
            run(&["bundle-gallery".as_ref(), root, "--out".as_ref(), "舞台.html".as_ref()], 1);
            assert!(fs::read_to_string(f.0.join("舞台.html")).unwrap().contains("Morning Showcase"));
        }
        Err(e) => panic!("could not create non-UTF-8 playbook: {e}"),
    }
}

