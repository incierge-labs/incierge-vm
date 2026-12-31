// SPDX-License-Identifier: Apache-2.0
mod files;
mod json;
mod resources;
mod sha256;
mod spec;

use json::Value;
use std::env;
use std::fs;
use std::io::Write;
use std::path::Path;

type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;

fn escape(text: &str) -> String {
    text.replace('&', "&amp;").replace('<',"&lt;").replace('>',"&gt;")
        .replace('"',"&quot;").replace('\'',"&#39;")
}

fn render(mut works: Vec<Value>, gallery: bool) -> String {
    let mut page = include_str!("stage.html").replace("{{TITLE}}",
        if gallery { "Morning Showcase" } else { "Live Stage" });
    page.push_str("<template id=\"frames\">");
    for work in &mut works {
        let Value::Object(m) = work else { unreachable!() };
        let Value::Str(app) = m.remove("app").unwrap() else { unreachable!() };
        let bridge = include_str!("bridge.js");
        let document = format!(
            "<!doctype html><meta charset=\"utf-8\"><meta http-equiv=\"Content-Security-Policy\" \
             content=\"frame-src 'none'; connect-src 'none'; webrtc 'block'\"><script>{bridge}</script>{app}"
        );
        page.push_str("<iframe sandbox=\"allow-scripts\" referrerpolicy=\"no-referrer\" srcdoc=\"");
        page.push_str(&escape(&document));
        page.push_str("\"></iframe>");
    }
    page.push_str("</template><div hidden id=\"works\">");
    page.push_str(&escape(&Value::Array(works).to_string()));
    page.push_str("</div><script>");
    page.push_str(include_str!("director.js"));
    page.push_str("</script></body></html>\n");
    page
}

fn publish(path: &Path, page: &str) -> Result<()> {
    let mut name = std::ffi::OsString::from(".");
    name.push(path.file_name().ok_or("missing output filename")?);
    name.push(format!(".{}.tmp", std::process::id()));
    let temp = path.with_file_name(name);
    let mut file = fs::OpenOptions::new().write(true).create_new(true).open(&temp)?;
    let result = file.write_all(page.as_bytes()).and_then(|_| file.sync_all());
    drop(file);
    let result = result.and_then(|_| fs::rename(&temp, path));
    if result.is_err() { let _ = fs::remove_file(temp); }
    Ok(result?)
}

const USAGE: &str = "usage: ivm-stage validate SPEC | build SPEC --out HTML | bundle-gallery ROOT --out HTML";

fn run() -> Result<()> {
    let args: Vec<_> = env::args_os().skip(1).collect();
    match args.as_slice() {
        [flag] if flag == "--help" || flag == "-h" => println!("{USAGE}"),
        [cmd, input] if cmd == "validate" => {
            spec::load(Path::new(input))?;
            println!("Valid playbook");
        }
        [cmd, input, flag, out] if flag == "--out" => {
            let works = match cmd.to_str() {
                Some("build") => vec![spec::load(Path::new(input))?],
                Some("bundle-gallery") => spec::gallery(Path::new(input))?,
                _ => return Err("unknown command".into()),
            };
            let count = works.len();
            publish(Path::new(out), &render(works, cmd == "bundle-gallery"))?;
            println!("Built {count} work(s) in {}", Path::new(out).display());
        }
        _ => return Err(USAGE.into()),
    }
    Ok(())
}

fn main() {
    if let Err(e) = run() {
        eprintln!("ivm-stage: {e}");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn json_round_trip_and_invalid_data() {
        use super::json::parse;
        let v = parse(r#"{"a":[null,true,false,-1e-3,"\ud83d\ude80\n\""]}"#).unwrap();
        assert_eq!(parse(&v.to_string()).unwrap(), v);
        assert!(v.to_string().contains('🚀'));
        for bad in [r#"{"a":1,"\u0061":0}"#, "01", "1e999", "[1,]", r#""\udfff""#, "{}!"] {
            assert!(parse(bad).is_err(), "{bad}");
        }
    }
}
