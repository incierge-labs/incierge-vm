use crate::files::{child, data, entries, exists, read};
use crate::resources::{application, offline};
use crate::json::{self, object, Map, Value, Value::*};
use crate::{sha256, Result};
use std::path::Path;

fn digest(bytes: &str) -> String {
    sha256::digest(bytes.as_bytes()).iter().map(|b| format!("{b:02x}")).collect()
}

fn required<'a>(m: &'a Map, field: &str) -> Result<&'a Value> {
    m.get(field).ok_or_else(|| format!("missing {field}").into())
}

fn fields(m: &Map, allowed: &[&str]) -> Result<()> {
    if let Some(k) = m.keys().find(|k| !allowed.contains(&k.as_str())) {
        return Err(format!("unknown field {k}").into());
    }
    Ok(())
}

fn label(m: &Map, field: &str, fallback: &str) -> Result<Value> {
    Ok(Str(m.get(field).map(Value::text).transpose()?.unwrap_or(fallback).into()))
}

fn limitations(m: &Map) -> Result<Vec<Value>> {
    let mut items = vec![];
    if let Some(v) = m.get("incomplete_items") {
        for item in v.array()? { items.push(Str(item.text()?.into())); }
    }
    Ok(items)
}

fn proof(bytes: &str, app_hash: &str) -> Result<Value> {
    let receipt = json::parse_with_integer_fields(bytes, &["tests_executed", "tests_failed", "exit_code"])?;
    let r = receipt.object()?;
    let passed = required(r, "verdict")?.text()?.eq_ignore_ascii_case("pass");
    let count = required(r, "tests_executed")?;
    let executed = matches!(count, Number(n) if *n > 0.0);
    if !passed || !executed || required(r, "artifact_sha256")?.text()? != app_hash ||
        r.get("tests_failed").is_some_and(|v| v != &Number(0.0)) ||
        r.get("exit_code").is_some_and(|v| v != &Number(0.0)) ||
        !limitations(r)?.is_empty()
    {
        return Err("receipt requires passing executed tests for these exact artifact bytes".into());
    }
    Ok(object([
        ("receipt_sha256", Str(digest(bytes))),
        ("tests_executed", count.clone()),
    ]))
}

fn receipt(dir: &Path, reference: &Value, app_hash: &str) -> Result<Value> {
    if reference == &Null { return Ok(Null); }
    let r = reference.object()?;
    fields(r, &["path","receipt_sha256"])?;
    let expected = required(r, "receipt_sha256")?.text()?;
    let bytes = read(&child(dir, required(r, "path")?.text()?)?)?;
    if digest(&bytes) != expected {
        return Err("receipt_sha256 mismatch".into());
    }
    proof(&bytes, app_hash)
}

fn inputs(v: &Value) -> Result<&Map> {
    let m = v.object()?;
    if m.is_empty() || m.len() > 64 { return Err("expected 1 to 64 inputs".into()); }
    for (k,v) in m {
        if k.trim().is_empty() || matches!(k.as_str(), "__proto__" | "constructor" | "prototype") ||
            !matches!(v, Bool(_) | Str(_) | Number(_))
        {
            return Err("expected named scalar inputs".into());
        }
        if let Str(s) = v { offline(s)?; }
    }
    Ok(m)
}

fn differences(a: &Map, b: &Map) -> Result<usize> {
    if !a.keys().eq(b.keys()) || a.iter().any(|(k,v)|
        std::mem::discriminant(v) != std::mem::discriminant(&b[k]))
    {
        return Err("presets must preserve input names and types".into());
    }
    Ok(a.iter().filter(|(k,v)| b[*k] != **v).count())
}

fn compare(acts: &[Value]) -> Result<()> {
    if acts.len() != 3 { return Err("expected three acts".into()); }
    let presets = acts.iter().map(|a| inputs(required(a.object()?, "inputs")?))
        .collect::<Result<Vec<_>>>()?;
    if differences(presets[0], presets[1])? != 1 {
        return Err("what-if must change exactly one baseline input".into());
    }
    if differences(presets[0], presets[2])? == 0 || differences(presets[1], presets[2])? == 0 {
        return Err("use a distinct boundary preset".into());
    }
    Ok(())
}

const WHY: [&str; 3] = [
    "Start with the original settings and watch the result.",
    "Change one input and compare the result with the baseline.",
    "Try a limit, then restore the original settings.",
];

pub fn load(path: &Path) -> Result<Value> {
    let raw = data(path)?;
    let m = raw.object()?;
    fields(m, &["title","artifact_dir","artifact_path","html","acts",
        "verification_receipt","incomplete_items"])?;
    let parent = path.parent().unwrap_or(Path::new("."));
    let dir = match m.get("artifact_dir") {
        Some(v) => child(parent, v.text()?)?,
        None => parent.to_owned(),
    };
    if !dir.as_os_str().is_empty() && !dir.is_dir() { return Err("invalid artifact_dir".into()); }
    let app = match (m.get("artifact_path"), m.get("html")) {
        (Some(p), None) => read(&child(&dir, p.text()?)?)?,
        (None, Some(s)) => s.text()?.to_owned(),
        _ => return Err("provide exactly one of artifact_path or html".into()),
    };
    application(&app)?;
    let hash = digest(&app);
    let shared = receipt(&dir, m.get("verification_receipt").unwrap_or(&Null), &hash)?;
    let acts = required(m, "acts")?.array()?;
    compare(acts)?;
    let mut scenes = vec![];
    for (i,act) in acts.iter().enumerate() {
        let a = act.object()?;
        fields(a, &["title","why","inputs","verified","verification_receipt",
            "incomplete_items","command_output","command_output_path"])?;
        let verified = match a.get("verified") {
            None | Some(Bool(false)) => false,
            Some(Bool(true)) => true,
            _ => return Err("verified must be boolean".into()),
        };
        let evidence = match a.get("verification_receipt") {
            Some(r) => receipt(&dir, r, &hash)?,
            None => shared.clone(),
        };
        let missing = limitations(a)?;
        if verified && (evidence == Null || !missing.is_empty()) {
            return Err("verified act requires a receipt_sha256 with executed test proof and no incomplete items".into());
        }
        let output = match (a.get("command_output"), a.get("command_output_path")) {
            (None, None) => String::new(),
            (Some(s), None) => s.text()?.to_owned(),
            (None, Some(p)) => read(&child(&dir, p.text()?)?)?,
            _ => return Err("choose only one command output source".into()),
        };
        offline(&output)?;
        scenes.push(object([
            ("title", label(a,"title","")?),
            ("why", label(a,"why",WHY[i])?),
            ("inputs", a["inputs"].clone()),
            ("receipt", if verified { evidence } else { Null }),
            ("missing", Array(missing)),
            ("output", Str(output)),
        ]));
    }
    Ok(object([
        ("title", label(m,"title","Live demonstration")?),
        ("app", Str(app)),
        ("acts", Array(scenes)),
        ("missing", Array(limitations(m)?)),
    ]))
}

fn limitation_heading(heading: &str) -> bool {
    let heading = heading.to_ascii_lowercase();
    let mut previous = "";
    for word in heading.split(|c: char| !c.is_ascii_alphanumeric()).filter(|s| !s.is_empty()) {
        if matches!(word, "limitation" | "limitations" | "incomplete" | "untested" |
            "unverified" | "unfinished" | "caveats" | "todo") ||
            previous == "known" && matches!(word, "issue" | "issues" | "bugs" | "gaps") ||
            previous == "not" && matches!(word, "tested" | "implemented" | "supported")
        {
            return true;
        }
        previous = word;
    }
    ["未完了", "未確認", "未検証", "未実装", "未対応", "制限", "制約", "既知の問題", "既知の課題"]
        .iter().any(|term| heading.contains(term))
}

// Return the marker of a fenced code block. Backticks later in the line mean
// that it is inline code instead.
fn fence(line: &str) -> Option<&str> {
    let mark = line.chars().next().filter(|c| matches!(c, '`' | '~'))?;
    let rest = line.trim_start_matches(mark);
    let run = &line[..line.len() - rest.len()];
    (run.len() >= 3 && !(mark == '`' && rest.contains('`'))).then_some(run)
}

// Text after an ordered or unordered list marker.
fn list_item(line: &str) -> Option<&str> {
    let rest = line.trim_start_matches(|c: char| c.is_ascii_digit());
    let rest = if rest.len() < line.len() {
        rest.strip_prefix(['.', ')'])
    } else {
        rest.strip_prefix(['-', '*', '+'])
    }?;
    rest.starts_with([' ', '\t']).then(|| rest.trim_start())
}

fn readme_limitations(markdown: &str) -> Vec<Value> {
    let mut items = Vec::new();
    let mut section = None;
    let mut code: Option<&str> = None;
    // A rule after a list item or quote does not turn its text into a heading.
    let mut nested = false;
    let mut blank = false;
    let mut lines = markdown.lines().peekable();
    while let Some(raw) = lines.next() {
        let line = raw.trim();
        if line.is_empty() { blank = true; continue; }
        let indent = raw.len() - raw.trim_start().len();
        if blank && indent == 0 { nested = false; }
        blank = false;
        let body = list_item(line);
        if let Some(open) = code {
            if fence(line) == Some(line) && line.starts_with(open) { code = None; continue; }
        } else {
            nested |= body.is_some() || line.starts_with('>');
            code = fence(body.unwrap_or(line));
            if code.is_some() { continue; }
        }
        let plain = code.is_none() && indent < 4 && !raw.starts_with('\t');
        let heading = line.trim_start_matches('#');
        let hashes = line.len() - heading.len();
        let atx = plain && (1..=6).contains(&hashes) &&
            (heading.is_empty() || heading.starts_with([' ', '\t']));
        let level = if atx {
            Some(hashes)
        } else if plain && !nested && !line.bytes().all(|b| b == b'-') {
            // Markdown also permits underlined headings.
            match lines.peek().map(|s| s.trim()) {
                Some(s) if !s.is_empty() && s.bytes().all(|b| b == b'=') => Some(1),
                Some(s) if !s.is_empty() && s.bytes().all(|b| b == b'-') => Some(2),
                _ => None,
            }
        } else {
            None
        };
        let text = if atx { heading } else { line };
        if let Some(depth) = level {
            nested = false;
            if !atx { lines.next(); }
            // A subheading belongs to the current section until a peer or ancestor.
            if section.is_none_or(|root| depth <= root) {
                section = limitation_heading(text).then_some(depth);
            }
        }
        // A heading may name the subject of a limitation or be its only text.
        if section.is_some() {
            let item = text.trim_start_matches(['-', '*', '+', ' ', '\t']);
            if !item.is_empty() { items.push(Str(item.to_owned())); }
        }
    }
    items
}

fn discovered(dir: &Path) -> Result<Value> {
    let app = read(&child(dir,"index.html")?)?;
    application(&app)?;
    let hash = digest(&app);
    let mut title = dir.file_name().ok_or("missing directory name")?.to_string_lossy().to_string();
    let mut missing = vec![];
    let readme = dir.join("README.md");
    if exists(&readme)? {
        let markdown = read(&readme)?;
        if let Some(line) = markdown.lines().find_map(|l| l.strip_prefix("# ")) {
            title.push_str(" · ");
            title.push_str(line.trim());
        }
        missing.extend(readme_limitations(&markdown));
    }
    let mut presets = vec![Null; 3];
    let sample = dir.join("sample_io.json");
    if exists(&sample)? {
        let raw = data(&sample)?;
        if let Object(m) = &raw {
            missing.extend(limitations(m)?);
            if m.contains_key("baseline") && m.contains_key("what_if") && m.contains_key("boundary") {
                presets = ["baseline","what_if","boundary"].map(|k| m[k].clone()).to_vec();
                let acts = presets.iter().map(|p| object([("inputs",p.clone())])).collect::<Vec<_>>();
                compare(&acts)?;
            } else if let Some(v) = m.get("input").filter(|v| inputs(v).is_ok()) {
                presets[0] = v.clone();
            }
        }
    }
    let mut evidence = Null;
    let receipts = dir.join("receipts");
    if exists(&receipts)? {
        for path in entries(&receipts)? {
            let name = path.file_name().unwrap().to_string_lossy();
            if name.starts_with("verdict_") && name.ends_with(".json") {
                let bytes = read(&path)?;
                match proof(&bytes, &hash) {
                    Ok(p) => evidence = p,
                    Err(_) => {
                        missing.push(Str(format!("{name} · failed or insufficient test evidence")));
                        if let Ok(Object(r)) = json::parse(&bytes) {
                            if let Ok(items) = limitations(&r) { missing.extend(items); }
                        }
                    }
                }
            }
        }
    }
    if !missing.is_empty() { evidence = Null; }
    let scenes = presets.into_iter().enumerate().map(|(i,p)| object([
        ("title", Str(String::new())),
        ("why", Str(WHY[i].into())),
        ("inputs", p),
        ("receipt", evidence.clone()),
        ("missing", Array(vec![])),
        ("output", Str(String::new())),
    ])).collect();
    Ok(object([
        ("title", Str(title)),
        ("app", Str(app)),
        ("acts", Array(scenes)),
        ("missing", Array(missing)),
    ]))
}

pub fn gallery(root: &Path) -> Result<Vec<Value>> {
    let mut works = vec![];
    for dir in entries(root)? {
        if !dir.is_dir() { continue; }
        let spec = dir.join("stage.json");
        let work = if exists(&spec)? {
            load(&spec)
        } else if exists(&dir.join("index.html"))? {
            discovered(&dir)
        } else {
            continue;
        };
        works.push(work.map_err(|e| format!("{}: {e}", dir.display()))?);
    }
    if works.is_empty() { return Err("no demonstration folders found".into()); }
    Ok(works)
}
