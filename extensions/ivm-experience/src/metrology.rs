// SPDX-License-Identifier: Apache-2.0
#![forbid(unsafe_code)]
use crate::*;
use rusqlite::{Connection, params};
use serde_json::{Value, json};

const ATOM: &str = "incierge.metrology.experience_atom.v1";
const LINK: &str = "incierge.metrology.experience_atom_link.v1";

fn required<'a>(v: &'a Value, key: &str) -> Result<&'a str> {
    v[key]
        .as_str()
        .filter(|s| !s.trim().is_empty())
        .ok_or_else(|| format!("missing {key}").into())
}
pub(crate) fn external_id(a: &Atom) -> Option<&str> {
    let v = a.source.as_ref()?;
    if v["schema"] == ATOM {
        v["atom_id"].as_str()
    } else {
        None
    }
}

// V1 omitted the owner and reuse policy. Compare the entire projection,
// including its scrubbed source, without upgrading the stored grant or ID.
pub(crate) fn matches_import(stored: &Atom, incoming: &Atom) -> Result<bool> {
    if stored == incoming {
        return Ok(true);
    }
    let mut legacy = serde_json::to_value(&incoming.fields)?;
    let fields = legacy.as_object_mut().ok_or("invalid metrology fields")?;
    fields.remove("owner_id");
    fields.remove("reuse_policy");
    Ok(serde_json::to_value(&stored.fields)? == legacy)
}

fn link_id(v: &Value) -> Result<&str> {
    required(v, "atom_id").or_else(|_| required(v, "failed_atom_id"))
}
fn resolution(v: &Value) -> Result<ResolutionLink> {
    if v["schema"] != LINK
        || v.get("classification").is_some_and(|x| x != "Class A")
        || v.get("verdict").is_some_and(|x| x != "Pass" && x != "pass")
    {
        return Err("expected a Class A pass link".into());
    }
    Ok(ResolutionLink {
        subsequent_clean_commit_sha: required(v, "subsequent_clean_commit_sha")?.into(),
        clean_diff_sha256: required(v, "clean_diff_sha256")?.into(),
        source: Some(v.clone()),
    })
}
pub(crate) fn validate_attestation(
    db: &Connection,
    l: &ResolutionLinkRow,
    task: &str,
) -> Result<()> {
    let v = l.link.source.as_ref().ok_or("expected a metrology link")?;
    if resolution(v)? != l.link
        || v.get("project").is_some_and(|x| x != &l.project_lane)
        || v.get("project_lane").is_some_and(|x| x != &l.project_lane)
        || v.get(TASK_FIELD).is_some_and(|x| x != task)
    {
        return Err("resolution source mismatch".into());
    }
    db.query_row(
        "SELECT 1 FROM atoms WHERE id=? AND owner_id=lane AND lane=? AND external=?",
        params![l.atom_id, l.project_lane, link_id(v)?],
        |_| Ok(()),
    )?;
    Ok(())
}

fn scrub_values(v: &mut Value) {
    match v {
        Value::String(s) => *s = scrub_and_bound(s, 4096),
        Value::Array(a) => a.iter_mut().for_each(scrub_values),
        Value::Object(m) => m.values_mut().for_each(scrub_values),
        _ => (),
    }
}

pub(crate) fn check_origin(f: &Fields, v: &Value) -> Result<()> {
    if v["schema"] != ATOM
        || v["project"] != f.project_lane
        || v[TASK_FIELD] != f.task
        || v.get("project_lane").is_some_and(|x| x != &f.project_lane)
        || v.get("rights_class")
            .is_some_and(|x| x != &json!(f.rights_class))
        || (v
            .get("scrubbed_hunks")
            .or_else(|| v["verification"].get("scrubbed_hunks"))
            .is_some_and(|x| x != &json!(f.verification.scrubbed_hunks)))
    {
        return Err("metrology provenance mismatch".into());
    }
    required(v, "atom_id")?;
    Ok(())
}

fn project_atom(project: &str, v: Value) -> Result<Atom> {
    let task = required(&v, TASK_FIELD)?;
    required(&v, "atom_id")?;
    let mut f = Fields::new(project, task, Substrate::HistoricalReplay);
    f.reuse_policy.scope = ReuseScope::SameProjectCrossRunner;
    f.purpose_digest = sha256(format!("{project}:{task}"));
    f.verification.verdict = Verdict::Fail;
    if v.get("verdict").is_none() && v["verification"].get("verdict").is_none() {
        f.verification.reason = "metrology rejection".into();
    }
    // Legacy rows without an explicit precondition are controls only.
    let mut data = serde_json::to_value(f)?;
    for key in [
        "purpose_digest",
        "slice_id",
        "touched_paths",
        "atom_kind",
        "provenance",
        "supersedes_atom_id",
        "parent_atom_id",
        "substrate",
        "rights_class",
    ] {
        if let Some(x) = v.get(key) {
            data[key] = x.clone();
        }
    }
    for section in [
        "state_change",
        "preconditions",
        "verification",
        "execution_telemetry",
        "causal_links",
        "reuse",
    ] {
        for (name, dst) in data[section].as_object_mut().unwrap() {
            if let Some(src) = v[section].get(name).or_else(|| v.get(name)) {
                *dst = src.clone();
            }
        }
    }
    if let Some(verdict) = data["verification"]["verdict"].as_str() {
        data["verification"]["verdict"] = json!(match verdict {
            "fail" | "Fail" => "Fail",
            "pass" | "Pass" => "Pass",
            "unmeasurable" | "Unmeasurable" => "Unmeasurable",
            _ => return Err("unknown metrology verdict".into()),
        });
    }
    let mut f: Fields = serde_json::from_value(data)?;
    if f.provenance == Provenance::CourtVerified {
        return Err("metrology cannot attest Court verification".into());
    }
    if v.get("rights_class").is_none() && !f.verification.scrubbed_hunks.is_empty() {
        f.rights_class = RightsClass::ScrubbedDiffHunk;
    }
    if v.get("assumptions_digest").is_none()
        && v["preconditions"].get("assumptions_digest").is_none()
    {
        f.reuse.eligible = false;
    }
    f.source = Some(v);
    f.seal()
}

/// Read one explicitly authorized project. An imported LINK denotes the
/// upstream Class A attestation. Reject any contradictory explicit verdict.
pub fn import_metrology_jsonl(store: &Store, project: &str, input: &str) -> Result<usize> {
    if project.trim().is_empty() {
        return Err("missing project".into());
    }
    let mut atoms = Vec::new();
    let mut links = Vec::new();
    for line in input.lines() {
        let mut v: Value = serde_json::from_str(line)?;
        reject_recalled(&v)?;
        // The legacy feed carries no authenticated owner or policy envelope.
        // Do not reinterpret a newer, more restrictive envelope as legacy.
        if v.get("owner_id").is_some_and(|id| id != project)
            || [
                "visibility",
                "visibility_plane",
                "reuse_policy",
                "training_policy",
                "trust_tier",
                "actor",
                "coordinates",
                "lineage",
            ]
            .iter()
            .any(|key| v.get(key).is_some())
        {
            return Err("unsupported metrology authority or policy".into());
        }
        if v.get("project").is_some_and(|x| x != project)
            || v.get("project_lane").is_some_and(|x| x != project)
        {
            return Err("metrology project mismatch".into());
        }
        for key in [
            "project",
            "project_lane",
            TASK_FIELD,
            "atom_id",
            "failed_atom_id",
        ] {
            if let Some(s) = v[key].as_str()
                && scrub_and_bound(s, 4096) != s
            {
                return Err("sensitive identifier".into());
            }
        }
        scrub_values(&mut v);
        match required(&v, "schema")? {
            ATOM => {
                if required(&v, "project")? != project {
                    return Err("wrong lane".into());
                }
                atoms.push(project_atom(project, v)?);
            }
            LINK => links.push((link_id(&v)?.to_owned(), resolution(&v)?)),
            _ => return Err("unknown metrology schema".into()),
        }
    }
    store.ingest(project, atoms, links)
}

pub fn export_metrology_must_block(
    store: &Store,
    allowed_projects: &[String],
) -> Result<Vec<Value>> {
    let mut out = Vec::new();
    for c in store
        .select(allowed_projects, i64::MAX as usize, "verdict", "Fail")?
        .into_iter()
        .rev()
    {
        let a = &c.atom;
        if external_id(a).is_none() {
            continue;
        }
        let link = c.causal_links.clean_resolution.as_ref();
        out.push(
            json!({"case_id":format!("{}:{}",a.project_lane,a.task),"label":"must_block",
        "atom":a.source,"link":link.and_then(|l|l.source.as_ref()),"clean_resolution":link}),
        );
    }
    Ok(out)
}
