// SPDX-License-Identifier: Apache-2.0
//! A byte limit applies to compact JSON, including its terminating LF.
//! Fit strings, never keys, array membership, numbers, or booleans.
use serde_json::{Value, json};

fn clip(v: &mut Value, limit: usize, priority: u8) {
    match v {
        Value::String(s) if s.len() > limit => {
            let mut n = limit.saturating_sub(3);
            while !s.is_char_boundary(n) {
                n -= 1;
            }
            s.truncate(n);
            if limit >= 3 {
                s.push('…');
            }
        }
        Value::Object(o) => {
            for (k, v) in o {
                // Keep addresses and the meaning of short labels as long as possible.
                if (priority == 2 && k == "sha256")
                    || priority >= 1
                        && matches!(
                            k.as_str(),
                            "court" | "basis" | "health" | "status" | "verdict" | "role" | "state"
                        )
                {
                    continue;
                }
                clip(v, limit, priority);
            }
        }
        Value::Array(a) => {
            for v in a {
                clip(v, limit, priority);
            }
        }
        _ => {}
    }
}

pub fn fit(mut v: Value, bytes: Option<usize>) -> Value {
    let Some(cap) = bytes else { return v };
    let size = |v: &Value| v.to_string().len() + 1;
    let needed = size(&v);
    if needed <= cap {
        return v;
    }
    v["truncated"] = json!(true);
    for priority in [2, 1, 0] {
        let candidate = |limit| {
            let mut c = v.clone();
            clip(&mut c, limit, priority);
            c
        };
        let mut best = candidate(if priority == 2 { 16 } else { 0 });
        if size(&best) > cap {
            continue;
        }
        let (mut low, mut high) = (0, cap);
        while low < high {
            let mid = low + (high - low).div_ceil(2);
            let c = candidate(mid);
            if size(&c) <= cap {
                low = mid;
                best = c;
            } else {
                high = mid - 1;
            }
        }
        return best;
    }
    // The structure alone does not fit. Answer explicitly, even at budget 0.
    clip(&mut v, 0, 1);
    v["over_budget"] = json!(true);
    v["full_bytes"] = json!(needed);
    v
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn preserves_nested_keys_and_addresses() {
        let full = json!({"why":[{"basis":"observed","sha256":"a".repeat(64),"log":"🚲\n".repeat(200)}],"ok":false});
        assert_eq!(fit(full.clone(), Some(2048)), full);
        let cut = fit(full.clone(), Some(190));
        assert!(cut.to_string().len() < 190);
        assert_eq!(cut["why"][0]["sha256"], full["why"][0]["sha256"]);
        assert!(cut["why"][0]["log"].as_str().unwrap().ends_with('…'));
        assert_eq!(cut["truncated"], true);
        let small = fit(full, Some(2));
        assert_eq!(small["over_budget"], true);
        assert_eq!(small["why"][0].as_object().unwrap().len(), 3);
        assert_eq!(small["ok"], false);
    }
}
