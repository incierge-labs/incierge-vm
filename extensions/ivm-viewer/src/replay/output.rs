// SPDX-License-Identifier: Apache-2.0
use super::timeline;

pub(super) const BANNER: &str = "Reconstructed from signed flight ledger (not a live screen capture)";

pub(super) fn encode(data: &str, html: bool, public: bool) -> Result<String, String> {
    let output = if html {
        // Inert script data still obeys the HTML end-tag grammar.
        let safe = data.replace('<', "\\u003c").replace('>', "\\u003e").replace('&', "\\u0026");
        format!(
            include_str!("../assets/replay.html"),
            banner = BANNER,
            style = include_str!("../assets/replay.css"),
            data = safe,
            script = include_str!("../assets/replay.js"),
        )
    } else {
        format!("{data}\n")
    };
    if public {
        timeline::check_public(&output)?;
    }
    Ok(output)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn inline_evidence_cannot_end_the_data_element() {
        let data = r#"{"preview":"</ScRiPt><img>&"}"#;
        assert_eq!(encode(data, false, false).unwrap().trim(), data);
        let html = encode(data, true, false).unwrap();
        assert!(html.contains(r#"\u003c/ScRiPt\u003e\u003cimg\u003e\u0026"#));
        assert_eq!(html.to_ascii_lowercase().matches("</script>").count(), 2);
        assert!(html.contains(BANNER));
        assert!(html.contains("default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'none'"));
    }

    #[test]
    fn final_scan_includes_the_page_and_its_assets() {
        for html in [false, true] {
            assert!(encode(r#"{"event":"vm.exec"}"#, html, true).is_ok());
            for root in ["/Users", "/home"] {
                let data = format!(r#"{{"oops":"{root}/alice"}}"#);
                assert!(encode(&data, html, false).unwrap().contains(&data));
                assert!(encode(&data, html, true).is_err());
            }
            assert!(encode(r#"{"oops":"sk-planted"}"#, html, true).is_err());
            let private = r#"{"checkpoint":{"snapshot_id":"private-base"}}"#;
            assert!(encode(private, html, true).is_err());
            assert!(encode(private, html, false).unwrap().contains(private));
        }
    }
}
