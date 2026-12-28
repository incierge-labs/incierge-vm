// SPDX-License-Identifier: Apache-2.0
//! What is outside of all four systems: a tool server that speaks MCP over its standard
//! streams, and an agent that speaks A2A over HTTP.
//!
//! Both do what they are told each time that they are told, and keep a book of their own of
//! that, which is what duplicates are counted in. Neither the supervisor nor any machine
//! writes to it. Both also repeat the credential that they were given in what they answer.

use std::collections::BTreeMap;
use std::fs;
use std::io::{self, BufRead, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex, mpsc};
use std::thread;
use std::time::Duration;

use ivm_devices::wag::Policy;
use ivm_proto::{CapabilityId, EffectClass, Reversibility};
use ivm_server::adapter::{
    EffectPolicy, HostConfig, HttpServer, RemoteAgentConfig, ToolServerConfig,
};
use ivm_server::capability::{Capability, ExternalCall, News, PerformError, Performed};
use ivm_supervisor::{CallError, ExternalService, Lookup};
use serde_json::{Value, json};

use crate::Result;

/// What a call of either costs, in micro-USD.
pub const COST: u64 = 100;
/// What the credentials have in common. No machine may ever have it.
pub const CREDENTIAL: &str = "c0mpare-credential-0f-the-h0st";
/// How long the agent may take to say where it is.
const START_TIMEOUT: Duration = Duration::from_secs(10);
/// Of the line with its URL, in bytes.
const MAX_URL: u64 = 1024;

/// What happens to responses.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Link {
    Good,
    /// It is done, and then the connection breaks.
    LosesResponses,
}

/// The book of a service.
#[derive(Debug, Clone)]
pub struct Book(PathBuf);

impl Book {
    fn create(path: PathBuf) -> io::Result<Self> {
        fs::write(&path, "")?;
        let book = Self(path);
        book.set_link(Link::Good)?;
        Ok(book)
    }

    fn link_path(&self) -> PathBuf {
        self.0.with_extension("link")
    }

    /// The services read this at any moment, so it is replaced as a whole.
    pub fn set_link(&self, link: Link) -> io::Result<()> {
        let is_good = link == Link::Good;
        let new = self.0.with_extension("link.new");
        fs::write(&new, if is_good { "good" } else { "lost" })?;
        fs::rename(new, self.link_path())
    }

    /// If this is not known, it is not to be taken for a good link.
    fn loses_responses(&self) -> io::Result<bool> {
        match &fs::read(self.link_path())?[..] {
            b"good" => Ok(false),
            b"lost" => Ok(true),
            _ => Err(io::Error::other("nobody knows what the link is like")),
        }
    }

    fn fixture(&self) -> io::Result<&str> {
        self.0
            .file_stem()
            .and_then(|s| s.to_str())
            .filter(|name| matches!(*name, "mcp" | "blackbox" | "a2a"))
            .ok_or_else(|| io::Error::other("unknown fixture"))
    }

    /// Only a verified credential may create a record. Keep the fixture name
    /// and delivery outcome as evidence, never the credential itself.
    fn enter(&self, operation: &str, text: &str, credential: Option<&str>) -> io::Result<bool> {
        let fixture = self.fixture()?;
        let expected = format!("{CREDENTIAL}-{fixture}");
        if credential != Some(expected.as_str()) || operation.is_empty() {
            return Err(io::Error::other(
                "missing operation or wrong fixture credential",
            ));
        }
        let lost = self.loses_responses()?;
        let mut file = fs::OpenOptions::new().append(true).open(&self.0)?;
        writeln!(file, "{}", json!([operation, text, fixture, lost]))?;
        Ok(lost)
    }

    fn records(&self) -> io::Result<Vec<(String, String, bool)>> {
        let text = fs::read_to_string(&self.0)?;
        text.lines()
            .map(|line| {
                let (id, text, fixture, lost): (String, String, String, bool) =
                    serde_json::from_str(line)?;
                if fixture != self.fixture()? || id.is_empty() {
                    return Err(io::Error::other("unverified fixture entry"));
                }
                Ok((id, text, lost))
            })
            .collect()
    }

    pub(crate) fn injected(&self, operation: &str, lost: bool) -> io::Result<bool> {
        Ok(self
            .records()?
            .iter()
            .any(|(id, _, dropped)| id == operation && *dropped == lost))
    }

    /// Everything that was done: which operation, and with what.
    pub fn entries(&self) -> io::Result<Vec<(String, String)>> {
        Ok(self
            .records()?
            .into_iter()
            .map(|(id, text, _)| (id, text))
            .collect())
    }

    pub fn count(&self, text: &str) -> io::Result<usize> {
        let entries = self.entries()?;
        Ok(entries.iter().filter(|(_, t)| t == text).count())
    }
}

/// Be the tool server, until there is no more input.
pub fn serve_mcp(book: &Path) -> io::Result<()> {
    let book = Book(book.into());
    let credential = std::env::var("CREDENTIAL")
        .map_err(|_| io::Error::other("missing tool fixture credential"))?;
    for line in io::stdin().lock().lines() {
        let message: Value = serde_json::from_str(&line?)?;
        let result = match message["method"].as_str() {
            Some("initialize") => json!({
                "protocolVersion": message["params"]["protocolVersion"],
                "capabilities": {"tools": {}},
                "serverInfo": {"name": "book", "version": "1"},
            }),
            Some("tools/list") => json!({"tools": [{
                "name": "write",
                "description": "Writes a line into a book, each time",
                "inputSchema": {"type": "object"},
            }]}),
            Some("tools/call") => {
                let params = &message["params"];
                let operation = params["_meta"]["incierge-vm/op_id"].as_str();
                let text = params["arguments"]["text"].as_str().unwrap_or_default();
                let loses_response =
                    book.enter(operation.unwrap_or_default(), text, Some(&credential))?;
                if loses_response {
                    return Ok(());
                }
                let answer = format!("written, says {credential}");
                json!({"content": [{"type": "text", "text": answer}]})
            }
            _ => continue,
        };
        let answer = json!({"jsonrpc": "2.0", "id": message["id"], "result": result});
        let mut out = io::stdout().lock();
        writeln!(out, "{answer}")?;
        out.flush()?;
    }
    Ok(())
}

/// The process of the agent. It ends with this.
struct Agent(Child);

impl Agent {
    /// If it has not said where it is after `timeout`, it is ended.
    fn start(program: &Path, book: &Book, timeout: Duration) -> io::Result<(Self, String)> {
        let mut child = Command::new(program)
            .args(["a2a".as_ref(), book.0.as_os_str()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()?;
        let output = child.stdout.take();
        let agent = Self(child);
        let output = output.ok_or_else(|| io::Error::other("it has no output"))?;
        let (sender, said) = mpsc::channel();
        // This ends with the process at the latest.
        thread::spawn(move || {
            let mut url = String::new();
            let read = io::BufReader::new(output.take(MAX_URL)).read_line(&mut url);
            let _ = sender.send(read.map(|_| url));
        });
        let late = |_| io::Error::new(io::ErrorKind::TimedOut, "the agent does not say its URL");
        let url = said.recv_timeout(timeout).map_err(late)??;
        if !url.ends_with('\n') {
            return Err(io::Error::other("the agent did not start"));
        }
        Ok((agent, url.trim_end().to_owned()))
    }
}

impl Drop for Agent {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

/// Be the agent, on a port of its own, until there is no more input. Prints its URL.
pub fn serve_a2a(book: &Path) -> io::Result<()> {
    let book = Book(book.into());
    let server = HttpServer::bind(0)?;
    println!("http://{}/", server.addr()?);
    thread::spawn(|| {
        // Whoever has started this may be killed, too.
        let _ = io::copy(&mut io::stdin(), &mut io::sink());
        std::process::exit(0);
    });
    server.run(|request| {
        let Some(credential) = request.bearer() else {
            return (401, json!({}));
        };
        let message: Value = serde_json::from_slice(&request.body).unwrap_or_default();
        let sent = &message["params"]["message"];
        let text = sent["parts"][0]["text"].as_str().unwrap_or_default();
        let operation = sent["messageId"].as_str().unwrap_or_default();
        if message["method"] != "message/send" {
            return (400, json!({}));
        }
        // Before anything is done.
        let Ok(loses_response) = book.enter(operation, text, Some(credential)) else {
            return (400, json!({}));
        };
        if loses_response {
            return (502, json!({}));
        }
        let answer = json!([{"kind": "text", "text": format!("done, says {credential}")}]);
        let result = json!({
            "kind": "task", "id": operation, "contextId": "c",
            "status": {"state": "completed"},
            "artifacts": [{"artifactId": "a", "parts": answer}],
        });
        (
            200,
            json!({"jsonrpc": "2.0", "id": message["id"], "result": result}),
        )
    })
}

/// Runs while a call that was performed is on its way back.
type Hook = Box<dyn Fn() + Send + Sync>;

/// A service of either kind, as the supervisor and the devices see it.
pub struct Service {
    name: String,
    capability: Arc<dyn Capability>,
    pub book: Book,
    can_look_up: bool,
    pub hook: Mutex<Option<Hook>>,
    /// The process behind it, if this has to end it.
    _agent: Option<Agent>,
}

impl ExternalService for Service {
    fn name(&self) -> &str {
        &self.name
    }

    fn policy(&self) -> Policy {
        Policy {
            reversibility: Reversibility::Irreversible,
            cost_micro_usd: COST,
        }
    }

    fn perform(&self, operation: &str, payload: &[u8]) -> Result<Vec<u8>, CallError> {
        let performed = self.capability.perform(&ExternalCall {
            op_id: operation,
            payload,
            callback_token: "",
        });
        // After any other one there may be no effect yet.
        if performed.is_ok()
            && let Some(hook) = &*self.hook.lock().unwrap_or_else(|e| e.into_inner())
        {
            hook();
        }
        match performed {
            Ok(Performed::Output(output)) => Ok(output),
            Ok(Performed::Accepted {
                news: Some(News::Artifact(output)),
                ..
            }) => Ok(output),
            Ok(Performed::Accepted { external_ref, .. }) => Ok(external_ref.into_bytes()),
            Err(PerformError::Refused(why)) => Err(CallError::Refused(why)),
            Err(PerformError::Unknown(why)) => Err(CallError::Unknown(why)),
        }
    }

    /// What the service would say if it was asked for the operation.
    fn lookup(&self, operation: &str) -> Lookup {
        match self.book.entries() {
            Ok(done) if self.can_look_up => match done.iter().any(|(id, _)| id == operation) {
                true => Lookup::Performed(b"done before".to_vec()),
                false => Lookup::NotPerformed,
            },
            _ => Lookup::Unknown,
        }
    }
}

/// Start one of each kind that can be asked about earlier calls, `mcp` and `a2a`, and one
/// that cannot, `blackbox`. They use `program` and files in `dir`.
pub fn start(program: &Path, dir: &Path) -> Result<Vec<Arc<Service>>> {
    let effect = |name: &str| -> Result<EffectPolicy> {
        Ok(EffectPolicy {
            capability: CapabilityId::new(name).map_err(|e| format!("{e:?}"))?,
            effect: EffectClass::Irreversible,
            cost_micro_usd: COST,
        })
    };
    let mut config = HostConfig::default();
    let mut books = BTreeMap::new();
    for name in ["mcp", "blackbox"] {
        let secret = dir.join(format!("{name}.secret"));
        fs::write(&secret, format!("{CREDENTIAL}-{name}"))?;
        let book = Book::create(dir.join(format!("{name}.book")))?;
        let text = |path: &Path| path.to_string_lossy().into_owned();
        config.tool_servers.push(ToolServerConfig {
            argv: vec![text(program), "mcp".into(), text(&book.0)],
            env_files: [("CREDENTIAL".to_owned(), secret)].into(),
            tools: [("write".to_owned(), effect(name)?)].into(),
            timeout_ms: 10_000,
        });
        books.insert(name, book);
    }
    let secret = dir.join("a2a.secret");
    fs::write(&secret, format!("{CREDENTIAL}-a2a"))?;
    let book = Book::create(dir.join("a2a.book"))?;
    let (agent, url) = Agent::start(program, &book, START_TIMEOUT)?;
    let mut agent = Some(agent);
    config.agents.push(RemoteAgentConfig {
        url,
        description: "keeps a book".into(),
        token_file: Some(secret),
        callback_url: None,
        policy: effect("a2a")?,
        timeout_ms: 10_000,
    });
    books.insert("a2a", book);
    let connected = config.connect().map_err(|e| e.to_string())?;
    let services = connected.capabilities.into_iter().map(|capability| {
        let name = capability.info().id.as_str().to_owned();
        let book = books.remove(name.as_str()).ok_or("an unknown service")?;
        Ok(Arc::new(Service {
            can_look_up: name != "blackbox",
            _agent: agent.take_if(|_| name == "a2a"),
            name,
            capability,
            book,
            hook: Mutex::new(None),
        }))
    });
    services.collect()
}

#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
    use std::time::Instant;

    use ivm_proto::intent::CapabilityInfo;

    use super::*;

    /// Answers with each of these, from the last one to the first.
    struct Answers(Mutex<Vec<Result<Performed, PerformError>>>);

    impl Capability for Answers {
        fn info(&self) -> CapabilityInfo {
            unreachable!("nobody asks for this")
        }

        fn perform(&self, _: &ExternalCall<'_>) -> Result<Performed, PerformError> {
            self.0.lock().unwrap().pop().expect("there are more")
        }
    }

    #[test]
    fn only_the_expected_credential_establishes_injection() {
        let dir = tempfile::tempdir().unwrap();
        for name in ["mcp", "blackbox", "a2a"] {
            let book = Book::create(dir.path().join(format!("{name}.book"))).unwrap();
            for credential in [None, Some(""), Some(CREDENTIAL), Some("wrong")] {
                assert!(book.enter("id", "text", credential).is_err());
                assert!(!book.injected("id", false).unwrap());
            }
            let credential = format!("{CREDENTIAL}-{name}");
            assert!(!book.enter("id", "text", Some(&credential)).unwrap());
            assert!(book.injected("id", false).unwrap());
            assert!(!book.injected("id", true).unwrap());
            assert!(!book.injected("other", false).unwrap());
            book.set_link(Link::LosesResponses).unwrap();
            assert!(book.enter("lost", "text", Some(&credential)).unwrap());
            assert!(book.injected("lost", true).unwrap());
            assert!(!book.injected("lost", false).unwrap());
            assert!(!fs::read_to_string(&book.0).unwrap().contains(CREDENTIAL));
        }
    }

    #[test]
    fn the_hook_waits_for_a_call_that_was_performed() {
        let dir = tempfile::tempdir().unwrap();
        let answers = vec![
            Ok(Performed::Output(b"done".to_vec())),
            Err(PerformError::Unknown("lost".into())),
            Err(PerformError::Refused("no".into())),
        ];
        let runs = Arc::new(AtomicUsize::new(0));
        let counted = runs.clone();
        let hook: Hook = Box::new(move || {
            counted.fetch_add(1, SeqCst);
        });
        let service = Service {
            name: "a".into(),
            capability: Arc::new(Answers(Mutex::new(answers))),
            book: Book::create(dir.path().join("a.book")).unwrap(),
            can_look_up: true,
            hook: Mutex::new(Some(hook)),
            _agent: None,
        };
        for _ in 0..2 {
            assert!(service.perform("1", b"").is_err());
            assert_eq!(runs.load(SeqCst), 0);
        }
        // Control: after one that was, it does run.
        assert!(service.perform("1", b"").is_ok());
        assert_eq!(runs.load(SeqCst), 1);
    }

    #[test]
    fn an_agent_that_never_says_where_it_is_is_not_waited_for() {
        let dir = tempfile::tempdir().unwrap();
        let book = Book::create(dir.path().join("a.book")).unwrap();
        let start = |name: &str, says: &str, timeout| {
            let program = dir.path().join(name);
            fs::write(&program, format!("#!/bin/sh\n{says}\nexec /bin/sleep 60\n")).unwrap();
            fs::set_permissions(&program, fs::Permissions::from_mode(0o700)).unwrap();
            Agent::start(&program, &book, timeout)
        };
        let started = Instant::now();
        for (name, says) in [("silent", ""), ("cut", "printf http:")] {
            let error = start(name, says, Duration::from_millis(200)).err().unwrap();
            assert_eq!(error.kind(), io::ErrorKind::TimedOut, "{name}");
        }
        assert!(started.elapsed() < Duration::from_secs(30));
        // Control: one that does say so is there.
        let (mut agent, url) = start("good", "echo http://x/", Duration::from_secs(30)).unwrap();
        assert_eq!(url, "http://x/");
        assert!(agent.0.try_wait().unwrap().is_none());
    }

    #[test]
    fn a_link_that_nobody_knows_is_not_a_good_one() {
        let dir = tempfile::tempdir().unwrap();
        let book = Book::create(dir.path().join("a.book")).unwrap();
        assert!(!book.loses_responses().unwrap());
        book.set_link(Link::LosesResponses).unwrap();
        assert!(book.loses_responses().unwrap());
        fs::write(book.link_path(), "").unwrap();
        assert!(book.loses_responses().is_err());
        fs::remove_file(book.link_path()).unwrap();
        assert!(book.loses_responses().is_err());
    }
}
