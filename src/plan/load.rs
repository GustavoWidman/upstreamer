//! Reading a config into a plan, for `run` and for `check`: the format dispatch, the version
//! check, locating diagnostics in the document they point into, and what `check` reports.

use super::{Action, Block, Diagnostic, ListenerKind, Plan, compile};
use crate::config::{self, Document, Format, Parsed};
use std::path::{Path, PathBuf};

/// What `check` reports beside sites and steps: what each feature costs at run time.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Costs {
    /// Balanced targets.
    pub pools: usize,
    /// Origins the config names.
    pub origins: usize,
    /// Origins with an active health check.
    pub probed: usize,
    /// Auth steps: requests that a request here can wait for.
    pub checks: usize,
    /// `limit` steps, and the memory of their bucket tables.
    pub limits: usize,
    pub limit_bytes: usize,
    /// Bytes of the response cache; 0 when no step uses it.
    pub cache_bytes: usize,
    /// Of a response cache on disk: what its files may take there, beside `cache_bytes` in
    /// memory.
    pub disk_bytes: usize,
    /// Metric series; `None` when no site has a `metrics` step.
    pub series: Option<usize>,
    /// Discovery sources.
    pub sources: usize,
}

/// Reads, parses and compiles a config file: what `run` does at startup and reload.
pub(crate) fn load(
    path: &Path,
    generation: u64,
) -> Result<(Plan, Vec<Diagnostic>), Vec<Diagnostic>> {
    load_from(path, &compile::FileSystem, generation)
}

/// [`load`], with the other files that the config names from `sources`. JSON or TOML by the
/// file's extension. Every diagnostic names its file and is located (site and step); for TOML it
/// ends with the value's `(line L, column C)`, the suffix JSON syntax errors already carry.
fn load_from(
    path: &Path,
    sources: &dyn compile::Sources,
    generation: u64,
) -> Result<(Plan, Vec<Diagnostic>), Vec<Diagnostic>> {
    let bytes = std::fs::read(path).map_err(|e| {
        vec![Diagnostic::error(
            Some(path),
            "",
            format!("cannot read: {e}"),
        )]
    })?;
    let format = Format::of(path);
    let Parsed { value: config, doc } = config::parse_config(format, &bytes).map_err(|e| {
        let d = schema_diagnostic(path, e);
        vec![match config::document(format, &bytes) {
            Some(doc) => d.locate(&doc),
            None => d,
        }]
    })?;
    let in_config = |diagnostics: Vec<Diagnostic>| -> Vec<Diagnostic> {
        diagnostics
            .into_iter()
            .map(|mut d| {
                if d.file.is_none() {
                    d.file = Some(path.to_path_buf());
                }
                if d.file.as_deref() == Some(path) {
                    d.locate(&doc)
                } else {
                    d
                }
            })
            .collect()
    };
    if config.version != 1 {
        let message = format!(
            "unsupported config version {}; this upstreamer reads version 1",
            config.version
        );
        return Err(in_config(vec![Diagnostic::error(
            Some(path),
            "/version",
            message,
        )]));
    }
    match compile::compile(&config, sources, generation) {
        Ok((plan, warnings)) => Ok((plan, in_config(warnings))),
        Err(diagnostics) => Err(in_config(diagnostics)),
    }
}

/// A document that does not fit the schema, as a diagnostic of `file`.
pub(crate) fn schema_diagnostic(file: &Path, e: config::SchemaError) -> Diagnostic {
    let mut message = e.message;
    if e.line > 0 {
        message.push_str(&format!(" (line {}, column {})", e.line, e.column));
    }
    Diagnostic::error(Some(file), e.pointer, message)
}

/// `upstreamer check`: parse + compile, never touching certificates, roots or sockets.
///
/// A config is compiled exactly as `run` compiles it (includes read and validated), but for a
/// file with secrets that cannot be read here, which is a warning. And the
/// ports its listeners need are compared with the ports the NixOS module opens. A fragment is
/// compiled as if one site included it.
pub(crate) fn check(input: crate::CheckInput) -> Result<crate::CheckReport, Vec<Diagnostic>> {
    let (path, expect, fragment) = match input {
        crate::CheckInput::Config { path, expect } => (path, expect, false),
        crate::CheckInput::Fragment(path) => (path, None, true),
    };
    let (plan, warnings) = if fragment {
        let bytes = std::fs::read(&path).map_err(|e| {
            vec![Diagnostic::error(
                Some(&path),
                "",
                format!("cannot read: {e}"),
            )]
        })?;
        let path = std::path::absolute(&path).unwrap_or_else(|_| path.clone());
        let config: crate::config::Config = serde_json::from_value(serde_json::json!({
            "version": 1,
            "sites": [{ "name": "", "hosts": ["*"], "routes": [{ "include": path }] }],
        }))
        .expect("the wrapper fits the schema");
        let fragment = Some((path, bytes));
        compile::compile(&config, &Checked { fragment }, 0)?
    } else {
        load_from(&path, &Checked { fragment: None }, 0)?
    };
    if let Some(expect) = expect {
        ports_match(&plan, &expect)
            .map_err(|message| vec![Diagnostic::error(Some(&path), "", message)])?;
    }
    let sites = &plan.sites[..plan.user_sites as usize];
    let costs = Costs {
        pools: plan.pools.len(),
        origins: plan.origins.len(),
        probed: plan.origins.iter().filter(|o| o.probe.is_some()).count(),
        checks: sites
            .iter()
            .map(|s| count_steps(&s.routes, |action| matches!(action, Action::Auth(_))))
            .sum(),
        limits: plan.limits.len(),
        limit_bytes: plan.limits.iter().map(|l| l.slots as usize * 8).sum(),
        cache_bytes: match &plan.cache {
            Some(store) => store.disk.as_ref().map_or(store.size, |disk| disk.memory),
            None => 0,
        },
        disk_bytes: match &plan.cache {
            Some(store) if store.disk.is_some() => store.size,
            _ => 0,
        },
        series: plan.metrics.then(|| crate::metrics::series(&plan)),
        sources: plan.sources.len(),
    };
    Ok(crate::CheckReport {
        sites: if fragment { 0 } else { sites.len() },
        steps: sites
            .iter()
            .map(|s| {
                count_steps(&s.routes, |_| true)
                    + s.errors
                        .iter()
                        .map(|e| count_steps(&e.routes, |_| true))
                        .sum::<usize>()
            })
            .sum(),
        warnings,
        costs,
    })
}

/// The files `check` reads: a fragment that was read already, and the file system.
struct Checked {
    fragment: Option<(PathBuf, Vec<u8>)>,
}

impl compile::Sources for Checked {
    fn read(&self, path: &Path) -> std::io::Result<Vec<u8>> {
        match &self.fragment {
            Some((own, bytes)) if own == path => Ok(bytes.clone()),
            _ => std::fs::read(path),
        }
    }

    fn without_secrets(&self) -> bool {
        true
    }
}

/// The firewall the NixOS module derived must open exactly the ports the listeners use.
fn ports_match(plan: &Plan, expect: &crate::ExpectedPorts) -> Result<(), String> {
    let set = |ports: &mut dyn Iterator<Item = u16>| -> Vec<u16> {
        let mut v: Vec<u16> = ports.collect();
        v.sort_unstable();
        v.dedup();
        v
    };
    let ports = |udp: bool| {
        set(&mut plan
            .listeners
            .iter()
            .filter(|l| (l.key.kind == ListenerKind::Quic) == udp)
            .map(|l| l.key.addr.port()))
    };
    let (tcp, udp) = (ports(false), ports(true));
    let (want_tcp, want_udp) = (
        set(&mut expect.tcp.iter().copied()),
        set(&mut expect.udp.iter().copied()),
    );
    if tcp == want_tcp && udp == want_udp {
        return Ok(());
    }
    let list = |v: &[u16]| match v {
        [] => "none".to_owned(),
        v => v.iter().map(u16::to_string).collect::<Vec<_>>().join(", "),
    };
    Err(format!(
        "the firewall opens TCP {} and UDP {}, but the sites listen on TCP {} and UDP {}",
        list(&want_tcp),
        list(&want_udp),
        list(&tcp),
        list(&udp),
    ))
}

/// How many steps of `block`, and of the blocks in it, have an action that `counts`.
fn count_steps(block: &Block, counts: fn(&Action) -> bool) -> usize {
    block
        .steps
        .iter()
        .map(|step| {
            usize::from(counts(&step.action))
                + match &step.action {
                    Action::Block(nested) => count_steps(nested, counts),
                    _ => 0,
                }
        })
        .sum()
}

impl Diagnostic {
    /// Fills `site` and `step` from the document the pointer points into, so a message about
    /// `/sites/3/routes/1/when` names the site and step a person wrote. For a TOML document,
    /// appends the line and column of the value the pointer names.
    pub(crate) fn locate(mut self, doc: &Document) -> Diagnostic {
        let (site, step) = locate(&doc.value, &self.pointer);
        self.site = site.or(self.site);
        self.step = step;
        let position = doc
            .positions
            .as_ref()
            .and_then(|p| p.position(&self.pointer));
        if let Some((line, column)) = position {
            self.message
                .push_str(&format!(" (line {line}, column {column})"));
        }
        self
    }
}

fn locate(doc: &serde_json::Value, pointer: &str) -> (Option<String>, Option<String>) {
    use serde_json::Value;
    let mut site = None;
    let mut steps: Vec<String> = Vec::new();
    let mut node = doc;
    let mut prev: Option<String> = None;
    for (depth, raw) in pointer.split('/').skip(1).enumerate() {
        let segment = raw.replace("~1", "/").replace("~0", "~");
        let next = match node {
            Value::Object(map) => map.get(&segment),
            Value::Array(items) => segment.parse::<usize>().ok().and_then(|i| items.get(i)),
            _ => None,
        };
        let Some(next) = next else { break };
        if let Value::Array(_) = node {
            let index = &segment;
            match prev.as_deref() {
                Some("sites") if depth == 1 => {
                    site = Some(match next.get("name").and_then(Value::as_str) {
                        Some(name) => name.to_owned(),
                        None => format!("sites[{index}]"),
                    });
                }
                Some("routes" | "firstOf") => {
                    steps.push(match next.get("name").and_then(Value::as_str) {
                        Some(name) => name.to_owned(),
                        None => index.clone(),
                    })
                }
                Some("errors") => steps.push(format!("errors[{index}]")),
                _ => {}
            }
        }
        prev = Some(segment);
        node = next;
    }
    (site, (!steps.is_empty()).then(|| steps.join("/")))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn check_file(name: &str, text: &str) -> Result<crate::CheckReport, Vec<String>> {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join(name);
        std::fs::write(&path, text).unwrap();
        check(crate::CheckInput::Config { path, expect: None })
            .map_err(|ds| ds.iter().map(|d| d.message.clone()).collect())
    }

    #[test]
    fn check_reports_what_the_features_cost() {
        let report = check_file(
            "config.json",
            r#"{"version":1,"sites":[
                {"name":"a","hosts":["*"],"listen":["127.0.0.1:8080"],
                 "routes":[{"when":{"path":"/metrics"},"metrics":{}},
                           {"when":{"path":"/a"},"proxy":"http://127.0.0.1:9000"},
                           {"proxy":"http://127.0.0.1:9001"}]}]}"#,
        )
        .unwrap();
        assert_eq!(report.costs.origins, 2);
        assert_eq!(
            (
                report.costs.pools,
                report.costs.limits,
                report.costs.sources
            ),
            (0, 0, 0)
        );
        assert!(
            report.costs.series.is_some(),
            "a metrics step counts series"
        );
        let report = check_file(
            "config.json",
            r#"{"version":1,"sites":[{"name":"a","hosts":["*"],"routes":[{"error":404}]}]}"#,
        )
        .unwrap();
        assert_eq!(report.costs, Costs::default(), "no metrics step, no series");
    }

    #[test]
    fn a_toml_file_is_read_as_toml() {
        let errors = check_file("config.toml", "version = 1\n[[sites]\n").unwrap_err();
        assert_eq!(errors.len(), 1);
        assert!(errors[0].contains("(line 2, column"), "{errors:?}");
    }

    /// The fixtures name an include by a store path that only exists on the machine that built
    /// them; the copy kept in `tests/fixtures/site` stands in for it.
    fn with_local_includes(text: &str) -> String {
        let marker = "-example-site-fragments";
        let Some(start) = text.find("/nix/store/") else {
            return text.to_owned();
        };
        let end = start + text[start..].find(marker).unwrap() + marker.len();
        let local = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/site/upstreamer");
        text.replace(&text[start..end], &local.display().to_string())
    }

    fn debug_of(path: &Path) -> String {
        match load(path, 0) {
            Ok((plan, warnings)) => format!("{plan:?}\n{warnings:?}"),
            Err(diagnostics) => panic!("{}: {diagnostics:#?}", path.display()),
        }
    }

    #[test]
    fn a_fixture_written_as_toml_compiles_to_the_same_plan() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/fixtures/config");
        let mut fixtures: Vec<PathBuf> = std::fs::read_dir(&dir)
            .unwrap()
            .map(|e| e.unwrap().path())
            .filter(|p| p.extension().is_some_and(|e| e == "json"))
            .collect();
        fixtures.sort();
        assert!(fixtures.len() >= 4, "{fixtures:?}");
        for fixture in fixtures {
            let json = with_local_includes(&std::fs::read_to_string(&fixture).unwrap());
            let out = tempfile::tempdir().unwrap();
            let name = fixture.file_stem().unwrap().to_str().unwrap();
            let json_path = out.path().join(format!("{name}.json"));
            let toml_path = out.path().join(format!("{name}.toml"));
            std::fs::write(&json_path, &json).unwrap();
            let value: serde_json::Value = serde_json::from_str(&json).unwrap();
            let toml = config::toml::emit(&value).unwrap();
            std::fs::write(&toml_path, &toml).unwrap();
            let (from_json, from_toml) = (debug_of(&json_path), debug_of(&toml_path));
            assert!(from_json.len() > 400, "{name}: a plan with its sites");
            assert!(
                from_json == from_toml,
                "{name}: the TOML plan differs from the JSON plan\n{toml}"
            );
        }
    }

    #[test]
    fn every_example_fits_the_schema() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("examples");
        let mut seen = 0;
        for entry in std::fs::read_dir(&dir).unwrap() {
            let path = entry.unwrap().path();
            if path.extension().is_none_or(|e| e != "toml") {
                continue;
            }
            let bytes = std::fs::read(&path).unwrap();
            if let Err(e) = config::parse_config(Format::Toml, &bytes) {
                panic!("{}: {}: {}", path.display(), e.pointer, e.message);
            }
            seen += 1;
        }
        assert!(seen >= 7, "the examples directory has {seen} TOML files");
    }

    /// The field names serde lists for an unknown key at each table of the schema, plus the
    /// action keys and the enum spellings.
    fn schema_keys() -> Vec<String> {
        let site =
            |extra: &str| format!(r#"{{"version":1,"sites":[{{"name":"a","hosts":[]{extra}}}]}}"#);
        let step = |step: &str| site(&format!(r#","routes":[{step}]"#));
        let documents = [
            r#"{"version":1,"zz":1,"sites":[]}"#.to_owned(),
            r#"{"version":1,"listen":{"zz":1},"sites":[]}"#.to_owned(),
            r#"{"version":1,"timeouts":{"zz":1},"sites":[]}"#.to_owned(),
            r#"{"version":1,"limits":{"zz":1},"sites":[]}"#.to_owned(),
            r#"{"version":1,"trustedProxies":{"from":[],"header":"x","zz":1},"sites":[]}"#
                .to_owned(),
            r#"{"version":1,"acme":{"zz":1},"sites":[]}"#.to_owned(),
            site(r#","zz":1"#),
            site(r#","tls":{"zz":1}"#),
            site(r#","tls":{"acme":{"email":"e","zz":1}}"#),
            site(r#","errors":[{"routes":[],"zz":1}]"#),
            step(r#"{"when":{"zz":1},"error":404}"#),
            step(r#"{"proxy":{"to":"http://a:1","zz":1}}"#),
            step(r#"{"proxy":{"to":"http://a:1","health":{"zz":1}}}"#),
            step(r#"{"proxy":{"to":"http://a:1","health":{"passive":{"zz":1}}}}"#),
            step(r#"{"proxy":{"to":"http://a:1","health":{"active":{"path":"/","zz":1}}}}"#),
            step(r#"{"proxy":{"to":"http://a:1","timeouts":{"zz":1}}}"#),
            step(r#"{"proxy":{"to":{"kubernetes":{"namespace":"n","port":1,"zz":1}}}}"#),
            step(r#"{"proxy":{"to":[{"url":"u","weight":1,"zz":1}]}}"#),
            step(r#"{"forwardAuth":{"to":"u","zz":1}}"#),
            step(r#"{"forwardAuth":{"to":"u","denied":"zz"}}"#),
            step(r#"{"basicAuth":{"users":{},"zz":1}}"#),
            step(r#"{"limit":{"rate":"1/s","zz":1}}"#),
            step(r#"{"files":{"root":"/","zz":1}}"#),
            step(r#"{"respond":{"zz":1}}"#),
            step(r#"{"redirect":{"to":"/","status":301,"zz":1}}"#),
            step(r#"{"tryFiles":{"root":"/","paths":[],"zz":1}}"#),
        ];
        let mut keys: Vec<String> = Vec::new();
        for document in &documents {
            let e = config::parse_config(Format::Json, document.as_bytes())
                .err()
                .unwrap_or_else(|| panic!("{document} is a valid config"));
            let listed = e
                .message
                .split_once("expected")
                .map_or("", |(_, rest)| rest);
            assert!(listed.contains('`'), "{}: {}", e.pointer, e.message);
            keys.extend(listed.split('`').skip(1).step_by(2).map(str::to_owned));
        }
        let fragment = br#"{"fragment":1,"routes":[],"zz":1}"#;
        let e = config::parse_fragment(Format::Json, fragment)
            .err()
            .unwrap();
        keys.extend(e.message.split('`').skip(3).step_by(2).map(str::to_owned));
        keys.extend(config::ACTIONS.iter().map(|a| (*a).to_owned()));
        keys.extend(
            [
                "roundRobin",
                "leastRequests",
                "p2c",
                "hash",
                "http-01",
                "tls-alpn-01",
                "br",
                "zstd",
                "gzip",
            ]
            .map(str::to_owned),
        );
        keys.sort();
        keys.dedup();
        keys
    }

    #[test]
    fn the_reference_names_every_key_of_the_schema() {
        let doc =
            std::fs::read_to_string(Path::new(env!("CARGO_MANIFEST_DIR")).join("docs/config.md"))
                .unwrap();
        let keys = schema_keys();
        assert!(keys.len() > 90, "{} keys: {keys:?}", keys.len());
        let missing: Vec<&String> = keys
            .iter()
            .filter(|k| {
                let spellings = [
                    format!("`{k}`"),
                    format!(".{k}`"),
                    format!("\"{k}\""),
                    format!("{k} ="),
                ];
                !spellings.iter().any(|spelling| doc.contains(spelling))
            })
            .collect();
        assert!(
            missing.is_empty(),
            "docs/config.md does not mention {missing:?}"
        );
    }
}
