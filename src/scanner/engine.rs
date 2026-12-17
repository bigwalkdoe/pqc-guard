use std::collections::HashMap;
use std::collections::hash_map::Entry;
use std::path::Path;
use std::sync::LazyLock;

use tree_sitter::{Language as TsLanguage, Node, Parser, Query, QueryCursor, StreamingIterator};
use uuid::Uuid;

use super::rules::{CryptoFinding, lookup_rule};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Language {
    Go,
    Python,
    Rust,
    Java,
    Cpp,
    Container,
}

impl Language {
    pub fn from_path(path: &Path) -> Option<Language> {
        match path.extension()?.to_str()? {
            "go" => Some(Language::Go),
            "py" => Some(Language::Python),
            "rs" => Some(Language::Rust),
            "java" => Some(Language::Java),
            "cpp" | "cc" | "cxx" | "hpp" | "h" => Some(Language::Cpp),
            "tar" | "tgz" => Some(Language::Container),
            _ => None,
        }
    }

    pub fn as_str(&self) -> &'static str {
        match self {
            Language::Go => "go",
            Language::Python => "python",
            Language::Rust => "rust",
            Language::Java => "java",
            Language::Cpp => "cpp",
            Language::Container => "container",
        }
    }

    fn ts_language(&self) -> TsLanguage {
        match self {
            Language::Go => tree_sitter_go::LANGUAGE.into(),
            Language::Python => tree_sitter_python::LANGUAGE.into(),
            Language::Rust => tree_sitter_rust::LANGUAGE.into(),
            Language::Java => tree_sitter_java::LANGUAGE.into(),
            Language::Cpp => tree_sitter_cpp::LANGUAGE.into(),
            Language::Container => panic!("Container language has no tree-sitter grammar"),
        }
    }
}

#[derive(Debug, thiserror::Error)]
#[error("{0}")]
pub struct EngineError(pub String);

struct QuerySet {
    go: Query,
    python: Query,
    rust: Query,
    java: Query,
    cpp: Query,
}

impl QuerySet {
    fn query(&self, language: Language) -> &Query {
        match language {
            Language::Go => &self.go,
            Language::Python => &self.python,
            Language::Rust => &self.rust,
            Language::Java => &self.java,
            Language::Cpp => &self.cpp,
            Language::Container => panic!("Container language has no tree-sitter query"),
        }
    }
}

fn compile(language: Language, source: &str) -> Query {
    let ts_language = language.ts_language();
    Query::new(&ts_language, source)
        .unwrap_or_else(|error| panic!("failed to compile {} query: {error}", language.as_str()))
}

static QUERIES: LazyLock<QuerySet> = LazyLock::new(|| QuerySet {
    go: compile(Language::Go, include_str!("../../rules/go.scm")),
    python: compile(Language::Python, include_str!("../../rules/python.scm")),
    rust: compile(Language::Rust, include_str!("../../rules/rust.scm")),
    java: compile(Language::Java, include_str!("../../rules/java.scm")),
    cpp: compile(Language::Cpp, include_str!("../../rules/cpp.scm")),
});

pub fn scan_source(
    language: Language,
    rel_path: &str,
    source: &str,
) -> Result<Vec<CryptoFinding>, EngineError> {
    let mut parser = Parser::new();
    scan_with_parser(&mut parser, language, rel_path, source)
}

pub fn scan_with_parser(
    parser: &mut Parser,
    language: Language,
    rel_path: &str,
    source: &str,
) -> Result<Vec<CryptoFinding>, EngineError> {
    let ts_language = language.ts_language();
    parser
        .set_language(&ts_language)
        .map_err(|error| EngineError(format!("grammar ABI mismatch: {error}")))?;
    let tree = parser
        .parse(source, None)
        .ok_or_else(|| EngineError("parser returned no tree".to_string()))?;

    let query = QUERIES.query(language);
    let capture_names = query.capture_names();
    let mut cursor = QueryCursor::new();
    let mut matches = cursor.matches(query, tree.root_node(), source.as_bytes());
    let mut findings: HashMap<(usize, usize, String), CryptoFinding> = HashMap::new();

    while let Some(m) = matches.next() {
        let Some(main) = m
            .captures()
            .iter()
            .find(|capture| capture_names[capture.index as usize].starts_with("pqc."))
        else {
            continue;
        };
        let capture = capture_names[main.index as usize];
        let Some(rule) = lookup_rule(capture) else {
            continue;
        };

        let bits = capture_text(m.captures(), capture_names, "pqc_bits", source.as_bytes())
            .and_then(|text| text.trim().parse::<u32>().ok());
        let curve = capture_text(m.captures(), capture_names, "pqc_curve", source.as_bytes())
            .map(|text| normalize_curve(text.trim()));

        let node = main.node;
        let line_start = node.start_position().row + 1;
        let line_end = node.end_position().row + 1;
        let snippet = snippet_for(source, node);
        let normalized_snippet = snippet.split_whitespace().collect::<Vec<_>>().join(" ");
        let fingerprint = uuid5(&format!("{rel_path}\x1f{capture}\x1f{normalized_snippet}"));
        let id = uuid5(&format!("{fingerprint}\x1f{line_start}"));

        let mut primitive = rule.primitive.to_string();
        if let Some(bits) = bits {
            primitive.push_str(&format!("-{bits}"));
        }
        if let Some(curve) = &curve {
            primitive.push_str(&format!("-{curve}"));
        }

        let finding = CryptoFinding {
            id,
            fingerprint,
            rule_id: rule.rule_id.to_string(),
            file_path: rel_path.to_string(),
            line_start,
            line_end,
            language: language.as_str().to_string(),
            primitive,
            bits,
            curve,
            risk: rule.risk,
            code_snippet: snippet,
            nist_replacement: rule.nist_replacement.to_string(),
            recommended_crate_or_pkg: rule
                .packages
                .for_language(language.as_str())
                .unwrap_or_default()
                .to_string(),
        };

        let key = (node.start_byte(), node.end_byte(), finding.rule_id.clone());
        match findings.entry(key) {
            Entry::Vacant(slot) => {
                slot.insert(finding);
            }
            Entry::Occupied(mut slot) => {
                let existing = slot.get();
                let new_specific = finding.bits.is_some() || finding.curve.is_some();
                let old_specific = existing.bits.is_some() || existing.curve.is_some();
                if new_specific && !old_specific {
                    slot.insert(finding);
                }
            }
        }
    }

    let mut findings: Vec<CryptoFinding> = findings.into_values().collect();
    findings.sort_by(|a, b| {
        a.line_start
            .cmp(&b.line_start)
            .then_with(|| a.rule_id.cmp(&b.rule_id))
    });
    Ok(findings)
}

/// All `(language, capture)` pairs declared by the embedded queries.
pub fn all_captures() -> Vec<(Language, String)> {
    let mut captures = Vec::new();
    for language in [Language::Go, Language::Python, Language::Rust] {
        let query = QUERIES.query(language);
        for name in query.capture_names() {
            captures.push((language, (*name).to_string()));
        }
    }
    captures
}

fn capture_text<'a>(
    captures: &[tree_sitter::QueryCapture<'_>],
    capture_names: &[&str],
    wanted: &str,
    source: &'a [u8],
) -> Option<&'a str> {
    let capture = captures
        .iter()
        .find(|capture| capture_names[capture.index as usize] == wanted)?;
    capture
        .node
        .utf8_text(source)
        .ok()
        .filter(|text| !text.is_empty())
}

fn snippet_for(source: &str, node: Node<'_>) -> String {
    let lines: Vec<&str> = source.lines().collect();
    let start = node.start_position().row.min(lines.len());
    let end = (start + 10).min(lines.len());
    let snippet = lines[start..end].join("\n");
    snippet.chars().take(800).collect()
}

fn normalize_curve(raw: &str) -> String {
    let trimmed = raw.trim().trim_matches('"').trim_matches('\'');
    let mut lower = trimmed.to_ascii_lowercase();
    if let Some(rest) = lower.strip_prefix("ec.") {
        lower = rest.to_string();
    }
    if let Some(rest) = lower.strip_prefix("elliptic.") {
        lower = rest.to_string();
    }
    if let Some(rest) = lower.strip_prefix("curve") {
        lower = rest.to_string();
    }
    if let Some(rest) = lower.strip_prefix("tls.") {
        lower = rest.to_string();
    }
    match lower.as_str() {
        "p256" | "secp256r1" | "prime256v1" | "ecdh_p256" => "P-256".to_string(),
        "p384" | "secp384r1" | "ecdh_p384" => "P-384".to_string(),
        "p521" | "secp521r1" | "ecdh_p521" => "P-521".to_string(),
        "x25519" => "X25519".to_string(),
        _ => trimmed.to_string(),
    }
}

fn uuid5(name: &str) -> String {
    Uuid::new_v5(&Uuid::NAMESPACE_URL, name.as_bytes()).to_string()
}
