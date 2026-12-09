use thiserror::Error;

const MLKEM_PLAYBOOK: &str = include_str!("../playbooks/fips_203_mlkem.md");
const MLDSA_PLAYBOOK: &str = include_str!("../playbooks/fips_204_mldsa.md");

/// NIST algorithm family a primitive belongs to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Family {
    Kem,
    Signature,
}

#[derive(Debug, Error)]
pub enum PlaybookError {
    #[error("unknown language `{0}`; expected go, python, rust, java, or cpp")]
    UnknownLanguage(String),
    #[error("unknown primitive `{0}`; expected RSA, ECDSA, EdDSA, ECDH, DH, DSA, or TLS")]
    UnknownPrimitive(String),
    #[error("unknown mode `{0}`; expected hybrid or pure")]
    UnknownMode(String),
    #[error("missing playbook section `{0}`")]
    MissingSection(String),
}

/// Return the embedded migration recipe for a language, primitive, and mode.
pub fn lookup(language: &str, primitive: &str, mode: &str) -> Result<String, PlaybookError> {
    let heading_language = language_heading(language)?;

    let normalized_mode = mode.to_ascii_lowercase();
    if normalized_mode != "hybrid" && normalized_mode != "pure" {
        return Err(PlaybookError::UnknownMode(mode.to_string()));
    }

    let families = families_for(primitive)?;
    let mut parts: Vec<String> = Vec::new();

    if families.contains(&Family::Kem) {
        parts.push(intro(MLKEM_PLAYBOOK));
        let section = subsection(MLKEM_PLAYBOOK, heading_language, &normalized_mode)?;
        if families.len() > 1 {
            parts.push(format!("## Key establishment recipe\n\n{section}"));
        } else {
            parts.push(section);
        }
        if primitive.to_ascii_uppercase().starts_with("TLS") {
            parts.push(
                "Note: TLS key exchange moves to ML-KEM, but certificate signatures follow \
                 FIPS 204 (ML-DSA). Migrate the certificate chain separately from key exchange."
                    .to_string(),
            );
        }
    }

    if families.contains(&Family::Signature) {
        if families.len() == 1 {
            parts.insert(0, intro(MLDSA_PLAYBOOK));
        }
        let section = subsection(MLDSA_PLAYBOOK, heading_language, &normalized_mode)?;
        if families.len() > 1 {
            parts.push(format!("## Signature recipe\n\n{section}"));
        } else {
            parts.push(section);
        }
    }

    let mut output = parts.join("\n\n");
    output.push_str("\n\nRe-run scan_codebase to confirm the finding is gone.");
    Ok(output)
}

/// Map a scan primitive (including parameter suffixes) to its NIST families.
pub fn families_for(primitive: &str) -> Result<Vec<Family>, PlaybookError> {
    let name = primitive.to_ascii_uppercase();

    if name == "RSA" || name.starts_with("RSA-") {
        return Ok(vec![Family::Kem, Family::Signature]);
    }
    if name == "TLS" || name.starts_with("TLS-") {
        return Ok(vec![Family::Kem]);
    }
    if name == "ECDH" || name.starts_with("ECDH-") || name == "DH" || name.starts_with("DH-") {
        return Ok(vec![Family::Kem]);
    }
    if name == "ECDSA"
        || name.starts_with("ECDSA-")
        || name == "EDDSA"
        || name.starts_with("EDDSA-")
        || name == "DSA"
        || name.starts_with("DSA-")
    {
        return Ok(vec![Family::Signature]);
    }

    Err(PlaybookError::UnknownPrimitive(primitive.to_string()))
}

fn language_heading(language: &str) -> Result<&'static str, PlaybookError> {
    match language.to_ascii_lowercase().as_str() {
        "go" => Ok("Go"),
        "python" => Ok("Python"),
        "rust" => Ok("Rust"),
        "java" => Ok("Java"),
        "cpp" => Ok("C++"),
        _ => Err(PlaybookError::UnknownLanguage(language.to_string())),
    }
}

fn intro(document: &str) -> String {
    let mut lines = Vec::new();
    for line in document.lines() {
        if line.trim_start().starts_with("## ") {
            break;
        }
        lines.push(line);
    }
    lines.join("\n").trim().to_string()
}

fn subsection(document: &str, language: &str, mode: &str) -> Result<String, PlaybookError> {
    let target_language = format!("## {language}");
    let target_mode = format!("({mode})");

    let mut language_lines = Vec::new();
    let mut in_language = false;
    for line in document.lines() {
        let trimmed = line.trim();
        if !in_language {
            if trimmed == target_language {
                in_language = true;
            }
            continue;
        }
        if trimmed.starts_with("## ") {
            break;
        }
        language_lines.push(line);
    }

    if language_lines.is_empty() {
        return Err(PlaybookError::MissingSection(target_language));
    }

    let mut section = Vec::new();
    let mut in_subsection = false;
    let mut found = false;
    for line in language_lines {
        let trimmed = line.trim();
        if trimmed.starts_with("### ") {
            if in_subsection {
                break;
            }
            if trimmed.ends_with(&target_mode) {
                in_subsection = true;
                found = true;
                section.push(line);
            }
            continue;
        }
        if in_subsection {
            section.push(line);
        }
    }

    if !found {
        return Err(PlaybookError::MissingSection(format!(
            "### {language} ({mode})"
        )));
    }

    let text = section.join("\n");
    let text = text.trim();
    if text.is_empty() {
        return Err(PlaybookError::MissingSection(format!(
            "### {language} ({mode})"
        )));
    }
    Ok(text.to_string())
}
