use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

/// Quantum risk classification for a detected primitive.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum QuantumRisk {
    Critical,
    Moderate,
}

impl QuantumRisk {
    pub fn as_str(&self) -> &'static str {
        match self {
            QuantumRisk::Critical => "critical",
            QuantumRisk::Moderate => "moderate",
        }
    }
}

/// Recommended replacement packages per language for a rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Packages {
    pub go: &'static str,
    pub python: &'static str,
    pub rust: &'static str,
    pub java: &'static str,
    pub cpp: &'static str,
}

impl Packages {
    pub fn for_language(&self, language: &str) -> Option<&'static str> {
        match language {
            "go" => Some(self.go),
            "python" => Some(self.python),
            "rust" => Some(self.rust),
            "java" => Some(self.java),
            "cpp" => Some(self.cpp),
            _ => None,
        }
    }
}

/// Static metadata for one detection rule.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuleSpec {
    pub rule_id: &'static str,
    pub capture: &'static str,
    pub primitive: &'static str,
    pub risk: QuantumRisk,
    pub crypto_function: &'static str,
    pub nist_replacement: &'static str,
    pub help_uri: &'static str,
    pub packages: Packages,
}

/// A single crypto finding produced by the scanner.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct CryptoFinding {
    pub id: String,
    pub fingerprint: String,
    pub rule_id: String,
    pub file_path: String,
    pub line_start: usize,
    pub line_end: usize,
    pub language: String,
    pub primitive: String,
    pub bits: Option<u32>,
    pub curve: Option<String>,
    pub risk: QuantumRisk,
    pub code_snippet: String,
    pub nist_replacement: String,
    pub recommended_crate_or_pkg: String,
}

/// Aggregate finding counts.
#[derive(Debug, Clone, Default, PartialEq, Serialize, Deserialize)]
pub struct Counts {
    pub total: usize,
    pub critical: usize,
    pub moderate: usize,
    pub by_language: BTreeMap<String, usize>,
}

const FIPS_203: &str = "https://csrc.nist.gov/pubs/fips/203/final";
const FIPS_204: &str = "https://csrc.nist.gov/pubs/fips/204/final";
const FIPS_180_4: &str = "https://csrc.nist.gov/pubs/fips/180-4/upd1/final";

const MLKEM_GO: &str = "crypto/mlkem (Go 1.24+) or github.com/cloudflare/circl/kem";
const MLKEM_PY: &str = "cryptography (OpenSSL backend)";
const MLKEM_RS: &str = "ml-kem + rustls with aws-lc-rs";
const MLDSA_GO: &str = "github.com/cloudflare/circl/sign/mldsa/mldsa65";
const MLDSA_PY: &str = "cryptography";
const MLDSA_RS: &str = "ml-dsa";
const MIXED_GO: &str = "crypto/mlkem (Go 1.24+) or github.com/cloudflare/circl/kem; ML-DSA via github.com/cloudflare/circl/sign/mldsa/mldsa65";
const MIXED_PY: &str = "cryptography (OpenSSL backend); ML-DSA via cryptography";
const MIXED_RS: &str = "ml-kem + rustls with aws-lc-rs; ML-DSA via ml-dsa";
const TLS_GO: &str = "crypto/tls (tls.X25519MLKEM768)";
const TLS_PY: &str = "ssl + OpenSSL 3.5";
const TLS_RS: &str = "rustls with aws-lc-rs";
const MIXED_JAVA: &str = "BouncyCastle / JDK 21+ (JEP 496 ML-KEM)";
const MLKEM_JAVA: &str = "JDK 21+ (JEP 496)";
const MLDSA_JAVA: &str = "BouncyCastle";
const SHA_JAVA: &str = "java.security.MessageDigest (SHA-384/512)";
const MIXED_CPP: &str = "liboqs / OpenSSL 3.5 (ML-KEM)";
const MLKEM_CPP: &str = "liboqs / OpenSSL 3.5";
const MLDSA_CPP: &str = "liboqs / OpenSSL 3.5";
const SHA_CPP: &str = "OpenSSL EVP (SHA-384/512)";
const TLS_CPP: &str = "OpenSSL 3.5";
const TLS_JAVA: &str = "javax.net.ssl (JDK 21+ hybrid)";
const SHA_GO: &str = "crypto/sha512";
const SHA_PY: &str = "hashlib.sha384/sha512";
const SHA_RS: &str = "sha2";

const RULE_RSA_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-rsa-keygen",
    capture: "pqc.rsa.keygen",
    primitive: "RSA",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-KEM-768 (FIPS 203) or ML-DSA-65 (FIPS 204) by use",
    help_uri: FIPS_203,
    packages: Packages {
        go: MIXED_GO,
        python: MIXED_PY,
        rust: MIXED_RS,
        java: MIXED_JAVA,
        cpp: MIXED_CPP,
    },
};

const RULE_RSA_ENCRYPT: RuleSpec = RuleSpec {
    rule_id: "pqc-rsa-encrypt",
    capture: "pqc.rsa.encrypt",
    primitive: "RSA",
    risk: QuantumRisk::Critical,
    crypto_function: "encrypt",
    nist_replacement: "ML-KEM-768 (FIPS 203)",
    help_uri: FIPS_203,
    packages: Packages {
        go: MLKEM_GO,
        python: MLKEM_PY,
        rust: MLKEM_RS,
        java: MLKEM_JAVA,
        cpp: MLKEM_CPP,
    },
};

const RULE_RSA_SIGN: RuleSpec = RuleSpec {
    rule_id: "pqc-rsa-sign",
    capture: "pqc.rsa.sign",
    primitive: "RSA",
    risk: QuantumRisk::Critical,
    crypto_function: "sign",
    nist_replacement: "ML-DSA-65 (FIPS 204)",
    help_uri: FIPS_204,
    packages: Packages {
        go: MLDSA_GO,
        python: MLDSA_PY,
        rust: MLDSA_RS,
        java: MLDSA_JAVA,
        cpp: MLDSA_CPP,
    },
};

const RULE_ECDSA_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-ecdsa-keygen",
    capture: "pqc.ecdsa.keygen",
    primitive: "ECDSA",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-DSA-65 (FIPS 204)",
    help_uri: FIPS_204,
    packages: Packages {
        go: MLDSA_GO,
        python: MLDSA_PY,
        rust: MLDSA_RS,
        java: MLDSA_JAVA,
        cpp: MLDSA_CPP,
    },
};

const RULE_ECDSA_SIGN: RuleSpec = RuleSpec {
    rule_id: "pqc-ecdsa-sign",
    capture: "pqc.ecdsa.sign",
    primitive: "ECDSA",
    risk: QuantumRisk::Critical,
    crypto_function: "sign",
    nist_replacement: "ML-DSA-65 (FIPS 204)",
    help_uri: FIPS_204,
    packages: Packages {
        go: MLDSA_GO,
        python: MLDSA_PY,
        rust: MLDSA_RS,
        java: MLDSA_JAVA,
        cpp: MLDSA_CPP,
    },
};

const RULE_EDDSA_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-eddsa-keygen",
    capture: "pqc.eddsa.keygen",
    primitive: "EdDSA",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-DSA-65 (FIPS 204)",
    help_uri: FIPS_204,
    packages: Packages {
        go: MLDSA_GO,
        python: MLDSA_PY,
        rust: MLDSA_RS,
        java: MLDSA_JAVA,
        cpp: MLDSA_CPP,
    },
};

const RULE_ECDH_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-ecdh-keygen",
    capture: "pqc.ecdh.keygen",
    primitive: "ECDH",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-KEM-768 (FIPS 203)",
    help_uri: FIPS_203,
    packages: Packages {
        go: MLKEM_GO,
        python: MLKEM_PY,
        rust: MLKEM_RS,
        java: MLKEM_JAVA,
        cpp: MLKEM_CPP,
    },
};

const RULE_ECDH_EXCHANGE: RuleSpec = RuleSpec {
    rule_id: "pqc-ecdh-exchange",
    capture: "pqc.ecdh.exchange",
    primitive: "ECDH",
    risk: QuantumRisk::Critical,
    crypto_function: "keyderive",
    nist_replacement: "ML-KEM-768 (FIPS 203)",
    help_uri: FIPS_203,
    packages: Packages {
        go: MLKEM_GO,
        python: MLKEM_PY,
        rust: MLKEM_RS,
        java: MLKEM_JAVA,
        cpp: MLKEM_CPP,
    },
};

const RULE_DSA_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-dsa-keygen",
    capture: "pqc.dsa.keygen",
    primitive: "DSA",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-DSA-65 (FIPS 204)",
    help_uri: FIPS_204,
    packages: Packages {
        go: MLDSA_GO,
        python: MLDSA_PY,
        rust: MLDSA_RS,
        java: MLDSA_JAVA,
        cpp: MLDSA_CPP,
    },
};

const RULE_DH_KEYGEN: RuleSpec = RuleSpec {
    rule_id: "pqc-dh-keygen",
    capture: "pqc.dh.keygen",
    primitive: "DH",
    risk: QuantumRisk::Critical,
    crypto_function: "keygen",
    nist_replacement: "ML-KEM-768 (FIPS 203)",
    help_uri: FIPS_203,
    packages: Packages {
        go: MLKEM_GO,
        python: MLKEM_PY,
        rust: MLKEM_RS,
        java: MLKEM_JAVA,
        cpp: MLKEM_CPP,
    },
};

const RULE_TLS_CLASSICAL: RuleSpec = RuleSpec {
    rule_id: "pqc-tls-classical",
    capture: "pqc.tls.classical",
    primitive: "TLS",
    risk: QuantumRisk::Moderate,
    crypto_function: "other",
    nist_replacement: "X25519MLKEM768 (FIPS 203 hybrid)",
    help_uri: FIPS_203,
    packages: Packages {
        go: TLS_GO,
        python: TLS_PY,
        rust: TLS_RS,
        java: TLS_JAVA,
        cpp: TLS_CPP,
    },
};

const RULE_SHA1: RuleSpec = RuleSpec {
    rule_id: "pqc-sha1",
    capture: "pqc.sha1",
    primitive: "SHA-1",
    risk: QuantumRisk::Moderate,
    crypto_function: "hash",
    nist_replacement: "SHA-384 or SHA-512 (FIPS 180-4)",
    help_uri: FIPS_180_4,
    packages: Packages {
        go: SHA_GO,
        python: SHA_PY,
        rust: SHA_RS,
        java: SHA_JAVA,
        cpp: SHA_CPP,
    },
};

/// The complete v1 rule table.
pub static RULES: &[RuleSpec] = &[
    RULE_RSA_KEYGEN,
    RULE_RSA_ENCRYPT,
    RULE_RSA_SIGN,
    RULE_ECDSA_KEYGEN,
    RULE_ECDSA_SIGN,
    RULE_EDDSA_KEYGEN,
    RULE_ECDH_KEYGEN,
    RULE_ECDH_EXCHANGE,
    RULE_DSA_KEYGEN,
    RULE_DH_KEYGEN,
    RULE_TLS_CLASSICAL,
    RULE_SHA1,
];

pub fn lookup_rule(capture: &str) -> Option<&'static RuleSpec> {
    RULES.iter().find(|rule| rule.capture == capture)
}
