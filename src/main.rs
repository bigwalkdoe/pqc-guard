use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};

use pqc_guard::baseline::{Comparison, compare, load_baseline};
use pqc_guard::cbom::cyclonedx::{timestamp_now, to_cbom};
use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::rules::CryptoFinding;
use pqc_guard::scanner::{ScanReport, filter_critical, scan_directory};

#[derive(Debug, Parser)]
#[command(
    name = "pqc-guard",
    version,
    about = "Deterministic post-quantum cryptography scanner"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Scan a repository for quantum-vulnerable cryptography.
    Scan(ScanArgs),
    /// Prove that findings in a saved baseline are gone.
    Verify(CompareArgs),
    /// Fail only when the scan finds something outside the baseline.
    Ci(CompareArgs),
    /// Run the MCP remediation server over stdio.
    Mcp,
    /// Interact with a pqc-guard dashboard instance.
    Dashboard(DashboardArgs),
    /// Scan a TLS endpoint's certificate for classical crypto.
    ScanTls(ScanTlsArgs),
}

#[derive(Debug, Args)]
struct ScanArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Output format.
    #[arg(long, value_enum, default_value_t = Format::Table)]
    format: Format,

    /// Write output to a file instead of stdout.
    #[arg(long)]
    output: Option<PathBuf>,

    /// Minimum severity to report.
    #[arg(long, value_enum, default_value_t = MinSeverity::All)]
    min_severity: MinSeverity,

    /// Exit non-zero when findings match this threshold.
    #[arg(long, value_enum, default_value_t = FailOn::Never)]
    fail_on: FailOn,
}

#[derive(Debug, Args)]
struct CompareArgs {
    /// Directory to scan.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// Baseline scan report produced by `scan --format json`.
    #[arg(long)]
    baseline: PathBuf,
}

#[derive(Debug, Args)]
struct DashboardArgs {
    #[command(subcommand)]
    command: DashboardCommands,
}

#[derive(Debug, Subcommand)]
enum DashboardCommands {
    /// Ingest a scan report into a dashboard.
    Ingest(IngestArgs),
}

#[derive(Debug, Args)]
struct IngestArgs {
    /// Dashboard base URL.
    #[arg(long)]
    url: String,

    /// Organization name.
    #[arg(long, default_value = "default")]
    org: String,

    /// Repository name.
    #[arg(long)]
    repo: String,

    /// Commit SHA.
    #[arg(long)]
    commit: String,

    /// Branch name.
    #[arg(long)]
    branch: Option<String>,

    /// Path to a JSON scan report (from `scan --format json`). If omitted, scans `path`.
    #[arg(long)]
    report: Option<PathBuf>,

    /// Directory to scan when --report is omitted.
    #[arg(default_value = ".")]
    path: PathBuf,

    /// API token (or set PQC_DASHBOARD_TOKEN).
    #[arg(long, env = "PQC_DASHBOARD_TOKEN")]
    token: Option<String>,
}

#[derive(Debug, Args)]
struct ScanTlsArgs {
    /// host:port endpoint.
    endpoint: String,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum Format {
    Table,
    Json,
    Cyclonedx,
    Sarif,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum MinSeverity {
    All,
    Critical,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, ValueEnum)]
enum FailOn {
    Never,
    Critical,
    Any,
}

fn main() -> ExitCode {
    match run() {
        Ok(code) => code,
        Err(error) => {
            eprintln!("error: {error}");
            ExitCode::from(2)
        }
    }
}

fn run() -> Result<ExitCode> {
    pqc_guard::license::check()?;
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Verify(args) => run_verify(args),
        Commands::Ci(args) => run_ci(args),
        Commands::Mcp => {
            tokio::runtime::Runtime::new()?.block_on(pqc_guard::mcp::run_mcp())?;
            Ok(ExitCode::SUCCESS)
        }
        Commands::ScanTls(args) => run_scan_tls(args),
        Commands::Dashboard(args) => match args.command {
            DashboardCommands::Ingest(a) => run_ingest(a),
        },
    }
}

fn run_scan(args: ScanArgs) -> Result<ExitCode> {
    let report = scan_directory(&args.path)?;
    let report = match args.min_severity {
        MinSeverity::All => report,
        MinSeverity::Critical => filter_critical(&report),
    };

    let rendered = match args.format {
        Format::Table => render_table(&report),
        Format::Json => serde_json::to_string_pretty(&report)?,
        Format::Cyclonedx => serde_json::to_string_pretty(&to_cbom(&report, timestamp_now()))?,
        Format::Sarif => {
            serde_json::to_string_pretty(&to_sarif(&report, env!("CARGO_PKG_VERSION")))?
        }
    };

    match args.output {
        Some(path) => fs::write(path, format!("{rendered}\n"))?,
        None => println!("{rendered}"),
    }

    let should_fail = match args.fail_on {
        FailOn::Never => false,
        FailOn::Critical => report.counts.critical > 0,
        FailOn::Any => report.counts.total > 0,
    };
    Ok(if should_fail {
        ExitCode::from(1)
    } else {
        ExitCode::SUCCESS
    })
}

fn run_verify(args: CompareArgs) -> Result<ExitCode> {
    let baseline = load_baseline(&args.baseline)?;
    let report = scan_directory(&args.path)?;
    print_warnings(&report);
    let comparison = compare(&report, &baseline);

    if !baseline.findings.is_empty()
        && comparison.remaining.is_empty()
        && !comparison.new.is_empty()
    {
        eprintln!(
            "warning: no baseline fingerprints matched the current scan; were both runs started from the same root?"
        );
    }

    print_counts(&baseline, &comparison);
    for finding in &comparison.remaining {
        print_finding("REMAINING", finding);
    }
    for finding in &comparison.new {
        print_finding("NEW", finding);
    }

    Ok(if comparison.remaining.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn run_ci(args: CompareArgs) -> Result<ExitCode> {
    let baseline = load_baseline(&args.baseline)?;
    let report = scan_directory(&args.path)?;
    print_warnings(&report);
    let comparison = compare(&report, &baseline);

    print_counts(&baseline, &comparison);
    for finding in &comparison.new {
        print_finding("NEW", finding);
    }

    Ok(if comparison.new.is_empty() {
        ExitCode::SUCCESS
    } else {
        ExitCode::from(1)
    })
}

fn print_warnings(report: &ScanReport) {
    for warning in &report.warnings {
        eprintln!("warning: {warning}");
    }
}

fn print_counts(baseline: &ScanReport, comparison: &Comparison) {
    println!("Baseline: {} findings", baseline.findings.len());
    println!("Resolved: {}", comparison.resolved.len());
    println!("Remaining: {}", comparison.remaining.len());
    println!("New: {}", comparison.new.len());
}

fn print_finding(label: &str, finding: &CryptoFinding) {
    println!(
        "{label} {}:{} {} {}",
        finding.file_path,
        finding.line_start,
        finding.risk.as_str(),
        finding.primitive
    );
}

fn render_table(report: &ScanReport) -> String {
    let mut output = String::from("LOCATION RISK PRIMITIVE REPLACEMENT\n");
    for finding in &report.findings {
        output.push_str(&format!(
            "{}:{} {} {} {}\n",
            finding.file_path,
            finding.line_start,
            finding.risk.as_str(),
            finding.primitive,
            finding.nist_replacement
        ));
    }
    output.push_str(&format!(
        "{} findings ({} critical, {} moderate)\n",
        report.counts.total, report.counts.critical, report.counts.moderate
    ));
    output
}

fn run_ingest(args: IngestArgs) -> Result<ExitCode> {
    let report: ScanReport = if let Some(path) = &args.report {
        let text = fs::read_to_string(path)?;
        serde_json::from_str(&text)?
    } else {
        scan_directory(&args.path)?
    };

    let body = serde_json::json!({
        "org": args.org,
        "repo": args.repo,
        "commit": args.commit,
        "branch": args.branch,
        "report": report,
    });

    let url = format!("{}/api/reports", args.url.trim_end_matches('/'));
    let client = reqwest::blocking::Client::new();
    let mut req = client.post(&url).json(&body);
    if let Some(token) = &args.token {
        req = req.bearer_auth(token);
    }
    let resp = req.send()?;
    if !resp.status().is_success() {
        anyhow::bail!(
            "ingest failed: {} {}",
            resp.status(),
            resp.text().unwrap_or_default()
        );
    }
    println!("ingested: {}", resp.status());
    Ok(ExitCode::SUCCESS)
}

fn run_scan_tls(args: ScanTlsArgs) -> Result<ExitCode> {
    match pqc_guard::scanner::tls_endpoint::scan_endpoint(&args.endpoint) {
        Ok(findings) => {
            if findings.is_empty() {
                println!("No classical crypto detected on {}", args.endpoint);
            } else {
                for f in &findings {
                    println!("{} {} {}", f.file_path, f.risk.as_str(), f.primitive);
                }
            }
            Ok(ExitCode::SUCCESS)
        }
        Err(e) => {
            eprintln!("error: {e}");
            Ok(ExitCode::from(2))
        }
    }
}
