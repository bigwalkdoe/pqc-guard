use std::fs;
use std::path::PathBuf;
use std::process::ExitCode;

use anyhow::Result;
use clap::{Args, Parser, Subcommand, ValueEnum};

use pqc_guard::cbom::cyclonedx::{timestamp_now, to_cbom};
use pqc_guard::cbom::sarif::to_sarif;
use pqc_guard::scanner::{filter_critical, scan_directory, ScanReport};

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
    /// Run the MCP remediation server over stdio.
    Mcp,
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
    let cli = Cli::parse();
    match cli.command {
        Commands::Scan(args) => run_scan(args),
        Commands::Mcp => {
            eprintln!("error: the MCP server is not available in this build yet");
            Ok(ExitCode::from(2))
        }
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
