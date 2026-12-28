mod runner;
mod sources;

use anyhow::Context;
use clap::Parser;
use std::fs::File;
use std::io::{BufRead, BufReader};

#[derive(Parser, Debug)]
#[command(name = "subfinder-rs")]
#[command(about = "Fast passive subdomain enumeration tool in")]
struct Args {
    /// Domain to find subdomains for
    #[arg(short, long)]
    domain: Option<String>,

    /// File containing list of domains for subdomain discovery
    #[arg(short = 'L', long)]
    list: Option<String>,

    /// Specific sources to use for discovery (comma separated, e.g., crtsh,wayback)
    #[arg(short, long)]
    sources: Option<String>,

    /// File to write output to
    #[arg(short, long)]
    output: Option<String>,

    /// Write output in JSONL format
    #[arg(short = 'J', long)]
    json: bool,

    /// Number of concurrent threads
    #[arg(short, long, default_value = "10")]
    threads: usize,

    /// Show only subdomains in output (suppress errors)
    #[arg(long)]
    silent: bool,

    /// Show verbose output (detailed execution info and errors)
    #[arg(short, long)]
    verbose: bool,
}

fn clean_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_lowercase()
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let args = Args::parse();

    if args.domain.is_none() && args.list.is_none() {
        eprintln!("Error: You must specify either -d/--domain or -L/--list");
        std::process::exit(1);
    }

    let mut domains = Vec::new();

    if let Some(domain) = args.domain.as_ref() {
        domains.push(clean_domain(domain));
    }

    if let Some(list_path) = args.list.as_ref() {
        let file = File::open(&list_path)
            .context(format!("Failed to open list file: {}", list_path))?;
        let reader = BufReader::new(file);
        for line in reader.lines() {
            let line = clean_domain(&line?);
            if !line.is_empty() {
                domains.push(line);
            }
        }
    }

    // Deduplicate domains
    domains.sort();
    domains.dedup();

    let runner = runner::Runner::new(&args);
    runner.run(domains).await?;

    Ok(())
}