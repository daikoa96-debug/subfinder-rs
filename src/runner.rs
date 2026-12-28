use crate::sources::{AlienVault, CrtSh, SubdomainSource, Wayback};
use crate::Args;
use futures::stream::{self, StreamExt};
use std::collections::HashSet;
use std::fs::File;
use std::io::Write;
use std::sync::Arc;

pub struct Runner {
    sources: Arc<Vec<Arc<dyn SubdomainSource>>>,
    threads: usize,
    json_output: bool,
    silent: bool,
    verbose: bool,
    output_path: Option<String>,
}

impl Runner {
    pub fn new(args: &Args) -> Self {
        let mut sources: Vec<Arc<dyn SubdomainSource>> = Vec::new();

        let selected_sources = args.sources.as_ref().map(|s| {
            s.split(',')
                .map(|x| x.trim().to_lowercase())
                .collect::<Vec<_>>()
        });

        let all_sources: Vec<Arc<dyn SubdomainSource>> = vec![
            Arc::new(CrtSh),
            Arc::new(Wayback),
            Arc::new(AlienVault),
        ];

        for source in all_sources {
            if let Some(ref selected) = selected_sources {
                if selected.contains(&source.name().to_lowercase()) {
                    sources.push(source);
                }
            } else {
                sources.push(source);
            }
        }

        Self {
            sources: Arc::new(sources),
            threads: args.threads,
            json_output: args.json,
            silent: args.silent,
            verbose: args.verbose,
            output_path: args.output.clone(),
        }
    }

    pub async fn run(&self, domains: Vec<String>) -> anyhow::Result<()> {
        let mut all_results: HashSet<String> = HashSet::new();

        let sources = self.sources.clone();
        let threads = self.threads;
        let silent = self.silent;
        let verbose = self.verbose;

        if verbose {
            eprintln!("[*] Starting enumeration for {} domains using {} threads", domains.len(), threads);
        }

        let stream = stream::iter(domains).map(move |domain| {
            let sources = sources.clone();
            async move {
                let mut domain_results = HashSet::new();
                let mut tasks = Vec::new();

                if verbose {
                    eprintln!("[*] Enumerating: {}", domain);
                }

                for source in sources.iter() {
                    let source = Arc::clone(source);
                    let domain = domain.clone();
                    let source_name = source.name();
                    
                    tasks.push(tokio::spawn(async move {
                        if verbose {
                            eprintln!("  [*] Querying {}...", source_name);
                        }
                        
                        match source.enumerate(&domain).await {
                            Ok(subs) => {
                                if verbose {
                                    eprintln!("  [+] {} found {} subdomains", source_name, subs.len());
                                }
                                subs
                            }
                            Err(e) => {
                                // Verbose overrides silent for detailed debugging, 
                                // otherwise fall back to standard error printing if not silent
                                if verbose {
                                    eprintln!("  [!] Error from {} for {}: {}", source_name, domain, e);
                                } else if !silent {
                                    eprintln!("[!] Error from {}: {}", source_name, e);
                                }
                                HashSet::new()
                            }
                        }
                    }));
                }

                for task in tasks {
                    if let Ok(subs) = task.await {
                        domain_results.extend(subs);
                    }
                }
                
                if verbose {
                    eprintln!("[+] Total unique subdomains found for {}: {}", domain, domain_results.len());
                }
                
                domain_results
            }
        }).buffer_unordered(threads);

        let mut stream = stream;
        while let Some(domain_results) = stream.next().await {
            all_results.extend(domain_results);
        }

        if verbose {
            eprintln!("[*] Finished enumeration. Total unique subdomains across all domains: {}", all_results.len());
        }

        self.print_results(&all_results)?;
        Ok(())
    }

    fn print_results(&self, results: &HashSet<String>) -> anyhow::Result<()> {
        let mut writer: Box<dyn Write> = if let Some(ref path) = self.output_path {
            Box::new(File::create(path)?)
        } else {
            Box::new(std::io::stdout())
        };

        let mut sorted_results: Vec<_> = results.iter().collect();
        sorted_results.sort();

        for subdomain in sorted_results {
            if self.json_output {
                writeln!(writer, "{}", serde_json::json!({"subdomain": subdomain}))?;
            } else {
                writeln!(writer, "{}", subdomain)?;
            }
        }
        Ok(())
    }
}