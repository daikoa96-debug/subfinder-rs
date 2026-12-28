# subfinder-rs

![subfinder-rs banner](banner.png)

`subfinder-rs` is a Rust command-line tool for collecting publicly available
subdomain references from passive data sources.

## Features

- Queries crt.sh, the Wayback Machine, and AlienVault OTX.
- Accepts one domain or a file containing domains.
- Supports plain-text and JSON Lines output.
- Lets you select data sources and configure concurrency.

## Build

```sh
cargo build --release
```

The binary is created at `target/release/subfinder-rs`. Run it with `--help` to
see the available command-line options.

## Responsible use

Only query domains that you own or are authorized to assess. This tool uses
public passive data sources; results may be incomplete or out of date.
# subfinder-rs
# subfinder-rs
# subfinder-rs
