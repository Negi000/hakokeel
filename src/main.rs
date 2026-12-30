mod cli;
mod config;
mod daemon;
mod doctor;
mod mcp;
mod protocol;
mod proxy;
mod supabase;
mod supabase_ops;
mod systemd;
mod tui;
mod tunnel;
mod update;

use anyhow::Result;

fn main() -> Result<()> {
    cli::run_entrypoint()
}
