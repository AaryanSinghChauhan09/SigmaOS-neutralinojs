#![forbid(unsafe_code)]
use clap::{Parser, Subcommand};
#[derive(Parser)]
#[command(name = "neutralinojs", about = "SigmaOS NeutralinoJS runtime")]
struct Cli { #[command(subcommand)] cmd: Commands }
#[derive(Subcommand)]
enum Commands { List, Status }
fn main() {
    let cli = Cli::parse();
    match cli.cmd {
        Commands::List   => println!("neutralinojs: no entries configured."),
        Commands::Status => println!("neutralinojs: ready."),
    }
}
