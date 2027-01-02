//! Command-line interface for the `fsmnt` library.
//!
//! This file dispatches a parsed command to its handler. The clap definitions
//! are in [`args`], and the handlers are in the modules of [`commands`].
//!
//! Every command takes one `SOURCE`, spelled the same way whether it is a
//! directory, a disk image, or a drive ([`source`]), so the way you say
//! *where the bytes are* does not change with what is holding them. Which
//! options a source kind accepts is checked after it is resolved, in
//! [`commands::mount`], rather than encoded as a separate subcommand per kind.
//!
//! Who is reading is one global flag, not a separate command tree:
//! `--json` ([`logging::LogOptions`]) turns every handler's output into
//! the documents in [`output`], and is carried to them as a
//! [`output::Output`] rather than consulted anywhere below the CLI.

mod args;
mod commands;
mod logging;
mod output;
mod progress;
mod size;
mod source;
mod warnings;

#[cfg(test)]
mod tests;

use std::ffi::{OsStr, OsString};

use clap::Parser as _;

use args::{Cli, Commands};

/// Run the selected subcommand, reporting failures through the subscriber.
///
/// Returning the error from `main` would print its `Debug` form, which hides
/// the guidance the error messages carry (which partition to pick, which
/// credential is missing) behind a struct dump. It goes out as an `error!`
/// event so it lands in `--log-file` alongside everything else — and, under
/// `--json`, as one more stderr object keyed by `level`, which is why
/// nothing about a failure ever reaches stdout — except when the subscriber
/// is what failed, which nothing but stderr can report.
fn main() -> std::process::ExitCode {
    let arguments: Vec<OsString> = std::env::args_os().collect();
    let json_requested = arguments
        .iter()
        .skip(1)
        .take_while(|argument| argument.as_os_str() != OsStr::new("--"))
        .any(|argument| argument == "--json");
    let cli = match Cli::try_parse_from(arguments) {
        Ok(cli) => cli,
        Err(error) if json_requested && error.use_stderr() => {
            let exit_code = u8::try_from(error.exit_code()).unwrap_or(1);
            logging::report_startup_error(true, &error);
            return std::process::ExitCode::from(exit_code);
        }
        Err(error) => error.exit(),
    };
    if let Err(error) = logging::init(&cli.log) {
        logging::report_startup_error(cli.log.json, error.as_ref());
        return std::process::ExitCode::FAILURE;
    }
    match run(cli) {
        Ok(()) => std::process::ExitCode::SUCCESS,
        Err(error) => {
            tracing::error!("{error}");
            std::process::ExitCode::FAILURE
        }
    }
}

/// Dispatch the parsed command line to its handler.
fn run(cli: Cli) -> Result<(), Box<dyn std::error::Error + Send + Sync>> {
    let output = output::Output::new(cli.log.json);

    // `--detach`: hand the whole command to a background process and wait
    // here only until its volume is live.
    if let Some(mountpoint) = cli.command.detached_mountpoint() {
        let pid = commands::mount::detach::spawn(mountpoint)?;
        // The background process has no console, so this is the only place
        // the volume can be announced — and the pid it carries is the one
        // holding the mount, not this process, which is about to exit.
        output.emit(&output::MountedEvent::detached(mountpoint, pid));
        return Ok(());
    }

    match cli.command {
        Commands::Drives => commands::handle_drives(output),
        Commands::Partitions(args) => commands::handle_partitions(&args, output),
        Commands::Scan(args) => commands::handle_scan(&args, output),
        Commands::Image(args) => commands::handle_image(&args, output),
        Commands::Volumes(args) => commands::handle_volumes(&args, output),
        Commands::Deleted(args) => commands::handle_deleted(&args, output),
        Commands::Extract(args) => commands::handle_extract(&args, output),
        Commands::List(args) => commands::handle_list(&args, output),
        Commands::Mount(args) => commands::handle_mount(&args, output),
        Commands::Unmount { mountpoint } => commands::handle_unmount(&mountpoint, output),
    }
}
