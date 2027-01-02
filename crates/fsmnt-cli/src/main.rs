//! Command-line interface for the `fsmnt` library.
//!
//! This file dispatches a parsed command to its handler. The clap definitions
//! are in [`cli::args`], and the handlers are in the other modules of [`cli`].
//!
//! Every command takes one `SOURCE`, spelled the same way whether it is a
//! directory, a disk image, or a drive ([`cli::source`]), so the way you say
//! *where the bytes are* does not change with what is holding them. Which
//! options a source kind accepts is checked after it is resolved, in
//! [`cli::mount`], rather than encoded as a separate subcommand per kind.
//!
//! Who is reading is one global flag, not a separate command tree:
//! `--json` ([`cli::logging::LogOptions`]) turns every handler's output into
//! the documents in [`cli::output`], and is carried to them as a
//! [`cli::output::Output`] rather than consulted anywhere below the CLI.

mod cli;

use std::ffi::{OsStr, OsString};

use clap::Parser as _;

use cli::args::{Cli, Commands};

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
            cli::logging::report_startup_error(true, &error);
            return std::process::ExitCode::from(exit_code);
        }
        Err(error) => error.exit(),
    };
    if let Err(error) = cli::logging::init(&cli.log) {
        cli::logging::report_startup_error(cli.log.json, error.as_ref());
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
    let output = cli::output::Output::new(cli.log.json);

    // `--detach`: hand the whole command to a background process and wait
    // here only until its volume is live.
    if let Some(mountpoint) = cli.command.detached_mountpoint() {
        let pid = cli::detach::spawn(mountpoint)?;
        // The background process has no console, so this is the only place
        // the volume can be announced — and the pid it carries is the one
        // holding the mount, not this process, which is about to exit.
        output.emit(&cli::output::MountedEvent::detached(mountpoint, pid));
        return Ok(());
    }

    match cli.command {
        Commands::Drives => cli::handle_drives(output),
        Commands::Partitions(args) => cli::handle_partitions(&args, output),
        Commands::Scan(args) => cli::handle_scan(&args, output),
        Commands::List(args) => cli::handle_list(&args, output),
        Commands::Mount(args) => cli::handle_mount(&args, output),
        Commands::Unmount { mountpoint } => cli::handle_unmount(&mountpoint, output),
    }
}
