//! The subcommands: each one's name, usage and single optional argument.

use std::io::Write;

use anyhow::{bail, Context};

/// `styx pin [config]`.
pub const PIN: Subcommand = Subcommand {
    name: "pin",
    usage: "usage: styx pin [config]",
};

/// `styx health [address]`.
pub const HEALTH: Subcommand = Subcommand {
    name: "health",
    usage: "usage: styx health [address]",
};

/// A subcommand that takes one optional argument. Its name shadows a config file of the same
/// name, which is passed as `./<name>` instead.
pub struct Subcommand {
    pub name: &'static str,
    pub usage: &'static str,
}

/// What a subcommand's arguments ask for.
pub enum Invocation {
    /// `-h` or `--help`: the usage is already printed and nothing is left to do.
    UsagePrinted,
    /// Run the subcommand with its argument, if one was given.
    Run(Option<String>),
}

impl Subcommand {
    /// Reads the optional argument, printing the usage when it asks for help.
    pub fn parse(&self, mut args: impl Iterator<Item = String>) -> anyhow::Result<Invocation> {
        let argument = args.next();
        if args.next().is_some() {
            bail!("too many arguments; {}", self.usage);
        }
        if matches!(argument.as_deref(), Some("-h" | "--help")) {
            writeln!(std::io::stdout().lock(), "{}", self.usage)
                .context("failed to write the usage")?;
            return Ok(Invocation::UsagePrinted);
        }
        Ok(Invocation::Run(argument))
    }
}
