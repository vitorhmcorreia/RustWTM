//! The log goes to standard output, which systemd hands to its journal.

use std::io::{self, IsTerminal, StdoutLock, Write};

use tracing::{Level, Metadata};
use tracing_subscriber::filter::LevelFilter;
use tracing_subscriber::fmt::{self, MakeWriter};
use tracing_subscriber::prelude::*;

/// Lines as people read them on a terminal. The journal adds the time
/// itself, and takes the level from a number in front.
pub fn init() {
    let terminal = io::stdout().is_terminal();
    let plain = terminal.then(fmt::layer);
    let journal = (!terminal).then(|| {
        fmt::layer()
            .with_writer(Journal)
            .with_ansi(false)
            .without_time()
            .with_level(false)
            .with_target(false)
    });
    tracing_subscriber::registry()
        .with(LevelFilter::INFO)
        .with(plain)
        .with(journal)
        .init();
}

struct Journal;

impl<'a> MakeWriter<'a> for Journal {
    type Writer = StdoutLock<'static>;

    fn make_writer(&'a self) -> Self::Writer {
        io::stdout().lock()
    }

    fn make_writer_for(&'a self, meta: &Metadata<'_>) -> Self::Writer {
        let mut out = io::stdout().lock();
        let _ = out.write_all(priority(meta.level()).as_bytes());
        out
    }
}

/// sd-daemon(3): `<4>` starts a line logged as a warning.
fn priority(level: &Level) -> &'static str {
    match *level {
        Level::ERROR => "<3>",
        Level::WARN => "<4>",
        _ => "<6>",
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn levels_are_those_of_the_journal() {
        assert_eq!(priority(&Level::ERROR), "<3>");
        assert_eq!(priority(&Level::WARN), "<4>");
        assert_eq!(priority(&Level::INFO), "<6>");
    }
}
