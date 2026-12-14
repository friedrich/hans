use log::{LevelFilter, Log, Metadata, Record};
use std::env;
use std::io::{self, Write};

/// Environment variable selecting the log level when `-v` is not given.
const LOG_ENV: &str = "HANS_LOG";

/// Writes log messages to stderr.
struct StderrLogger;

impl Log for StderrLogger {
    fn enabled(&self, metadata: &Metadata) -> bool {
        metadata.level() <= log::max_level()
    }

    fn log(&self, record: &Record) {
        if self.enabled(record.metadata()) {
            // Unlike `eprintln!`, this does not panic if stderr is closed.
            let _ = writeln!(
                io::stderr().lock(),
                "{}: {}",
                record.level().as_str().to_lowercase(),
                record.args()
            );
        }
    }

    fn flush(&self) {}
}

/// Installs the logger.
///
/// The level is "info", raised by each `-v`, or taken from `HANS_LOG` if `-v`
/// is not given.
///
/// # Panics
///
/// Panics if called more than once.
pub fn init(verbosity: u8) {
    let mut invalid_env_value = None;

    let level = match verbosity {
        0 => match env::var_os(LOG_ENV) {
            Some(value) => {
                let value = value.to_string_lossy();
                value.parse().unwrap_or_else(|_| {
                    invalid_env_value = Some(value.into_owned());
                    LevelFilter::Info
                })
            }
            None => LevelFilter::Info,
        },
        1 => LevelFilter::Debug,
        _ => LevelFilter::Trace,
    };

    log::set_logger(&StderrLogger).expect("logger should be initialized only once");
    log::set_max_level(level);

    if let Some(value) = invalid_env_value {
        log::warn!("ignoring invalid {LOG_ENV} value \"{value}\"");
    }
}
