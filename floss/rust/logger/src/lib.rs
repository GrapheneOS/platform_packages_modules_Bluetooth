//! Bluetooth Logger library for redacting sensitive info and controlling the log level in the
//! generated code

pub enum LoggerOptions {
    LogAll,
    LogMethodNameOnly,
}

pub enum Logger {
    Enable(LoggerOptions, log::Level),
    Disable,
}

impl Logger {
    pub fn log(logging: Logger, prefix: &str, param: std::fmt::Arguments) {
        match logging {
            Self::Enable(option, verbosity) => match option {
                LoggerOptions::LogAll => log::log!(verbosity, "{}: {}", prefix, param),
                LoggerOptions::LogMethodNameOnly => log::log!(verbosity, "{}", prefix),
            },
            Self::Disable => {}
        }
    }
}

/// Holds a reference to T, and implements Display with LoggerFormatter::log.
/// A typical usage is the combo with format_args!() and Logger::log() - format_args!() will only
/// call fmt to the LazyLoggerArg when the log really needs to be print, so the below pattern makes
/// sure that the String allocation is on demand.
/// ```
/// use bt_logger::{LazyLoggerArg, Logger, LoggerOptions};
///
/// let x = 35;
/// let y = vec![String::from("abc")];
/// Logger::log(
///     Logger::Enable(LoggerOptions::LogAll, log::Level::Info),
///     "TAG",
///     format_args!("|{}|, |{}|", LazyLoggerArg(&x), LazyLoggerArg(&y)),
/// );
/// ```
pub struct LazyLoggerArg<'a, T>(pub &'a T);
impl<T: LoggerFormatter> std::fmt::Display for LazyLoggerArg<'_, T> {
    fn fmt(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        write!(f, "{}", LoggerFormatter::log(self.0))
    }
}

pub trait LoggerFormatter {
    fn log(_data: &Self) -> String;
}

pub trait LoggerFormatterUseDebug: std::fmt::Debug {}
impl<T: LoggerFormatterUseDebug> LoggerFormatter for T {
    fn log(data: &Self) -> String {
        format!("{:?}", data)
    }
}
/// Handy macro to impl LoggerFormatter with std::fmt::Debug. Normally you shall prefer
/// bt_logger_attr::LogUseDebug, but sometimes we can't e.g. for the types that are generated or
/// defined in cxxbridge (where custom derive is disallowed).
/// This macro accepts multiple input and implement LoggerFormatter for each.
///
/// Example:
/// ```ignore
/// impl_logger_formatter_use_debug!(CxxType1, CxxType2, BindingsType1, BindingsType2);
/// ```
#[macro_export]
macro_rules! impl_logger_formatter_use_debug {
    ( $( $t:ty ),+ $(,)? ) => {
        $(
            impl bt_logger::LoggerFormatterUseDebug for $t {}
        )*
    };
}
macro_rules! impl_logger_formatter_use_debug_internal {
    ( $( $t:ty ),+ $(,)? ) => {
        $(
            impl LoggerFormatterUseDebug for $t {}
        )*
    };
}
// Standard types can only be implemented in this crate (where the LoggerFormatter is defined)
impl_logger_formatter_use_debug_internal!(
    bool,
    i8,
    u8,
    i16,
    u16,
    i32,
    u32,
    i64,
    u64,
    f64,
    String,
    std::fs::File,
);

impl<T: LoggerFormatter> LoggerFormatter for Vec<T> {
    fn log(data: &Self) -> String {
        format!(
            "[{}]",
            data.iter().map(|d| <T as LoggerFormatter>::log(d)).collect::<Vec<String>>().join(", ")
        )
    }
}

impl<T: LoggerFormatter, const N: usize> LoggerFormatter for [T; N] {
    fn log(data: &Self) -> String {
        format!(
            "[{}]",
            data.iter().map(|d| <T as LoggerFormatter>::log(d)).collect::<Vec<String>>().join(", ")
        )
    }
}

impl<T: LoggerFormatter> LoggerFormatter for &[T] {
    fn log(data: &Self) -> String {
        format!(
            "[{}]",
            data.iter().map(|d| <T as LoggerFormatter>::log(d)).collect::<Vec<String>>().join(", ")
        )
    }
}

impl<T: LoggerFormatter> LoggerFormatter for &mut [T] {
    fn log(data: &Self) -> String {
        format!(
            "[{}]",
            data.iter().map(|d| <T as LoggerFormatter>::log(d)).collect::<Vec<String>>().join(", ")
        )
    }
}

impl<T: LoggerFormatter> LoggerFormatter for Option<T> {
    fn log(data: &Self) -> String {
        if let Some(d) = data {
            format!("Some({})", <T as LoggerFormatter>::log(d))
        } else {
            String::from("None")
        }
    }
}

impl<K, V> LoggerFormatter for std::collections::HashMap<K, V>
where
    K: Eq + std::hash::Hash + LoggerFormatter,
    V: LoggerFormatter,
{
    fn log(data: &Self) -> String {
        format!(
            "{{{}}}",
            data.iter()
                .map(|(k, v)| format!(
                    "{}: {}",
                    <K as LoggerFormatter>::log(k),
                    <V as LoggerFormatter>::log(v),
                ))
                .collect::<Vec<String>>()
                .join(", ")
        )
    }
}
