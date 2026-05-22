//! Bluetooth Logger library for controlling the log level in the generated code

pub enum LoggerOptions {
    LogAll,
    LogMethodNameOnly,
}

pub enum LoggerVerbosity {
    Error,
    Warn,
    Info,
    Verbose,
}

pub enum Logger {
    Enable(LoggerOptions, LoggerVerbosity),
    Disable,
}

impl Logger {
    pub fn log(logging: Logger, prefix: &str, iface_name: &str, func_name: &str, param: &str) {
        match logging {
            Self::Enable(option, verbosity) => {
                let part_before_param = format!("{}: {}: {}", prefix, iface_name, func_name);
                let output = match option {
                    LoggerOptions::LogAll => format!("{}: {}", part_before_param, param),
                    LoggerOptions::LogMethodNameOnly => part_before_param,
                };

                match verbosity {
                    LoggerVerbosity::Error => log::error!("{}", output),
                    LoggerVerbosity::Warn => log::warn!("{}", output),
                    LoggerVerbosity::Info => log::info!("{}", output),
                    LoggerVerbosity::Verbose => log::debug!("{}", output),
                }
            }
            Self::Disable => {}
        }
    }
}
