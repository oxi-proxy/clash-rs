use crate::def::LogLevel;
#[cfg(feature = "telemetry")]
use opentelemetry::trace::TracerProvider;
#[cfg(feature = "telemetry")]
use opentelemetry_otlp::{Protocol, WithExportConfig};
#[cfg(feature = "telemetry")]
use opentelemetry_semantic_conventions::{
    SCHEMA_URL,
    attribute::{DEPLOYMENT_ENVIRONMENT_NAME, SERVICE_VERSION},
};
use serde::Serialize;
use std::{
    io::{IsTerminal, Write},
    sync::{Arc, Mutex, OnceLock, PoisonError},
    time::Duration,
};
use tokio::sync::broadcast::Sender;
use tracing::{
    Level, dispatcher, event_enabled, level_filters::LevelFilter,
    subscriber::NoSubscriber,
};
use tracing_appender::non_blocking::{NonBlocking, NonBlockingBuilder, WorkerGuard};
use tracing_log::{AsLog, LogTracer};
#[cfg(feature = "telemetry")]
use tracing_opentelemetry::OpenTelemetryLayer;
#[cfg(target_os = "ios")]
use tracing_oslog::OsLogger;
use tracing_subscriber::{
    EnvFilter, Layer, Registry,
    filter::{FilterExt, filter_fn},
    fmt::time::LocalTime,
    layer::{Context, Filter},
    prelude::*,
    reload,
};

impl From<LogLevel> for LevelFilter {
    fn from(level: LogLevel) -> Self {
        match level {
            LogLevel::Error => LevelFilter::ERROR,
            LogLevel::Warning => LevelFilter::WARN,
            LogLevel::Info => LevelFilter::INFO,
            LogLevel::Debug => LevelFilter::DEBUG,
            LogLevel::Trace => LevelFilter::TRACE,
            LogLevel::Silent => LevelFilter::OFF,
        }
    }
}

#[derive(Clone, Serialize)]
pub struct LogEvent {
    #[serde(rename = "type")]
    pub level: LogLevel,
    #[serde(rename = "payload")]
    pub msg: String,
}

pub struct EventCollector(Vec<Sender<LogEvent>>);

impl EventCollector {
    pub fn new(receivers: Vec<Sender<LogEvent>>) -> Self {
        Self(receivers)
    }
}

impl<S> Layer<S> for EventCollector
where
    S: tracing::Subscriber,
{
    fn on_event(
        &self,
        event: &tracing::Event<'_>,
        _ctx: tracing_subscriber::layer::Context<'_, S>,
    ) {
        let mut strs = vec![];
        event.record(&mut EventVisitor(&mut strs));

        let event = LogEvent {
            level: match *event.metadata().level() {
                tracing::Level::ERROR => LogLevel::Error,
                tracing::Level::WARN => LogLevel::Warning,
                tracing::Level::INFO => LogLevel::Info,
                tracing::Level::DEBUG => LogLevel::Debug,
                tracing::Level::TRACE => LogLevel::Trace,
            },
            msg: strs.join(" "),
        };
        for tx in &self.0 {
            _ = tx.send(event.clone());
        }
    }
}

type LogFilter = Box<dyn Layer<Registry> + Send + Sync>;

struct LoggingGuard {
    filter: reload::Handle<LogFilter, Registry>,
    /// Whether our `LogTracer` is the `log` logger, so `log`'s level is ours.
    owns_log: bool,
    runtime_base: EnvFilter,
    /// The threads that write to stdout and the log file.
    writers: Mutex<Vec<WorkerGuard>>,
    #[cfg(feature = "telemetry")]
    _tracing_chrome: Option<std::sync::Mutex<tracing_chrome::FlushGuard>>,
    #[cfg(feature = "telemetry")]
    _tracer_provider: Option<opentelemetry_sdk::trace::SdkTracerProvider>,
}

#[derive(Debug, thiserror::Error)]
pub enum LoggingError {
    #[error("log filter is managed by the host")]
    HostManaged,
    #[error("log filter unavailable: {0}")]
    Unavailable(#[source] Arc<LoggingError>),
    #[error("a tracing subscriber is already installed")]
    SubscriberInstalled,
    #[error("setup logging error: {0}")]
    SetGlobal(#[from] tracing::subscriber::SetGlobalDefaultError),
    #[error(transparent)]
    Filter(#[from] tracing_subscriber::filter::ParseError),
    #[error(transparent)]
    Reload(#[from] tracing_subscriber::reload::Error),
    #[error(transparent)]
    Io(#[from] std::io::Error),
}

static LOGGING: OnceLock<Result<LoggingGuard, Arc<LoggingError>>> = OnceLock::new();

/// Embedders using `start` can install their own subscriber.
pub(crate) fn manages_log_level() -> bool {
    LOGGING.get().is_some_and(Result::is_ok)
}

pub(crate) fn set_log_level(level: LogLevel) -> Result<(), LoggingError> {
    let guard = LOGGING
        .get()
        .ok_or(LoggingError::HostManaged)?
        .as_ref()
        .map_err(|e| LoggingError::Unavailable(e.clone()))?;
    static RELOAD: Mutex<()> = Mutex::new(());
    let _reload = RELOAD.lock().unwrap_or_else(PoisonError::into_inner);
    // `reload` also sets `log`'s level, which a host logger owns.
    let host_level = (!guard.owns_log).then(tracing_log::log::max_level);
    guard
        .filter
        .reload(runtime_log_filter(&guard.runtime_base, level)?)?;
    match host_level {
        Some(level) => tracing_log::log::set_max_level(level),
        None => guard.sync_log_max_level(),
    }
    Ok(())
}

impl LoggingGuard {
    /// `LogTracer` leaves `log` at TRACE, so every `log::trace!` would run the
    /// filter chain. The global filter's hint is used because per-layer
    /// filters (iOS, telemetry) hide it from `LevelFilter::current()`.
    fn sync_log_max_level(&self) {
        if !self.owns_log {
            return;
        }
        let hint = self
            .filter
            .with_current(|filter| filter.max_level_hint())
            .ok()
            .flatten()
            .unwrap_or(LevelFilter::TRACE);
        tracing_log::log::set_max_level(hint.min(LevelFilter::current()).as_log());
    }
}

/// Report the core target's threshold, including any startup RUST_LOG override.
pub(crate) fn effective_log_level() -> LogLevel {
    if event_enabled!(target: "clash_lib", Level::TRACE) {
        LogLevel::Trace
    } else if event_enabled!(target: "clash_lib", Level::DEBUG) {
        LogLevel::Debug
    } else if event_enabled!(target: "clash_lib", Level::INFO) {
        LogLevel::Info
    } else if event_enabled!(target: "clash_lib", Level::WARN) {
        LogLevel::Warning
    } else if event_enabled!(target: "clash_lib", Level::ERROR) {
        LogLevel::Error
    } else {
        LogLevel::Silent
    }
}

/// Installs the subscriber once per process. Later calls, e.g. when a host
/// restarts the core, only apply `level`.
pub fn setup_logging(
    level: LogLevel,
    collector: EventCollector,
    cwd: &str,
    log_file: Option<String>,
) {
    if manages_log_level() {
        if let Err(e) = set_log_level(level) {
            eprintln!("Failed to set log level: {e}");
        }
        return;
    }
    LOGGING.get_or_init(|| {
        let owns_log = LogTracer::init()
            .inspect_err(|e| {
                eprintln!(
                    "Failed to init tracing-log: {e}, another env_logger might \
                     have been initialized"
                );
            })
            .is_ok();
        setup_logging_inner(level, collector, cwd, log_file, owns_log)
            .inspect_err(|e| eprintln!("Failed to setup logging: {e}"))
            .map_err(Arc::new)
    });
}

/// Writes what is still queued and ends logging. Call it before the process
/// exits. Waits for another call that is not done.
pub fn finish_logging() {
    let Some(Ok(guard)) = LOGGING.get() else {
        return;
    };
    let mut active = guard.writers.lock().unwrap_or_else(PoisonError::into_inner);
    let writers = std::mem::take(&mut *active);
    let (done, finished) = std::sync::mpsc::channel::<()>();
    // A reader of stdout that has stopped must not keep the process alive.
    std::thread::spawn(move || {
        drop(writers);
        drop(done);
    });
    let _ = finished.recv_timeout(Duration::from_secs(2));
}

/// Writes lines on a thread of its own and drops those over `lines`, so that a
/// slow or stopped reader cannot hold up the threads that log.
fn non_blocking(
    writer: impl Write + Send + 'static,
    lines: usize,
    thread: &str,
) -> (NonBlocking, WorkerGuard) {
    NonBlockingBuilder::default()
        .buffered_lines_limit(lines)
        .lossy(true)
        .thread_name(thread)
        .finish(writer)
}

fn setup_logging_inner(
    level: LogLevel,
    collector: EventCollector,
    cwd: &str,
    log_file: Option<String>,
    owns_log: bool,
) -> Result<LoggingGuard, LoggingError> {
    // Checked first: dropping a rejected telemetry subscriber can deadlock.
    if !dispatcher::get_default(|current| current.is::<NoSubscriber>()) {
        return Err(LoggingError::SubscriberInstalled);
    }

    let default_log_level = format!("warn,clash={level}");
    let (filter, runtime_base) = match std::env::var(EnvFilter::DEFAULT_ENV) {
        Ok(directives) => parse_log_filters(&directives)
            .inspect(|(filter, _)| eprintln!("using env log level: {filter}"))
            .or_else(|_| {
                eprintln!(
                    "Failed to parse log level from environment: {directives}"
                );
                eprintln!("Using default log level: {default_log_level}");
                parse_log_filters(&default_log_level)
            }),
        Err(_) => parse_log_filters(&default_log_level),
    }?;

    let (appender, guard) = if let Some(log_file) = log_file {
        let path_buf = std::path::PathBuf::from(&log_file);
        let log_path = if path_buf.is_absolute() {
            log_file
        } else {
            format!("{cwd}/{log_file}")
        };
        let writer = std::fs::File::options()
            .create(true)
            .append(true)
            .open(log_path)?;
        let (writer, guard) = non_blocking(writer, 16_000, "clash-logger-appender");
        (Some(writer), Some(guard))
    } else {
        (None, None)
    };

    #[cfg(feature = "telemetry")]
    let (tracing_chrome, tracing_chrome_g) = if cfg!(feature = "telemetry") {
        let builder = tracing_chrome::ChromeLayerBuilder::new();
        let (layer, guard) = builder.build();
        (Some(layer), Some(guard))
    } else {
        (None, None)
    };

    #[cfg(feature = "telemetry")]
    let exporter = opentelemetry_otlp::SpanExporter::builder()
        .with_http()
        .with_protocol(Protocol::HttpBinary)
        .build()
        .inspect_err(|e| eprintln!("Disabling OTLP trace export: {e}"))
        .ok();

    #[cfg(feature = "telemetry")]
    let provider_builder = opentelemetry_sdk::trace::SdkTracerProvider::builder()
        // Customize sampling strategy
        .with_sampler(opentelemetry_sdk::trace::Sampler::ParentBased(Box::new(
            opentelemetry_sdk::trace::Sampler::TraceIdRatioBased(
                if cfg!(debug_assertions) {
                    1.0 // 100% sampling in development
                } else {
                    0.1 // 10% sampling in production
                },
            ),
        )))
        .with_id_generator(opentelemetry_sdk::trace::RandomIdGenerator::default())
        .with_resource(
            opentelemetry_sdk::Resource::builder()
                .with_service_name(env!("CARGO_PKG_NAME"))
                .with_schema_url(
                    [
                        opentelemetry::KeyValue::new(
                            SERVICE_VERSION,
                            env!("CARGO_PKG_VERSION"),
                        ),
                        opentelemetry::KeyValue::new(
                            DEPLOYMENT_ENVIRONMENT_NAME,
                            if cfg!(debug_assertions) {
                                "development"
                            } else {
                                "production"
                            },
                        ),
                    ],
                    SCHEMA_URL,
                )
                .build(),
        );
    #[cfg(feature = "telemetry")]
    let tracer_provider = exporter
        .map(|exporter| provider_builder.with_batch_exporter(exporter).build());
    #[cfg(feature = "telemetry")]
    let tracer = tracer_provider
        .as_ref()
        .map(|provider| provider.tracer("tracing-otel-subscriber"));

    let (filter, filter_handle) = reload::Layer::new(global_filter(filter));
    let subscriber = tracing_subscriber::registry().with(filter);
    #[cfg(all(feature = "telemetry", tokio_unstable))]
    let subscriber = subscriber.with(console_subscriber::spawn());
    // Telemetry builds enable `tokio=trace,runtime=trace` globally for the
    // console, and iOS also logs to OsLogger, which keeps every event; there
    // the output layers need their own filter to drop those events. Other
    // builds exclude them in the global filter instead (see
    // `global_filter`): a per-layer filter beside the global one stops
    // tracing from caching "never" for disabled callsites, which makes every
    // disabled per-packet span and tokio instrumentation event re-run the
    // whole filter chain.
    #[cfg(any(feature = "telemetry", target_os = "ios"))]
    let exclude = filter_fn(wants_output);

    let timer = LocalTime::new(time::macros::format_description!(
        "[year repr:last_two]-[month]-[day] [hour]:[minute]:[second]:[subsecond]"
    ));

    let log_to_file_layer = appender.map(|x| {
        tracing_subscriber::fmt::Layer::new()
            .with_timer(timer.clone())
            .with_ansi(false)
            .compact()
            .with_file(true)
            .with_line_number(true)
            .with_level(true)
            .with_writer(x)
    });
    let (stdout, stdout_guard) =
        non_blocking(std::io::stdout(), 4096, "clash-logger-stdout");
    let log_stdout_layer = tracing_subscriber::fmt::Layer::new()
        .with_timer(timer)
        .with_ansi(std::io::stdout().is_terminal())
        .compact()
        .with_target(cfg!(debug_assertions))
        .with_file(true)
        .with_line_number(true)
        .with_level(true)
        .with_thread_ids(cfg!(debug_assertions))
        .with_writer(stdout);

    let subscriber = {
        #[cfg(feature = "telemetry")]
        {
            subscriber
                .with(tracing_chrome)
                .with(tracer.map(OpenTelemetryLayer::new))
                .with(collector.with_filter(exclude.clone()))
                .with(log_to_file_layer.map(|l| l.with_filter(exclude.clone())))
                .with(log_stdout_layer.with_filter(exclude))
        }
        #[cfg(all(not(feature = "telemetry"), target_os = "ios"))]
        {
            subscriber
                .with(collector.with_filter(exclude.clone()))
                .with(log_to_file_layer.map(|l| l.with_filter(exclude.clone())))
                .with(log_stdout_layer.with_filter(exclude))
        }
        #[cfg(not(any(feature = "telemetry", target_os = "ios")))]
        {
            subscriber
                .with(collector)
                .with(log_to_file_layer)
                .with(log_stdout_layer)
        }
    };

    #[cfg(target_os = "ios")]
    let subscriber =
        subscriber.with(Some(OsLogger::new("com.watfaq.clash", "default")));

    tracing::subscriber::set_global_default(subscriber)?;

    let guard = LoggingGuard {
        filter: filter_handle,
        owns_log,
        runtime_base,
        writers: Mutex::new(guard.into_iter().chain([stdout_guard]).collect()),
        #[cfg(feature = "telemetry")]
        _tracing_chrome: tracing_chrome_g.map(std::sync::Mutex::new),
        #[cfg(feature = "telemetry")]
        _tracer_provider: tracer_provider,
    };
    guard.sync_log_max_level();
    Ok(guard)
}

fn is_core_target(target: &str) -> bool {
    target == "clash_lib" || target.starts_with("clash_lib::")
}

fn runtime_log_filter(
    base: &EnvFilter,
    level: LogLevel,
) -> Result<LogFilter, LoggingError> {
    let filter = base
        .clone()
        .add_directive(format!("clash={level}").parse()?)
        .add_directive(format!("clash_lib={level}").parse()?);
    let threshold = LevelFilter::from(level);
    // A matching span can enable events above EnvFilter's target directive.
    // Keep the span itself available for dependency events in the same scope.
    let core_events = filter_fn(move |meta| {
        !meta.is_event()
            || !is_core_target(meta.target())
            || *meta.level() <= threshold
    })
    .with_max_level_hint(LevelFilter::TRACE);
    Ok(global_filter(filter.and(core_events)))
}

/// Drops targets that mention `tokio` or `runtime` (Tokio's own
/// instrumentation, and core targets such as `clash_lib::app::dns::runtime`),
/// except warnings and errors from Tailscale's `ts_runtime` crate.
fn wants_output(meta: &tracing::Metadata<'_>) -> bool {
    let target = meta.target();
    let tailscale_warning = *meta.level() <= Level::WARN
        && (target == "ts_runtime" || target.starts_with("ts_runtime::"));
    !target.contains("tokio") && (!target.contains("runtime") || tailscale_warning)
}

/// Install `filter` as the global filter. Without telemetry (and outside
/// iOS, where OsLogger keeps every event), events rejected by `wants_output`
/// are dropped here rather than by per-layer filters on each output.
fn global_filter<F>(filter: F) -> LogFilter
where
    F: Filter<Registry> + Send + Sync + 'static,
{
    #[cfg(not(any(feature = "telemetry", target_os = "ios")))]
    let filter = filter.and(
        filter_fn(wants_output)
            // Without a hint, `and` drops the EnvFilter's max level.
            .with_max_level_hint(LevelFilter::TRACE),
    );
    GlobalFilter(filter).boxed()
}

/// Runs a [`Filter`] as a global filter layer.
///
/// Combining filters with [`Layer::and_then`] over a `Registry` turns a
/// "never" from the inner filter into "sometimes" whenever the outer one
/// says "always", so disabled callsites (e.g. quinn's per-packet spans) are
/// re-evaluated on every hit. [`FilterExt::and`] keeps "never" from either
/// side, and this adapter hands that interest to tracing unchanged, so the
/// decision is cached.
struct GlobalFilter<F>(F);

impl<F> Layer<Registry> for GlobalFilter<F>
where
    F: Filter<Registry> + 'static,
{
    fn register_callsite(
        &self,
        meta: &'static tracing::Metadata<'static>,
    ) -> tracing::subscriber::Interest {
        self.0.callsite_enabled(meta)
    }

    fn enabled(
        &self,
        meta: &tracing::Metadata<'_>,
        cx: Context<'_, Registry>,
    ) -> bool {
        self.0.enabled(meta, &cx)
    }

    fn event_enabled(
        &self,
        event: &tracing::Event<'_>,
        cx: Context<'_, Registry>,
    ) -> bool {
        self.0.event_enabled(event, &cx)
    }

    fn max_level_hint(&self) -> Option<LevelFilter> {
        self.0.max_level_hint()
    }

    fn on_new_span(
        &self,
        attrs: &tracing::span::Attributes<'_>,
        id: &tracing::span::Id,
        cx: Context<'_, Registry>,
    ) {
        self.0.on_new_span(attrs, id, cx)
    }

    fn on_record(
        &self,
        id: &tracing::span::Id,
        values: &tracing::span::Record<'_>,
        cx: Context<'_, Registry>,
    ) {
        self.0.on_record(id, values, cx)
    }

    fn on_enter(&self, id: &tracing::span::Id, cx: Context<'_, Registry>) {
        self.0.on_enter(id, cx)
    }

    fn on_exit(&self, id: &tracing::span::Id, cx: Context<'_, Registry>) {
        self.0.on_exit(id, cx)
    }

    fn on_close(&self, id: tracing::span::Id, cx: Context<'_, Registry>) {
        self.0.on_close(id, cx)
    }
}

fn parse_log_filters(
    directives: &str,
) -> Result<(EnvFilter, EnvFilter), LoggingError> {
    // The Tokio console needs both directives at startup and after a reload.
    #[cfg(all(feature = "telemetry", tokio_unstable))]
    let directives = format!("{directives},tokio=trace,runtime=trace");

    // EnvFilter uses comma-separated directives. A target can be followed by
    // a span selector ('['), a level ('='), or the end of the directive.
    let retained = directives
        .split(',')
        .filter(|directive| {
            let target = directive
                .split_once(['[', '='])
                .map_or(*directive, |(target, _)| target);
            // `runtime_log_filter` sets `clash` too, and EnvFilter can't
            // lower a max level it once had.
            !is_core_target(target) && target != "clash"
        })
        .collect::<Vec<_>>()
        .join(",");
    Ok((
        EnvFilter::try_new(directives)?,
        EnvFilter::try_new(retained)?,
    ))
}

struct EventVisitor<'a>(&'a mut Vec<String>);

impl EventVisitor<'_> {
    fn push_display(
        &mut self,
        field: &tracing::field::Field,
        value: impl std::fmt::Display,
    ) {
        if field.name() != "message" {
            self.0.push(format!("{}={}", field.name(), value));
        }
    }

    fn push_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
    ) {
        if field.name() == "message" {
            self.0.push(format!("{value:?}"));
        } else {
            self.0.push(format!("{}={value:?}", field.name()));
        }
    }
}

impl tracing::field::Visit for EventVisitor<'_> {
    fn record_f64(&mut self, field: &tracing::field::Field, value: f64) {
        self.push_display(field, value);
    }

    fn record_i64(&mut self, field: &tracing::field::Field, value: i64) {
        self.push_display(field, value);
    }

    fn record_u64(&mut self, field: &tracing::field::Field, value: u64) {
        self.push_display(field, value);
    }

    fn record_i128(&mut self, field: &tracing::field::Field, value: i128) {
        self.push_display(field, value);
    }

    fn record_u128(&mut self, field: &tracing::field::Field, value: u128) {
        self.push_display(field, value);
    }

    fn record_bool(&mut self, field: &tracing::field::Field, value: bool) {
        self.push_display(field, value);
    }

    fn record_str(&mut self, field: &tracing::field::Field, value: &str) {
        self.push_display(field, value);
    }

    fn record_error(
        &mut self,
        field: &tracing::field::Field,
        value: &(dyn std::error::Error + 'static),
    ) {
        self.push_display(field, value);
    }

    fn record_debug(
        &mut self,
        field: &tracing::field::Field,
        value: &dyn std::fmt::Debug,
    ) {
        self.push_debug(field, value);
    }
}

#[cfg(test)]
mod tests {
    use super::{EventCollector, LogLevel, parse_log_filters, runtime_log_filter};
    use tokio::sync::broadcast;
    use tracing_subscriber::{layer::SubscriberExt, registry};

    #[test]
    fn runtime_filter_keeps_unrelated_startup_directives() {
        let retained =
            "warn,hyper[request{active=true}]=trace,clash_lib_extra=debug";
        let directives = format!(
            "{retained},clash_lib,clash_lib[connect]=debug,\
             clash_lib::app::dispatcher=trace"
        );
        let (startup, runtime_base) = parse_log_filters(&directives).unwrap();
        let (expected, _) = parse_log_filters(retained).unwrap();
        assert_ne!(startup.to_string(), expected.to_string());
        assert_eq!(runtime_base.to_string(), expected.to_string());
        let filter = runtime_log_filter(&runtime_base, LogLevel::Info).unwrap();
        tracing::subscriber::with_default(registry().with(filter), || {
            use tracing::{Level, event_enabled};
            assert!(!event_enabled!(target: "clash_lib_extra", Level::TRACE));
            let _span =
                tracing::debug_span!(target: "hyper", "request", active = true)
                    .entered();
            assert!(event_enabled!(target: "clash_lib_extra", Level::TRACE));
            assert!(!event_enabled!(target: "clash_lib::app", Level::DEBUG));
        });
    }

    #[cfg(not(any(feature = "telemetry", target_os = "ios")))]
    #[test]
    fn runtime_filter_reports_its_max_level() -> anyhow::Result<()> {
        use tracing_subscriber::{Layer, filter::LevelFilter};
        // Started at trace: lowering the level must lower the hint.
        let (_, runtime_base) = parse_log_filters("warn,clash=trace")?;
        let filter = runtime_log_filter(&runtime_base, LogLevel::Info)?;
        assert_eq!(
            Layer::<tracing_subscriber::Registry>::max_level_hint(&filter),
            Some(LevelFilter::INFO)
        );
        let filter = runtime_log_filter(&runtime_base, LogLevel::Debug)?;
        assert_eq!(
            Layer::<tracing_subscriber::Registry>::max_level_hint(&filter),
            Some(LevelFilter::DEBUG)
        );
        Ok(())
    }

    #[cfg(not(any(feature = "telemetry", target_os = "ios")))]
    #[test]
    fn runtime_filter_drops_tokio_and_runtime_targets() {
        let (_, runtime_base) = parse_log_filters("trace").unwrap();
        let filter = runtime_log_filter(&runtime_base, LogLevel::Debug).unwrap();
        tracing::subscriber::with_default(registry().with(filter), || {
            use tracing::{Level, event_enabled};
            assert!(!event_enabled!(target: "tokio::task", Level::WARN));
            assert!(!event_enabled!(target: "runtime::resource", Level::WARN));
            assert!(!event_enabled!(
                target: "clash_lib::app::dns::runtime",
                Level::WARN
            ));
            assert!(event_enabled!(target: "clash_lib::app::dns", Level::WARN));
            // Plugin host code, including what plugins log through it.
            assert!(event_enabled!(
                target: "clash_lib::proxy::plugin::engine",
                Level::WARN
            ));
        });
    }

    /// Runs the global filter and the per-output filter together, so it covers
    /// telemetry and iOS builds too.
    #[test]
    fn outputs_keep_only_tailscale_runtime_warnings() -> anyhow::Result<()> {
        use tracing_subscriber::{Layer, filter::filter_fn};

        let cases: [(&str, &[&str]); 4] = [
            ("trace", &["ts error", "ts warn", "ts child warn"]),
            ("warn", &["ts error", "ts warn", "ts child warn"]),
            ("error", &["ts error"]),
            ("warn,ts_runtime=off", &[]),
        ];
        for (directives, expected) in cases {
            let (_, runtime_base) = parse_log_filters(directives)?;
            let filter = runtime_log_filter(&runtime_base, LogLevel::Debug)?;
            let (tx, mut rx) = broadcast::channel(16);
            let collector = EventCollector::new(vec![tx])
                .with_filter(filter_fn(super::wants_output));
            let subscriber = registry().with(filter).with(collector);
            tracing::subscriber::with_default(subscriber, || {
                use tracing::{debug, error, info, trace, warn};
                error!(target: "ts_runtime", "ts error");
                warn!(target: "ts_runtime", "ts warn");
                warn!(target: "ts_runtime::control", "ts child warn");
                info!(target: "ts_runtime", "ts info");
                debug!(target: "ts_runtime::control", "ts child debug");
                trace!(target: "ts_runtime", "ts trace");
                error!(target: "ts_runtime_extra", "similar crate");
                error!(target: "other::ts_runtime", "nested module");
                error!(target: "runtime::resource", "tokio resource");
                error!(target: "tokio::task", "tokio task");
                error!(target: "clash_lib::app::dns::runtime", "dns runtime");
            });
            let mut messages = Vec::new();
            while let Ok(event) = rx.try_recv() {
                messages.push(event.msg);
            }
            assert_eq!(messages, expected, "directives: {directives}");
        }
        Ok(())
    }

    /// Disabled callsites must get `Interest::never`, which tracing caches,
    /// both from the startup filter and after a runtime level change.
    #[test]
    fn global_filter_caches_disabled_callsites() {
        use tracing::{
            Level, Metadata,
            callsite::{Callsite, Identifier},
            field::FieldSet,
            metadata::Kind,
            subscriber::Interest,
        };
        use tracing_subscriber::Layer;

        struct PacketSpan;
        static CALLSITE: PacketSpan = PacketSpan;
        static META: Metadata<'static> = Metadata::new(
            "packet",
            "quinn_proto::connection",
            Level::TRACE,
            None,
            None,
            None,
            FieldSet::new(&[], Identifier(&CALLSITE)),
            Kind::SPAN,
        );
        impl Callsite for PacketSpan {
            fn set_interest(&self, _: Interest) {}

            fn metadata(&self) -> &Metadata<'_> {
                &META
            }
        }

        let (startup, runtime_base) = parse_log_filters("warn,clash=info").unwrap();
        assert!(
            super::global_filter(startup)
                .register_callsite(&META)
                .is_never()
        );
        let runtime = runtime_log_filter(&runtime_base, LogLevel::Debug).unwrap();
        assert!(runtime.register_callsite(&META).is_never());
    }

    #[test]
    fn collector_keeps_message_and_fields_inline() {
        let (tx, mut rx) = broadcast::channel(1);
        let collector = EventCollector::new(vec![tx]);
        let subscriber = registry().with(collector);

        tracing::subscriber::with_default(subscriber, || {
            tracing::info!(answer = 42u64, kind = "demo", success = true, "hello");
        });

        let event = rx.try_recv().expect("expected collected log event");

        assert!(matches!(event.level, LogLevel::Info));
        assert!(event.msg.contains("hello"));
        assert!(event.msg.contains("answer=42"));
        assert!(event.msg.contains("kind=demo"));
        assert!(event.msg.contains("success=true"));
    }
}
