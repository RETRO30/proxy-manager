mod config;
mod engine;
mod hostname;
mod journal;
mod network;
mod process;
mod routes;
mod routing;
mod socks;
mod tun;
mod ui;

use anyhow::{Context, Result};
use clap::Parser;
use config::Config;
use crossterm::{
    event::{self, DisableMouseCapture, EnableMouseCapture},
    execute,
};
use journal::{Events, Journal};
use routes::Routes;
use routing::Router;
use signal_hook::consts::{SIGHUP, SIGINT, SIGTERM};
use std::{
    io::stdout,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use tokio::{net::TcpListener, runtime::Runtime, task::JoinHandle};
use ui::{Action, Ui};

#[derive(Parser)]
#[command(version, about = "Route TUN and local SOCKS5 traffic on Linux")]
struct Args {
    /// Path to the TOML configuration
    #[arg(short, long, default_value = "config.toml")]
    config: PathBuf,
    /// Validate the configuration and exit without starting the network or TUI
    #[arg(long)]
    check: bool,
    /// Write diagnostic events to a new private file
    #[arg(long, value_name = "PATH", conflicts_with = "check")]
    log_file: Option<PathBuf>,
}

// Each session owns a runtime so stopping it also cancels all TCP and UDP tasks.
struct Session {
    routes: Option<Routes>,
    runtime: Runtime,
    worker: JoinHandle<Result<()>>,
    _device: Option<Arc<tun_rs::AsyncDevice>>,
}

impl Session {
    fn start(config: &Config, events: Events) -> Result<Self> {
        let runtime = Runtime::new()?;
        let router = Arc::new(Router::new(config.clone(), events));
        let listener = runtime
            .block_on(TcpListener::bind(config.listen))
            .with_context(|| format!("Cannot bind the SOCKS5 listener to {}", config.listen))?;
        let _guard = runtime.enter();
        let device = config
            .tun
            .then(|| tun::create(config.tun_ipv6))
            .transpose()?
            .map(Arc::new);
        let routes = match &device {
            Some(dev) => {
                let name = dev.name()?;
                let routes = Routes::install(&name, config.tun_ipv6)?;
                router.log(format!(
                    "TUN {name} ready · IPv6={} · table={} priority={} mark={:#x}",
                    if config.tun_ipv6 {
                        "enabled"
                    } else {
                        "unreachable"
                    },
                    routes::TABLE,
                    routes::PRIORITY,
                    engine::MARK
                ));
                Some(routes)
            }
            None => None,
        };
        let tun_device = device.clone();
        let worker = runtime.spawn(async move {
            let socks = network::serve(listener, router.clone());
            match tun_device {
                Some(dev) => tokio::select! {
                    result = socks => result,
                    result = tun::serve(dev, router) => result,
                },
                None => socks.await,
            }
        });
        drop(_guard);
        Ok(Self {
            routes,
            runtime,
            worker,
            _device: device,
        })
    }

    fn stop(mut self) -> Result<()> {
        if let Some(routes) = &mut self.routes {
            routes.cleanup()?;
        }
        self.worker.abort();
        let result = self.runtime.block_on(self.worker);
        self.runtime.shutdown_timeout(Duration::from_secs(1));
        match result {
            Ok(result) => result,
            Err(e) if e.is_cancelled() => Ok(()),
            Err(e) => Err(e.into()),
        }
    }
}

fn stop(session: Session, journal: &mut Journal) -> Result<()> {
    let result = session.stop();
    journal.drain();
    match &result {
        Ok(()) => journal.record("Network stopped"),
        Err(error) => journal.record(format!("Network stopped with an error · {error:#}")),
    }
    result
}

fn run(
    terminal: &mut ratatui::DefaultTerminal,
    config: Config,
    quit: &AtomicBool,
    journal: &mut Journal,
) -> Result<()> {
    let mut ui = Ui::default();
    let address = config.listen.to_string();
    let mut session: Option<Session> = None;
    let mut redraw = true;
    while !quit.load(Ordering::Relaxed) {
        redraw |= journal.drain();
        if session
            .as_ref()
            .is_some_and(|active| active.worker.is_finished())
        {
            redraw = true;
            // Keep the failure visible and allow another attempt from the TUI.
            let _ = stop(session.take().unwrap(), journal);
        }
        if redraw {
            terminal.draw(|frame| {
                ui.draw(
                    frame,
                    session.is_some(),
                    &address,
                    &config.default,
                    if !config.tun {
                        "SOCKS5 only"
                    } else if config.tun_ipv6 {
                        "TUN IPv4/IPv6 + SOCKS5"
                    } else {
                        "TUN IPv4 + SOCKS5"
                    },
                    &journal.lines,
                )
            })?;
            redraw = false;
        }
        if event::poll(Duration::from_millis(100))? {
            redraw = true;
            match ui.handle(event::read()?) {
                Action::Quit => break,
                Action::Toggle => {
                    if let Some(active) = session.take() {
                        stop(active, journal)?;
                    } else {
                        journal.record(format!(
                            "Starting network · tun={} listen={address} default={}",
                            config.tun, config.default
                        ));
                        match Session::start(&config, journal.events()) {
                            Ok(active) => {
                                session = Some(active);
                                journal.drain();
                                journal.record(format!("SOCKS5 listening on {address}"));
                            }
                            Err(e) => journal.record(format!("Startup failed · {e:#}")),
                        }
                    }
                }
                Action::None => {}
            }
        }
    }
    if let Some(active) = session {
        stop(active, journal)?;
    }
    Ok(())
}

struct Restore;
impl Drop for Restore {
    fn drop(&mut self) {
        let _ = execute!(stdout(), DisableMouseCapture);
        let _ = ratatui::try_restore();
    }
}

fn main() -> Result<()> {
    let args = Args::parse();
    let config = Config::load(&args.config)
        .with_context(|| format!("Configuration file {}", args.config.display()))?;
    if args.check {
        println!(
            "Configuration valid · SOCKS5 {} · {} proxies · {} rules",
            config.listen,
            config.proxies.len(),
            config.rules.len()
        );
        return Ok(());
    }
    let mut journal = Journal::new(args.log_file.as_deref())?;
    journal.record(format!(
        "proxy-manager {} · {} proxies · {} rules",
        env!("CARGO_PKG_VERSION"),
        config.proxies.len(),
        config.rules.len()
    ));
    if args.log_file.is_some() {
        journal.record("File logging enabled");
    }
    let quit = Arc::new(AtomicBool::new(false));
    for signal in [SIGHUP, SIGINT, SIGTERM] {
        signal_hook::flag::register(signal, quit.clone())?;
    }
    let _restore = Restore;
    let mut terminal = ratatui::try_init()?;
    execute!(stdout(), EnableMouseCapture)?;
    let result = run(&mut terminal, config, &quit, &mut journal);
    journal.drain();
    if let Err(error) = &result {
        journal.record(format!("Exit error · {error:#}"));
    } else {
        journal.record("Exiting");
    }
    result
}
