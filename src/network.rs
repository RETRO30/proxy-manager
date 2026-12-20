use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::Arc,
    time::{Duration, Instant},
};

use anyhow::{Context, Result, bail};
use tokio::{
    io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, copy_bidirectional},
    net::{TcpListener, TcpStream, UdpSocket},
    sync::mpsc,
    task::JoinSet,
    time::timeout,
};

use crate::{
    engine::{self, Datagram},
    hostname,
    routing::{Inbound, Route, Router, Source, needs_host},
    socks::{self, Request, Target},
};

const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const UDP_IDLE: Duration = Duration::from_secs(90);

pub async fn serve(listener: TcpListener, router: Arc<Router>) -> Result<()> {
    loop {
        let (stream, peer) = listener.accept().await?;
        let router = router.clone();
        let source = Source {
            local: peer,
            remote: stream.local_addr()?,
            inbound: Inbound::Socks5,
        };
        spawn_tcp(router.clone(), async move {
            let mut stream = stream;
            let request = timeout(CONNECT_TIMEOUT, socks::accept(&mut stream))
                .await
                .context("SOCKS5 handshake timed out")?
                .with_context(|| format!("SOCKS5 handshake failed for {peer}"))?;
            match request {
                Request::Connect(target) => {
                    let route = router.route(source, &target, "TCP").await;
                    let result = open_tcp(&router, route, &target).await;
                    let (id, remote) = match result {
                        Ok(stream) => stream,
                        Err(err) => {
                            let _ = socks::reply(&mut stream, 1, source.remote).await;
                            return Err(err);
                        }
                    };
                    socks::reply(&mut stream, 0, remote.local_addr()?).await?;
                    transfer(&router, id, stream, remote, Vec::new()).await
                }
                Request::Associate(client) => relay_udp(stream, source, client, router).await,
            }
        });
    }
}

fn spawn_tcp(router: Arc<Router>, task: impl Future<Output = Result<()>> + Send + 'static) {
    let Ok(permit) = router.tcp_limit.clone().try_acquire_owned() else {
        router.log("TCP connection limit reached".into());
        return;
    };
    tokio::spawn(async move {
        let _permit = permit;
        if let Err(e) = task.await {
            router.log(format!("TCP · {e:#}"));
        }
    });
}

async fn open_tcp(router: &Router, route: Route<'_>, target: &Target) -> Result<(u64, TcpStream)> {
    let started = Instant::now();
    let id = route.id;
    let remote = timeout(
        CONNECT_TIMEOUT,
        engine::connect(target, route.proxy, router.config.tun),
    )
    .await
    .with_context(|| format!("#{id} connect timed out"))?
    .with_context(|| format!("#{id} connect failed"))?;
    router.log(format!(
        "#{id} connected in {} ms",
        started.elapsed().as_millis()
    ));
    Ok((id, remote))
}

async fn transfer(
    router: &Router,
    id: u64,
    mut stream: impl AsyncRead + AsyncWrite + Unpin,
    mut remote: TcpStream,
    prefix: Vec<u8>,
) -> Result<()> {
    let initial = prefix.len() as u64;
    remote
        .write_all(&prefix)
        .await
        .with_context(|| format!("#{id} initial write failed"))?;
    drop(prefix);
    let (sent, received) = copy_bidirectional(&mut stream, &mut remote)
        .await
        .with_context(|| format!("#{id} transfer failed"))?;
    let sent = sent + initial;
    router.log(format!(
        "#{id} closed · sent={sent} received={received} bytes"
    ));
    Ok(())
}

pub fn tun_tcp(router: Arc<Router>, mut stream: netstack_smoltcp::TcpStream, src: Source) {
    spawn_tcp(router.clone(), async move {
        let target = Target::Ip(src.remote);
        let exe = router.lookup(src).await;
        let prefix = if needs_host(&router.config, &target, exe.as_deref()) {
            hostname::read(&mut stream)
                .await
                .with_context(|| format!("Initial read failed for {}", src.remote))?
        } else {
            hostname::Prefix::default()
        };
        let route = router.decide(src, &target, "TCP", exe.as_deref(), prefix.host.as_deref());
        let (id, remote) = open_tcp(&router, route, &target).await?;
        transfer(&router, id, stream, remote, prefix.bytes).await
    });
}

type Packet = (SocketAddr, Target, Vec<u8>);

// Each client and target pair keeps its port and UDP association until timeout.
// Dropping the control connection cancels all its sessions through JoinSet.
pub struct Sessions {
    router: Arc<Router>,
    flows: HashMap<(SocketAddr, Target), mpsc::Sender<Vec<u8>>>,
    tasks: JoinSet<()>,
    output: mpsc::Sender<Packet>,
    pub replies: mpsc::Receiver<Packet>,
}

impl Sessions {
    pub fn new(router: Arc<Router>) -> Self {
        let (output, replies) = mpsc::channel(128);
        Self {
            router,
            flows: HashMap::new(),
            tasks: JoinSet::new(),
            output,
            replies,
        }
    }

    pub fn send(&mut self, src: Source, target: Target, data: Vec<u8>) {
        let key = (src.local, target.clone());
        if let Some(sender) = self.flows.get(&key)
            && !sender.is_closed()
        {
            if sender.try_send(data).is_err() {
                self.router.log(format!(
                    "UDP {target} · input queue unavailable, packet dropped"
                ));
            }
            return;
        }
        while self.tasks.try_join_next().is_some() {}
        self.flows.retain(|_, sender| !sender.is_closed());
        let Ok(permit) = self.router.udp_limit.clone().try_acquire_owned() else {
            self.router.log("UDP session limit reached".into());
            return;
        };
        let (sender, input) = mpsc::channel(16);
        let _ = sender.try_send(data);
        self.flows.insert(key, sender);
        let (router, output) = (self.router.clone(), self.output.clone());
        self.tasks.spawn(async move {
            let _permit = permit;
            let route = router.route(src, &target, "UDP").await;
            let id = route.id;
            let result = async {
                let udp = timeout(
                    CONNECT_TIMEOUT,
                    Datagram::open(&target, route.proxy, router.config.tun),
                )
                .await
                .context("UDP setup timed out")?
                .context("UDP setup failed")?;
                udp_flow(&router, id, udp, src.local, target, input, output).await
            }
            .await;
            if let Err(e) = result {
                router.log(format!("#{id} UDP · {e:#}"));
            }
        });
    }
}

async fn udp_flow(
    router: &Router,
    id: u64,
    udp: Datagram,
    local: SocketAddr,
    target: Target,
    mut input: mpsc::Receiver<Vec<u8>>,
    output: mpsc::Sender<Packet>,
) -> Result<()> {
    let started = Instant::now();
    let mut first_reply = true;
    let mut buffer = vec![0; 65535];
    loop {
        tokio::select! {
            data = input.recv() => match data {
                Some(data) => udp.send(&data).await?,
                None => return Ok(()),
            },
            result = udp.recv(&mut buffer) => {
                let size = result?;
                if first_reply {
                    router.log(format!("#{id} first UDP reply in {} ms", started.elapsed().as_millis()));
                    first_reply = false;
                }
                if output.try_send((local, target.clone(), buffer[..size].to_vec())).is_err() {
                    router.log(format!("#{id} UDP reply queue unavailable, packet dropped"));
                }
            }
            _ = tokio::time::sleep(UDP_IDLE) => {
                if first_reply {
                    router.log(format!("#{id} UDP expired without a reply"));
                }
                return Ok(());
            }
        }
    }
}

async fn relay_udp(
    mut control: TcpStream,
    src: Source,
    client: Target,
    router: Arc<Router>,
) -> Result<()> {
    let port = match client {
        Target::Ip(addr) if addr.ip().is_unspecified() || addr.ip() == src.local.ip() => {
            addr.port()
        }
        _ => {
            socks::reply(&mut control, 2, src.remote).await?;
            bail!("UDP client address differs from the TCP peer");
        }
    };
    let relay = UdpSocket::bind(SocketAddr::new(src.remote.ip(), 0)).await?;
    socks::reply(&mut control, 0, relay.local_addr()?).await?;
    let mut peer = (port != 0).then_some(SocketAddr::new(src.local.ip(), port));
    let mut sessions = Sessions::new(router);
    let mut buf = vec![0; 65535];
    loop {
        tokio::select! {
            _ = control.read_u8() => return Ok(()),
            packet = relay.recv_from(&mut buf) => {
                let (size, from) = packet?;
                if from.ip() != src.local.ip() || peer.is_some_and(|p| p != from) {
                    continue;
                }
                if let Ok((target, payload)) = socks::decode_udp(&buf[..size]) {
                    peer = Some(from);
                    sessions.send(src, target, payload.to_vec());
                }
            }
            Some((_, target, data)) = sessions.replies.recv() => {
                if let Some(client) = peer {
                    relay.send_to(&socks::encode_udp(&target, &data)?, client).await?;
                }
            }
        }
    }
}
