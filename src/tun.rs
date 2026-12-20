use anyhow::{Context, Result, bail};
use futures::{SinkExt, StreamExt};
use netstack_smoltcp::StackBuilder;
use std::{
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
use tun_rs::{AsyncDevice, DeviceBuilder};

use crate::{
    network::{Sessions, tun_tcp},
    routing::{Inbound, Router, Source},
    socks::Target,
};

const MTU: u16 = 1500;

// Device counters help distinguish missing capture from an unresponsive outbound.
struct Traffic<'a> {
    router: &'a Router,
    from_host: AtomicU64,
    to_host: AtomicU64,
}

impl Traffic<'_> {
    fn report(&self) {
        self.router.log(format!(
            "TUN packets · from_host={} to_host={}",
            self.from_host.load(Ordering::Relaxed),
            self.to_host.load(Ordering::Relaxed),
        ));
    }
}

impl Drop for Traffic<'_> {
    fn drop(&mut self) {
        self.report();
    }
}

pub fn create(ipv6: bool) -> Result<AsyncDevice> {
    let mut device = DeviceBuilder::new().ipv4("198.18.0.1", 32, None);
    if ipv6 {
        device = device.ipv6("fd50:4d::1", 128);
    }
    device
        .mtu(MTU)
        .build_async()
        .context("Cannot create TUN. Check /dev/net/tun and CAP_NET_ADMIN")
}

pub async fn serve(device: Arc<AsyncDevice>, router: Arc<Router>) -> Result<()> {
    let (stack, runner, udp, tcp) = StackBuilder::default()
        .enable_tcp(true)
        .enable_udp(true)
        .mtu(MTU.into())
        .build()?;
    let (Some(runner), Some(udp), Some(mut tcp)) = (runner, udp, tcp) else {
        bail!("Could not initialize the TCP/UDP stack");
    };
    let (mut sink, mut packets) = stack.split();
    let (mut reader, mut writer) = udp.split();
    let mut sessions = Sessions::new(router.clone());
    let traffic = Traffic {
        router: &router,
        from_host: AtomicU64::new(0),
        to_host: AtomicU64::new(0),
    };
    let report = async {
        loop {
            tokio::time::sleep(Duration::from_secs(10)).await;
            traffic.report();
        }
    };
    let upload = async {
        let mut buf = vec![0; 65535];
        loop {
            let size = device.recv(&mut buf).await.context("TUN read failed")?;
            traffic.from_host.fetch_add(1, Ordering::Relaxed);
            sink.send(buf[..size].to_vec()).await?;
        }
    };
    let download = async {
        while let Some(packet) = packets.next().await {
            device.send(&packet?).await.context("TUN write failed")?;
            traffic.to_host.fetch_add(1, Ordering::Relaxed);
        }
        bail!("TUN packet stream stopped")
    };
    let connections = async {
        while let Some((stream, local, remote)) = tcp.next().await {
            tun_tcp(
                router.clone(),
                stream,
                Source {
                    local,
                    remote,
                    inbound: Inbound::TunTcp,
                },
            );
        }
        bail!("TCP listener stopped")
    };
    let datagrams = async {
        loop {
            tokio::select! {
                packet = reader.next() => {
                    let (data, local, remote) = packet.context("UDP listener stopped")?;
                    sessions.send(Source { local, remote, inbound: Inbound::TunUdp }, Target::Ip(remote), data);
                }
                Some((local, Target::Ip(remote), data)) = sessions.replies.recv() => {
                    writer.send((data, remote, local)).await?;
                }
            }
        }
    };
    tokio::select! {
        result = report => result,
        result = runner => { result?; bail!("Network stack stopped") },
        result = upload => result,
        result = download => result,
        result = connections => result,
        result = datagrams => result,
    }
}
