#![cfg(any(target_os = "linux", target_os = "macos", windows))]

mod common;

use std::{net::Ipv4Addr, time::Duration};

use clash_lib::{Config, Options};
use common::{ClashInstance, Socks5UdpSession, send_http_request};
use http_body_util::BodyExt;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::{TcpListener, TcpStream, UdpSocket},
    time::timeout,
};

const LOCAL: Ipv4Addr = Ipv4Addr::LOCALHOST;

#[tokio::test]
async fn process_rules_for_http_connect_and_socks_udp() -> anyhow::Result<()> {
    use anyhow::Context as _;

    let api_socket = TcpListener::bind((LOCAL, 0)).await?;
    let mixed_socket = TcpListener::bind((LOCAL, 0)).await?;
    let api = api_socket.local_addr()?.port();
    let mixed = mixed_socket.local_addr()?.port();
    let exe = std::env::current_exe()?;
    let path = exe.to_str().context("path is not UTF-8")?;
    // Linux reports the process leader's comm, which can differ from the
    // executable name under qemu-user and can also be truncated.
    #[cfg(target_os = "linux")]
    let comm = std::fs::read_to_string("/proc/self/comm")?;
    let rule = format!("PROCESS-PATH,{path},DIRECT");
    let dir = tempfile::tempdir()?;
    let config = format!(
        r#"external-controller: {LOCAL}:{api}
bind-address: {LOCAL}
mixed-port: {mixed}
mode: rule
rules: [{rule:?}, "MATCH,REJECT"]
"#
    );
    drop((api_socket, mixed_socket));
    let _instance = ClashInstance::start(
        Options {
            config: Config::Str(config),
            cwd: Some(dir.path().to_string_lossy().into_owned()),
            rt: None,
            log_file: None,
            config_path: None,
        },
        vec![api, mixed],
    )?;

    // Both clients connect to the proxy, while the rules see IP targets
    // on different ports. Keep both flows open for the API snapshot.
    timeout(Duration::from_secs(10), async {
        let server = TcpListener::bind((LOCAL, 0)).await?;
        let target = server.local_addr()?;
        let mut tcp = TcpStream::connect((LOCAL, mixed)).await?;
        tcp.write_all(
            format!("CONNECT {target} HTTP/1.1\r\nHost: {target}\r\n\r\nping")
                .as_bytes(),
        )
        .await?;
        let (mut peer, _) = server.accept().await?;
        let mut bytes = [0; 4];
        peer.read_exact(&mut bytes).await?;
        assert_eq!(&bytes, b"ping");

        let sink = UdpSocket::bind((LOCAL, 0)).await?;
        let udp = Socks5UdpSession::connect(mixed).await?;
        udp.send_ipv4(b"pong", LOCAL.octets(), sink.local_addr()?.port())
            .await?;
        let n = sink.recv(&mut bytes).await?;
        assert_eq!(&bytes[..n], b"pong");

        let url = format!("http://{LOCAL}:{api}/connections");
        let req = hyper::Request::get(&url).body(String::new())?;
        let response = send_http_request(url.parse()?, req).await?;
        let body = response.collect().await?.to_bytes();
        let json: serde_json::Value = serde_json::from_slice(&body)?;
        let connections = json["connections"]
            .as_array()
            .context("expected an array")?;
        for (network, source) in [
            ("Tcp", tcp.local_addr()?),
            ("Udp", udp.socket.local_addr()?),
        ] {
            let conn = connections
                .iter()
                .find(|conn| {
                    let meta = &conn["metadata"];
                    meta["network"] == network && meta["sourcePort"] == source.port()
                })
                .unwrap_or_else(|| panic!("missing {network} flow in {json}"));
            assert_eq!(conn["rule"], "ProcessPath");
            assert_eq!(conn["metadata"]["processPath"], path);
            let name = conn["metadata"]["process"]
                .as_str()
                .context("expected a string")?;
            assert!(!name.is_empty());
            #[cfg(target_os = "linux")]
            assert_eq!(name, comm.trim_end_matches('\n'));
            #[cfg(not(target_os = "linux"))]
            assert!(
                exe.file_name()
                    .context("missing executable name")?
                    .to_str()
                    .context("missing executable name")?
                    .starts_with(name)
            );
        }
        anyhow::Ok(())
    })
    .await
    .context("process-routed loopback traffic timed out")??;

    Ok(())
}
