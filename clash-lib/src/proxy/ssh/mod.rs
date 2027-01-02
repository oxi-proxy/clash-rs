use std::{
    borrow::Cow,
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, PoisonError, Weak,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};

use async_trait::async_trait;

/// Read buffer in front of the SSH transport.
const SSH_READ_BUFFER: usize = 256 * 1024;
const SSH_KEEPALIVE_INTERVAL: Duration = Duration::from_secs(15);
/// Bounds connect + auth.
const SSH_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// Keepalive replies keep the session alive, so a server that never confirms
/// the channel would otherwise hang setup.
const SSH_CHANNEL_OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const SSH_PING_TIMEOUT: Duration = Duration::from_secs(5);
const SSH_IDLE_CHECK: Duration = Duration::from_secs(30);
/// What a stream may have in flight, and so its throughput per round trip.
const SSH_WINDOW: u32 = 8 * 1024 * 1024;

mod auth;
mod closable;
mod connector;
use closable::{Closable, CloseGuard, Closer};
use connector::Client;
use russh::{
    ChannelStream, Preferred,
    client::{self, Handle, Msg},
    kex::*,
    keys::Algorithm,
};

use crate::{
    app::dns::ThreadSafeDNSResolver,
    common::{errors::ProxyError, io::Guarded, socket_mark::SocketMark},
    impl_default_connector,
    proxy::{Connected, ConnectedDatagram, ConnectedStream},
    session::{ProxyName, Session, SocksAddr},
};

use super::{
    ConnectorType, DialWithConnector, HandlerCommonOptions, OutboundHandler,
    OutboundType, PlainProxyAPIResponse, ProxyInfo,
    utils::{DialCache, DirectConnector, RemoteConnector},
};

impl crate::proxy::ProxyStream for ChannelStream<Msg> {}

pub struct HandlerOptions {
    pub name: ProxyName,
    pub common_opts: HandlerCommonOptions,
    pub server: String,
    pub port: u16,
    pub username: String,
    /// try public key first, then password
    pub password: Option<String>,
    /// TOTP secret, support full config and Rfc6238
    pub totp: Option<totp_rs::Totp>,
    /// key content or path
    /// if contains "PRIVATE KEY", it's raw content, otherwise it's a file path
    /// if so, it can start with "~" to represent home directory,
    pub private_key: Option<String>,
    /// password to protect private key file when `private_key` is a file path
    pub private_key_passphrase: Option<String>,
    /// if empty, will not verify host key
    pub host_key: Option<Vec<String>>,
    /// supported host key algorithms:
    ///   * `ssh-ed25519`
    ///   * `rsa-sha2-256`
    ///   * `rsa-sha2-512`
    ///   * `ssh-rsa` ✨
    ///   * `ecdsa-sha2-nistp256` ✨
    ///   * `ecdsa-sha2-nistp384` ✨
    ///   * `ecdsa-sha2-nistp521` ✨
    pub host_key_algorithms: Option<Vec<Algorithm>>,
}

type Sessions = DialCache<Weak<SshSession>, Arc<io::Error>>;

pub struct Handler {
    opts: HandlerOptions,
    /// By socket mark, as packets with another one may take another route.
    sessions: Mutex<HashMap<Option<SocketMark>, Arc<Sessions>>>,

    connector: std::sync::OnceLock<Arc<dyn RemoteConnector>>,
}

impl_default_connector!(Handler);

impl std::fmt::Debug for Handler {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Ssh")
            .field("name", &self.opts.name)
            .finish()
    }
}

impl Handler {
    pub fn new(opts: HandlerOptions) -> Self {
        Self {
            opts,
            sessions: Default::default(),
            connector: Default::default(),
        }
    }

    async fn log_in(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<SshSession> {
        let Connected {
            io: stream, chain, ..
        } = connector
            .connect_stream(
                resolver,
                self.opts.server.as_str(),
                self.opts.port,
                sess.iface.as_ref(),
                sess.so_mark,
            )
            .await?;

        // key exchange algorithms
        let kex = Cow::Borrowed(KEX_ALGORITHMS);
        // host key algorithms
        let key = match self.opts.host_key_algorithms.clone() {
            Some(host_key_algorithms) => Cow::Owned(host_key_algorithms),
            // An empty list would offer no host key algorithms at all and fail
            // every handshake, so fall back to russh's defaults.
            None => Preferred::DEFAULT.key,
        };
        // Keepalives keep idle tunnels open and detect a dead server in ~60s.
        let mut config = client::Config::default();
        config.inactivity_timeout = None;
        config.keepalive_interval = Some(SSH_KEEPALIVE_INTERVAL);
        config.keepalive_max = 3;
        config.window_size = SSH_WINDOW;
        config.preferred = Preferred {
            kex,
            key,
            cipher: Cow::Borrowed(cipher_preference()),
            ..Default::default()
        };

        let config = Arc::new(config);

        let server_public_key = self.opts.host_key.as_ref().map(|x| {
            x.iter()
                .filter_map(|x| {
                    russh::keys::ssh_key::PublicKey::from_openssh(x).ok()
                })
                .collect::<Vec<_>>()
        });
        let sh = connector::Client { server_public_key };

        // russh reads each packet's length and body with separate unbuffered
        // reads; buffer them so a 32 KiB packet costs well under one syscall.
        // BufReader passes writes straight through.
        let closer = Arc::new(Closer::default());
        let stream = tokio::io::BufReader::with_capacity(
            SSH_READ_BUFFER,
            Closable::new(stream, closer.clone()),
        );
        // Closes the transport unless authentication completes, including when
        // the caller drops this future.
        let close_guard = CloseGuard::new(closer);
        let handshake = async {
            let mut session = client::connect_stream(config, stream, sh)
                .await
                .map_err(io::Error::other)?;
            auth0(&mut session, &self.opts).await?;
            Ok::<_, io::Error>(session)
        };
        let handle =
            match tokio::time::timeout(SSH_HANDSHAKE_TIMEOUT, handshake).await {
                Ok(session) => session?,
                Err(_) => return Err(ProxyError::Timeout("ssh handshake").into()),
            };
        // Authenticated: dropping the session handle now ends its task.
        close_guard.disarm();
        Ok(SshSession {
            handle,
            chain,
            unresponsive: AtomicBool::new(false),
        })
    }

    async fn shared_session(
        &self,
        sess: &Session,
        resolver: &ThreadSafeDNSResolver,
    ) -> io::Result<Arc<SshSession>> {
        let sessions = self
            .sessions
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .entry(sess.so_mark)
            .or_default()
            .clone();
        loop {
            let session = sessions
                .get_or_dial(
                    sess.iface.as_ref(),
                    |session| session.upgrade().is_some_and(|s| s.is_usable()),
                    drop,
                    || async {
                        let session = self
                            .log_in(sess, resolver.clone(), &DirectConnector)
                            .await;
                        let session = Arc::new(session.map_err(Arc::new)?);
                        let shared = Arc::downgrade(&session);
                        tokio::spawn(keep_while_used(session));
                        Ok(shared)
                    },
                )
                .await
                .map_err(|e: Arc<io::Error>| io::Error::new(e.kind(), e))?;
            // An idle session may end right after the check above.
            if let Some(session) = session.upgrade() {
                return Ok(session);
            }
        }
    }

    async fn open_stream(
        &self,
        session: Arc<SshSession>,
        destination: &SocksAddr,
    ) -> io::Result<ConnectedStream> {
        let opening = {
            let session = session.clone();
            let (host, port) = (destination.host(), destination.port());
            // In a task, so that a channel that opens after the caller stopped
            // waiting is dropped as a stream, which closes it.
            tokio::spawn(async move {
                session
                    .handle
                    .channel_open_direct_tcpip(host, port.into(), "0.0.0.0", 0)
                    .await
                    .map(russh::Channel::into_stream)
            })
        };
        let Ok(channel) =
            tokio::time::timeout(SSH_CHANNEL_OPEN_TIMEOUT, opening).await
        else {
            // The target or the session may be at fault.
            tokio::spawn(check(session));
            return Err(ProxyError::Timeout("ssh channel open").into());
        };
        let stream = channel?.map_err(io::Error::other)?;
        let chain = session.chain.clone();
        Ok(Connected::via(
            Box::new(Guarded::new(stream, session)),
            self,
            chain,
        ))
    }
}

/// A login, which carries many streams.
struct SshSession {
    handle: Handle<Client>,
    chain: Vec<ProxyName>,
    unresponsive: AtomicBool,
}

impl SshSession {
    fn is_usable(&self) -> bool {
        !self.handle.is_closed() && !self.unresponsive.load(Ordering::Relaxed)
    }
}

/// Later streams skip the login until no stream was open for a while.
async fn keep_while_used(session: Arc<SshSession>) {
    let mut idle = false;
    while session.is_usable() {
        tokio::time::sleep(SSH_IDLE_CHECK).await;
        let unused = Arc::strong_count(&session) == 1;
        if unused && idle {
            break;
        }
        idle = unused;
    }
}

/// Keepalives need a minute to end a session with a dead server. New streams
/// should not wait for that.
async fn check(session: Arc<SshSession>) {
    let ping = session.handle.send_ping();
    if tokio::time::timeout(SSH_PING_TIMEOUT, ping).await.is_err() {
        session.unresponsive.store(true, Ordering::Relaxed);
    }
}

/// default values defined in golang's crypto/ssh (used by mihomo)
/// https://github.com/golang/crypto/blob/9290511cd23ab9813a307b7f2615325e3ca98902/ssh/common.go#L65
const KEX_ALGORITHMS: &[Name] = &[
    CURVE25519,
    CURVE25519_PRE_RFC_8731,
    DH_GEX_SHA1,
    DH_GEX_SHA256,
    DH_G14_SHA1,
    DH_G14_SHA256,
    ECDH_SHA2_NISTP256,
    ECDH_SHA2_NISTP384,
    ECDH_SHA2_NISTP521,
    NONE,
    EXTENSION_SUPPORT_AS_CLIENT,
];

/// Cipher preference, following golang's crypto/ssh (used by mihomo): AES-GCM
/// first when the CPU has AES instructions, ChaCha20-Poly1305 first
/// otherwise. russh's own default always leads with ChaCha20-Poly1305, whose
/// OpenSSH variant runs ChaCha20 and Poly1305 as separate passes and costs
/// several times more CPU per byte than hardware AES-GCM. Every SSH channel
/// shares one session task, so that cost caps a connection's throughput.
/// https://github.com/golang/crypto/blob/9290511cd23ab9813a307b7f2615325e3ca98902/ssh/common.go#L37
fn cipher_preference() -> &'static [russh::cipher::Name] {
    use russh::cipher::{
        AES_128_CTR, AES_128_GCM, AES_192_CTR, AES_256_CTR, AES_256_GCM,
        CHACHA20_POLY1305,
    };
    // AES-256-GCM comes before AES-128-GCM, as in russh's defaults.
    const AES_FIRST: &[russh::cipher::Name] = &[
        AES_256_GCM,
        AES_128_GCM,
        CHACHA20_POLY1305,
        AES_128_CTR,
        AES_192_CTR,
        AES_256_CTR,
    ];
    const CHACHA_FIRST: &[russh::cipher::Name] = &[
        CHACHA20_POLY1305,
        AES_256_GCM,
        AES_128_GCM,
        AES_128_CTR,
        AES_192_CTR,
        AES_256_CTR,
    ];
    if has_hardware_aes() {
        AES_FIRST
    } else {
        CHACHA_FIRST
    }
}

fn has_hardware_aes() -> bool {
    #[cfg(any(target_arch = "x86", target_arch = "x86_64"))]
    {
        std::arch::is_x86_feature_detected!("aes")
            && std::arch::is_x86_feature_detected!("pclmulqdq")
    }
    #[cfg(target_arch = "aarch64")]
    {
        std::arch::is_aarch64_feature_detected!("aes")
            && std::arch::is_aarch64_feature_detected!("pmull")
    }
    #[cfg(not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64"
    )))]
    {
        false
    }
}

#[async_trait]
impl OutboundHandler for Handler {
    fn identity(&self) -> &ProxyName {
        &self.opts.name
    }

    fn server_name(&self) -> Option<&str> {
        Some(&self.opts.server)
    }

    fn proto(&self) -> OutboundType {
        OutboundType::Ssh
    }

    async fn support_udp(&self) -> bool {
        false
    }

    async fn support_connector(&self) -> ConnectorType {
        ConnectorType::Tcp
    }

    async fn connect_stream(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
    ) -> io::Result<ConnectedStream> {
        // The target of a dialer may change, and a probe should not leave a
        // session behind: these get one of their own.
        if let Some(connector) = self.dialer() {
            return self
                .connect_stream_with_connector(sess, resolver, connector)
                .await;
        }
        if sess.ephemeral {
            return self
                .connect_stream_with_connector(sess, resolver, &DirectConnector)
                .await;
        }
        let session = self.shared_session(sess, &resolver).await?;
        match self.open_stream(session.clone(), &sess.destination).await {
            // It may have ended since its last use.
            Err(_) if session.handle.is_closed() => {
                let session = self.shared_session(sess, &resolver).await?;
                self.open_stream(session, &sess.destination).await
            }
            result => result,
        }
    }

    async fn connect_stream_with_connector(
        &self,
        sess: &Session,
        resolver: ThreadSafeDNSResolver,
        connector: &dyn RemoteConnector,
    ) -> io::Result<ConnectedStream> {
        let session = self.log_in(sess, resolver, connector).await?;
        self.open_stream(Arc::new(session), &sess.destination).await
    }

    /// connect to remote target via UDP
    async fn connect_datagram(
        &self,
        _sess: &Session,
        _resolver: ThreadSafeDNSResolver,
    ) -> std::io::Result<ConnectedDatagram> {
        Err(ProxyError::Unsupported("UDP over SSH".into()).into())
    }

    fn try_as_plain_handler(&self) -> Option<&dyn PlainProxyAPIResponse> {
        Some(self as _)
    }
}

impl PlainProxyAPIResponse for Handler {
    fn info(&self) -> ProxyInfo {
        ProxyInfo {
            server: Some(self.opts.server.clone()),
            port: Some(self.opts.port),
            username: Some(self.opts.username.clone()),
            password: self.opts.password.is_some().then_some(true),
            private_key: self.opts.private_key.is_some().then_some(true),
            ..Default::default()
        }
    }
}

async fn auth0(
    client: &mut Handle<Client>,
    opts: &HandlerOptions,
) -> io::Result<()> {
    // The russh error stays inside: it tells auth failures from I/O ones.
    auth::authenticate(client, opts)
        .await
        .map(drop)
        .map_err(|e| {
            tracing::error!("ssh auth failed: {:?}", e);
            io::Error::other(e)
        })
}

#[cfg(test)]
mod algorithm_tests {
    use russh::keys::{EcdsaCurve, PrivateKey};

    use super::*;

    /// russh compiles algorithms per crate feature but still advertises any
    /// name we list, so a missing feature only shows up in the handshake.
    #[test]
    fn preferred_algorithms_are_compiled_in() {
        for name in KEX_ALGORITHMS
            .iter()
            .filter(|name| ![NONE, EXTENSION_SUPPORT_AS_CLIENT].contains(name))
        {
            assert!(ALL_KEX_ALGORITHMS.contains(&name), "{name:?}");
        }
        for name in cipher_preference() {
            assert!(russh::cipher::ALL_CIPHERS.contains(&name), "{name:?}");
        }
        assert!(russh::mac::ALL_MAC_ALGORITHMS.contains(&&russh::mac::HMAC_SHA1));
        assert!(Preferred::DEFAULT.key.contains(&Algorithm::Ecdsa {
            curve: EcdsaCurve::NistP256
        }));
        assert!(
            Preferred::DEFAULT
                .key
                .contains(&Algorithm::Rsa { hash: None })
        );
    }

    #[test]
    fn encrypted_private_keys_are_supported() -> anyhow::Result<()> {
        use rand_chacha::rand_core::SeedableRng;

        let mut rng = rand_chacha::ChaCha12Rng::from_seed([7; 32]);
        let key = PrivateKey::random(&mut rng, Algorithm::Ed25519)?;
        let encrypted = key
            .encrypt(&mut rng, "passphrase")?
            .to_openssh(russh::keys::ssh_key::LineEnding::LF)?;
        let decoded =
            russh::keys::decode_secret_key(&encrypted, Some("passphrase"))?;
        assert_eq!(decoded.public_key(), key.public_key());
        Ok(())
    }
}

#[cfg(test)]
mod session_tests {
    use std::sync::atomic::AtomicUsize;

    use rand_chacha::rand_core::SeedableRng;
    use russh::{
        ChannelId,
        keys::PrivateKey,
        server::{self, Auth},
    };
    use tokio::{
        io::{AsyncReadExt, AsyncWriteExt},
        net::TcpListener,
    };

    use super::*;
    use crate::app::dns::MockClashResolver;

    const ECHO: u16 = 7;
    /// Sends without end.
    const SOURCE: u16 = 19;
    /// Takes a while to accept.
    const SLOW: u16 = 1;

    #[derive(Default)]
    struct Stats {
        logins: AtomicUsize,
        sessions: AtomicUsize,
        channels: AtomicUsize,
    }

    #[derive(Default)]
    struct Server {
        stats: Arc<Stats>,
        channels: HashMap<ChannelId, tokio::task::AbortHandle>,
    }

    impl Drop for Server {
        fn drop(&mut self) {
            self.stats.sessions.fetch_sub(1, Ordering::SeqCst);
        }
    }

    impl server::Handler for Server {
        type Error = russh::Error;

        async fn auth_password(
            &mut self,
            _: &str,
            _: &str,
        ) -> Result<Auth, Self::Error> {
            self.stats.logins.fetch_add(1, Ordering::SeqCst);
            Ok(Auth::Accept)
        }

        async fn channel_open_direct_tcpip(
            &mut self,
            channel: russh::Channel<server::Msg>,
            _: &str,
            port: u32,
            _: &str,
            _: u32,
            reply: server::ChannelOpenHandle,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            let id = channel.id();
            let task = tokio::spawn(async move {
                if port == u32::from(SLOW) {
                    tokio::time::sleep(Duration::from_millis(200)).await;
                }
                reply.accept().await;
                let mut stream = channel.into_stream();
                if port == u32::from(SOURCE) {
                    while stream.write_all(&[0; 32 * 1024]).await.is_ok() {}
                }
                let (mut read, mut write) = tokio::io::split(stream);
                let _ = tokio::io::copy(&mut read, &mut write).await;
            });
            self.stats.channels.fetch_add(1, Ordering::SeqCst);
            self.channels.insert(id, task.abort_handle());
            Ok(())
        }

        async fn channel_close(
            &mut self,
            channel: ChannelId,
            _: &mut server::Session,
        ) -> Result<(), Self::Error> {
            if let Some(task) = self.channels.remove(&channel) {
                task.abort();
                self.stats.channels.fetch_sub(1, Ordering::SeqCst);
            }
            Ok(())
        }
    }

    async fn serve() -> anyhow::Result<(Handler, Arc<Stats>)> {
        let mut rng = rand_chacha::ChaCha12Rng::from_seed([7; 32]);
        let mut config = server::Config::default();
        config.keys = vec![PrivateKey::random(&mut rng, Algorithm::Ed25519)?];
        config.auth_rejection_time = Duration::ZERO;
        config.methods = (&[russh::MethodKind::Password][..]).into();
        let config = Arc::new(config);
        let listener = TcpListener::bind("127.0.0.1:0").await?;
        let handler = Handler::new(HandlerOptions {
            name: "ssh".into(),
            common_opts: Default::default(),
            server: "127.0.0.1".to_owned(),
            port: listener.local_addr()?.port(),
            username: "user".to_owned(),
            password: Some("password".to_owned()),
            totp: None,
            private_key: None,
            private_key_passphrase: None,
            host_key: None,
            host_key_algorithms: None,
        });
        let stats = Arc::new(Stats::default());
        tokio::spawn({
            let stats = stats.clone();
            async move {
                while let Ok((stream, _)) = listener.accept().await {
                    stats.sessions.fetch_add(1, Ordering::SeqCst);
                    let server = Server {
                        stats: stats.clone(),
                        channels: HashMap::new(),
                    };
                    tokio::spawn(server::run_stream(config.clone(), stream, server));
                }
            }
        });
        Ok((handler, stats))
    }

    async fn open(
        handler: &Handler,
        port: u16,
    ) -> io::Result<crate::proxy::AnyStream> {
        let sess = Session {
            destination: SocksAddr::Ip(([127, 0, 0, 1], port).into()),
            ..Default::default()
        };
        let resolver = Arc::new(MockClashResolver::new());
        Ok(handler.connect_stream(&sess, resolver).await?.io)
    }

    async fn echo(stream: &mut crate::proxy::AnyStream) -> anyhow::Result<()> {
        stream.write_all(b"ping").await?;
        stream.flush().await?;
        let mut buf = [0; 4];
        let read = stream.read_exact(&mut buf);
        tokio::time::timeout(Duration::from_secs(5), read).await??;
        assert_eq!(&buf, b"ping");
        Ok(())
    }

    async fn becomes(count: &AtomicUsize, expected: usize) -> anyhow::Result<()> {
        tokio::time::timeout(Duration::from_secs(5), async {
            while count.load(Ordering::SeqCst) != expected {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await?;
        Ok(())
    }

    #[tokio::test]
    async fn a_channel_that_opens_too_late_is_closed() -> anyhow::Result<()> {
        let (handler, stats) = serve().await?;
        let mut other = open(&handler, ECHO).await?;
        let late = open(&handler, SLOW);
        let wait = Duration::from_millis(100);
        assert!(tokio::time::timeout(wait, late).await.is_err());
        becomes(&stats.channels, 2).await?;
        becomes(&stats.channels, 1).await?;
        echo(&mut other).await?;
        Ok(())
    }

    #[tokio::test]
    async fn streams_share_a_login_but_do_not_wait_for_each_other()
    -> anyhow::Result<()> {
        let (handler, stats) = serve().await?;
        let (stalled, a, b) = tokio::try_join!(
            open(&handler, SOURCE),
            open(&handler, ECHO),
            open(&handler, ECHO),
        )?;
        let (mut a, mut b) = (a, b);
        // Long enough to fill what the unread stream may buffer.
        tokio::time::sleep(Duration::from_millis(200)).await;
        echo(&mut a).await?;
        echo(&mut b).await?;
        assert_eq!(stats.logins.load(Ordering::SeqCst), 1);

        drop((stalled, a));
        becomes(&stats.channels, 1).await?;
        echo(&mut b).await?;
        drop(b);
        becomes(&stats.channels, 0).await?;

        // Kept for the next stream, but not for ever.
        echo(&mut open(&handler, ECHO).await?).await?;
        assert_eq!(stats.logins.load(Ordering::SeqCst), 1);
        becomes(&stats.channels, 0).await?;
        tokio::time::pause();
        tokio::time::sleep(SSH_IDLE_CHECK * 3).await;
        tokio::time::resume();
        becomes(&stats.sessions, 0).await?;
        echo(&mut open(&handler, ECHO).await?).await?;
        assert_eq!(stats.logins.load(Ordering::SeqCst), 2);
        Ok(())
    }
}

#[cfg(test)]
#[cfg(docker_test)]
mod tests {
    use std::{future::Future, path::PathBuf, pin::Pin};

    use rand_chacha::rand_core::SeedableRng;
    use russh::keys::HashAlg;
    use tempfile::tempdir;

    use super::{
        super::utils::test_utils::{consts::*, docker_runner::DockerTestRunner},
        *,
    };
    use crate::{
        proxy::utils::test_utils::{
            Suite,
            config_helper::test_config_base_dir,
            docker_runner::{DockerTestRunnerBuilder, alloc_docker_port},
            run_test_suites_and_cleanup,
        },
        tests::initialize,
    };

    const PASSWORD: &str = "123456789";

    /// equals to:
    /// docker run -d \
    /// --name=openssh-server \
    /// --hostname=openssh-server `#optional` \
    /// -e PUID=1000 \
    /// -e PGID=1000 \
    /// -e TZ=Etc/UTC \
    /// -e SUDO_ACCESS=true `#optional` \
    /// -e PASSWORD_ACCESS=true `#optional` \
    /// -e USER_PASSWORD=123456789 `#optional` \
    /// -e LOG_STDOUT= `#optional` \
    /// -p 2222:2222 \
    /// -v /tmp/.xxx/ssh:/config \
    /// --restart unless-stopped \
    /// docker.io/linuxserver/openssh-server:latest
    ///
    /// /tmp/.xxx is the temporary directory generated by tempfile.
    /// in `clash/test/config/ssh/.ssh``, we have test_ed25519, test_rsa (the
    /// pub keys are already put in the authorized_keys for further test).
    /// `clash/test/config/ssh/ssh_host_keys/sshd_config" will be used as
    /// `/config/sshd/sshd_config` in the container.
    /// before starting the container, we need to generate host key pairs in
    /// /tmp/.xxx/ssh/ssh_host_keys.
    async fn get_openssh_server_runner(
        ssh_config_path: PathBuf,
        host_port: u16,
    ) -> anyhow::Result<DockerTestRunner> {
        let password = format!("USER_PASSWORD={}", PASSWORD);
        DockerTestRunnerBuilder::new()
            .image(IMAGE_OPENSSH)
            .env(&[
                "PUID=1000",
                "PGID=1000",
                "TZ=Etc/UTC",
                "SUDO_ACCESS=true",
                "PASSWORD_ACCESS=true",
                &password,
            ])
            .mounts(&[(ssh_config_path.to_str().unwrap(), "/config")])
            .host_port(host_port, 2222)
            .build()
            .await
    }

    fn gen_ssh_key_pair(
        algo: russh::keys::Algorithm,
    ) -> anyhow::Result<(String, String)> {
        let mut rng = rand_chacha::ChaCha12Rng::from_seed(Default::default());
        let ssh_private_key = russh::keys::PrivateKey::random(&mut rng, algo)?;
        let ssh_public_key = ssh_private_key.public_key();

        let ssh_private_key_str = ssh_private_key
            .to_openssh(ssh_key::LineEnding::LF)?
            .to_string();
        let ssh_public_key_str = ssh_public_key.to_openssh()?;

        Ok((ssh_private_key_str, ssh_public_key_str))
    }

    #[derive(Debug)]
    #[allow(dead_code)]
    struct TestOption {
        password: bool,                // password or private key
        rsa: bool,                     // rsa or ed25519
        host_key: Option<Vec<String>>, // host key
    }

    async fn test_ssh_inner(opt: TestOption, host_port: u16) -> anyhow::Result<()> {
        tracing::info!("testing ssh, using option: {:?}", opt);

        // Prepare SSH config directory for the docker container
        // We need a writable temp directory because:
        // 1. Host keys must be generated at runtime
        // 2. Container needs to write logs
        let temp_dir = tempdir()?;
        let test_config_base_dir = test_config_base_dir();
        let ssh_config_path = test_config_base_dir.join("ssh");
        let ssh_config_tmp_path = temp_dir.path().join("ssh");

        // Copy SSH config files using Rust APIs (cross-platform)
        copy_dir_recursive(&ssh_config_path, &ssh_config_tmp_path).await?;

        // IMPORTANT: Container expects sshd_config at /config/sshd/sshd_config
        // Our source has it at ssh_host_keys/sshd_config, but the container
        // startup script will ignore/delete it from there and generate a
        // default config if /config/sshd/sshd_config doesn't exist.
        // So we need to copy it to the correct location.
        let source_sshd_config = ssh_config_tmp_path
            .join("ssh_host_keys")
            .join("sshd_config");
        let target_sshd_dir = ssh_config_tmp_path.join("sshd");
        tokio::fs::create_dir_all(&target_sshd_dir).await?;
        let target_sshd_config = target_sshd_dir.join("sshd_config");
        tokio::fs::copy(&source_sshd_config, &target_sshd_config).await?;
        tracing::info!(
            "Copied sshd_config from {:?} to {:?}",
            source_sshd_config,
            target_sshd_config
        );

        // Debug: print directory structure
        tracing::debug!("SSH config directory structure after copy:");
        print_dir_structure(&ssh_config_tmp_path, 0).await?;

        tracing::info!("ssh_config tmp mounting path: {:?}", ssh_config_tmp_path);

        // Create logs directory
        tokio::fs::create_dir_all(&ssh_config_tmp_path.join("logs").join("openssh"))
            .await?;

        // Generate host key pairs (ecdsa, ed25519, and rsa for test_ssh2)
        // Note: RSA key generation doesn't need hash parameter (hash is only
        // for signing)
        let name_and_key_pairs = [
            (
                "ecdsa",
                Algorithm::Ecdsa {
                    curve: russh::keys::EcdsaCurve::NistP256,
                },
            ),
            ("ed25519", Algorithm::Ed25519),
        ]
        .into_iter()
        .map(|(name, algo)| {
            let (private_key, public_key) =
                gen_ssh_key_pair(algo).expect("Key generation failed");
            (name, private_key, public_key)
        })
        .collect::<Vec<_>>();

        let host_key_path = ssh_config_tmp_path.join("ssh_host_keys");
        for (name, private_key, public_key) in name_and_key_pairs {
            let private_key_path =
                host_key_path.join(format!("ssh_host_{}_key", name));
            tokio::fs::write(private_key_path, private_key).await?;
            let public_key_path =
                host_key_path.join(format!("ssh_host_{}_key.pub", name));
            tokio::fs::write(public_key_path, public_key).await?;
        }

        // Start the container
        let container =
            get_openssh_server_runner(ssh_config_tmp_path.clone(), host_port)
                .await?;

        // Configure client to connect to container
        let ssh_private_key_path = ssh_config_path.join(".ssh").join(if opt.rsa {
            "test_rsa"
        } else {
            "test_ed25519"
        });
        let ssh_private_key_path = ssh_private_key_path.to_str().unwrap();

        let password = if opt.password {
            Some(PASSWORD.to_owned())
        } else {
            None
        };
        let private_key = if !opt.password {
            Some(ssh_private_key_path.to_owned())
        } else {
            None
        };

        let opts = HandlerOptions {
            name: "test-ssh".into(),
            common_opts: Default::default(),
            server: container.container_ip().unwrap_or(LOCAL_ADDR.to_owned()),
            port: 2222,
            password,
            private_key,
            private_key_passphrase: None,
            username: "linuxserver.io".to_owned(),
            host_key: opt.host_key.clone(),
            host_key_algorithms: Some(vec![
                Algorithm::Ed25519,
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha256),
                },
                Algorithm::Rsa {
                    hash: Some(HashAlg::Sha512),
                },
            ]),
            totp: None,
        };
        let handler: Arc<dyn OutboundHandler> = Arc::new(Handler::new(opts));

        run_test_suites_and_cleanup(handler, container, Suite::tcp_tests()).await
    }

    /// Recursively copy a directory using async Rust APIs
    fn copy_dir_recursive<'a>(
        src: &'a std::path::Path,
        dst: &'a std::path::Path,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + 'a>> {
        Box::pin(async move {
            tokio::fs::create_dir_all(dst).await?;

            let mut entries = tokio::fs::read_dir(src).await?;
            while let Some(entry) = entries.next_entry().await? {
                let src_path = entry.path();
                let dst_path = dst.join(entry.file_name());

                if entry.file_type().await?.is_dir() {
                    copy_dir_recursive(&src_path, &dst_path).await?;
                } else {
                    tokio::fs::copy(&src_path, &dst_path).await?;
                }
            }

            Ok(())
        })
    }

    /// Print directory structure for debugging
    fn print_dir_structure<'a>(
        path: &'a std::path::Path,
        indent: usize,
    ) -> Pin<Box<dyn Future<Output = anyhow::Result<()>> + 'a>> {
        Box::pin(async move {
            let mut entries = tokio::fs::read_dir(path).await?;
            while let Some(entry) = entries.next_entry().await? {
                let file_name = entry.file_name();
                let indent_str = "  ".repeat(indent);

                if entry.file_type().await?.is_dir() {
                    tracing::debug!(
                        "{}{}/",
                        indent_str,
                        file_name.to_string_lossy()
                    );
                    print_dir_structure(&entry.path(), indent + 1).await?;
                } else {
                    tracing::debug!("{}{}", indent_str, file_name.to_string_lossy());
                }
            }
            Ok(())
        })
    }

    #[tokio::test]
    async fn test_ssh1() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: true,
                rsa: false,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh2() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: false,
                rsa: true,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh3() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        test_ssh_inner(
            TestOption {
                password: false,
                rsa: false,
                host_key: None,
            },
            host_port,
        )
        .await
    }

    #[tokio::test]
    async fn test_ssh4() -> anyhow::Result<()> {
        initialize();
        let host_port = alloc_docker_port();
        // config wrong host key, expect failure
        let host_key = Some(
            vec![
            "ssh-rsa AAAAB3NzaC1yc2EAAAADAQABAAABgQCtnezeRnexr9UgviTV66AcQ0uGQ9gx4t0GjVA29SstlBgZ5750DmKdxYt3PrCC2qslVOfnpW/1XNMSmRtuqM2C0/uaRBx/lAPyjEQ3IwLHTk7CxirzNw46nYBeIKBKYcdP6LIfdvZ9+avd6+SGIJVrBovBHzV2aIpDEG3dO+9op7gzGPpdRHP4WnOdAuSnLCaAvrSs+amFEmrD+nZLMwUMfX5H9huGJNxo1/ma4Ti3jclY8Utw+K6y2NUNB7YXuiJg2Ugfnu6d54VBg9lA2o481Ol0ys2i46sdmWhaVPRGlWTmQ1fAsbd+9u3/2ae6n9Oc6V88izGUrH8sFb23FmlAbHF5tT2nnOs1XzQPCiUsHgn2XVidEONe2Q/FJbfoA4fUYmoQPGprXzHcvtguUajww7dwYfyEXU6IxNRVl5H+64fnsQ2shVAnpJ10fzSrK1RtcnF3zWGvix2z/wOzgx2ydUV9lNp7tU3bOX2iL8CvYBFwnFqEHRGH5Ry9km1ujdE=".to_owned()
        ]);
        let res = test_ssh_inner(
            TestOption {
                password: false,
                rsa: false,
                host_key,
            },
            host_port,
        )
        .await;
        assert!(res.is_err());
        Ok(())
    }
}
