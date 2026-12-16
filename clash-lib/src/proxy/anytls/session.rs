//! An AnyTLS session: one authenticated connection that carries streams.

use std::{
    collections::HashMap,
    io,
    sync::{
        Arc, Mutex, MutexGuard, PoisonError,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    time::Duration,
};

use bytes::{BufMut, BytesMut};
use sha2::{Digest, Sha256};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt, DuplexStream, ReadHalf, WriteHalf},
    sync::Mutex as AsyncMutex,
};
use tokio_util::sync::{CancellationToken, DropGuard};
use tracing::{debug, warn};

use super::{
    duplex_buffer_size,
    framing::{
        CMD_ALERT, CMD_FIN, CMD_HEART_REQUEST, CMD_HEART_RESPONSE, CMD_PSH,
        CMD_SERVER_SETTINGS, CMD_SETTINGS, CMD_SYN, CMD_SYNACK,
        CMD_UPDATE_PADDING_SCHEME, CMD_WASTE, FRAME_HEADER_LEN, encode_frame,
        put_frame_header, read_frame,
    },
    padding::{Chunk, PaddingScheme},
    relay_buffer_size,
};
use crate::{proxy::AnyStream, session::SocksAddr};

/// How long a reused session may take to acknowledge a stream.
const SYNACK_TIMEOUT: Duration = Duration::from_secs(5);
/// How long a send may go on after the peer has ended its stream.
const STALL_TIMEOUT: Duration = Duration::from_secs(30);

/// The scheme for new sessions. The server may replace it.
#[derive(Default)]
pub(super) struct CurrentPadding(Mutex<Arc<PaddingScheme>>);

impl CurrentPadding {
    pub(super) fn get(&self) -> Arc<PaddingScheme> {
        self.0
            .lock()
            .unwrap_or_else(PoisonError::into_inner)
            .clone()
    }

    fn set(&self, scheme: PaddingScheme) {
        *self.0.lock().unwrap_or_else(PoisonError::into_inner) = Arc::new(scheme);
    }
}

struct Writer {
    io: WriteHalf<AnyStream>,
    padding: Arc<PaddingScheme>,
    /// Packets sent, including the authentication.
    packets: u32,
}

impl Writer {
    /// Sends whole frames as one packet, split and padded by the scheme.
    async fn send(&mut self, mut payload: &[u8]) -> io::Result<()> {
        let chunks = self.padding.chunks(self.packets);
        self.packets = self.packets.saturating_add(1);
        for chunk in chunks {
            let size = match chunk {
                Chunk::Check if payload.is_empty() => return Ok(()),
                Chunk::Check => continue,
                Chunk::Size(size) => size as usize,
            };
            if payload.len() > size {
                let (head, rest) = payload.split_at(size);
                self.write_record(head).await?;
                payload = rest;
                continue;
            }
            // A packet with no payload is `size` zeros plus the header, as in
            // anytls-go.
            let waste = if payload.is_empty() {
                size
            } else {
                size.saturating_sub(payload.len() + FRAME_HEADER_LEN)
            };
            let mut record = BytesMut::from(payload);
            if waste > 0 {
                record.extend_from_slice(&encode_frame(
                    CMD_WASTE,
                    0,
                    &vec![0; waste],
                )?);
            }
            self.write_record(&record).await?;
            payload = &[];
        }
        if payload.is_empty() {
            return Ok(());
        }
        self.write_record(payload).await
    }

    /// One write is one TLS record.
    async fn write_record(&mut self, record: &[u8]) -> io::Result<()> {
        self.io.write_all(record).await?;
        self.io.flush().await
    }
}

#[derive(Clone)]
struct StreamSlot {
    app: Arc<AsyncMutex<WriteHalf<DuplexStream>>>,
    /// The server has reacted to the stream.
    answered: Arc<AtomicBool>,
    done: CancellationToken,
}

struct Shared {
    name: String,
    writer: AsyncMutex<Writer>,
    streams: Mutex<HashMap<u32, StreamSlot>>,
    peer_v2: AtomicBool,
    /// A heartbeat reply is waiting to be sent.
    heartbeat: AtomicBool,
    closed: CancellationToken,
}

impl Shared {
    fn streams(&self) -> MutexGuard<'_, HashMap<u32, StreamSlot>> {
        self.streams.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn end_stream(&self, id: u32) {
        if let Some(slot) = self.streams().remove(&id) {
            slot.answered.store(true, Ordering::Relaxed);
            slot.done.cancel();
        }
    }

    async fn send(&self, frames: &[u8]) -> io::Result<()> {
        let write = async { self.writer.lock().await.send(frames).await };
        let result = tokio::select! {
            biased;
            _ = self.closed.cancelled() => Err(io::ErrorKind::BrokenPipe.into()),
            result = write => result,
        };
        if result.is_err() {
            // Part of a frame may be on the wire.
            self.closed.cancel();
        }
        result
    }

    /// Sends for a stream. Closes the session if this is still stuck long
    /// after the stream's end.
    async fn send_for(
        &self,
        done: &CancellationToken,
        frames: &[u8],
    ) -> io::Result<()> {
        tokio::select! {
            biased;
            result = self.send(frames) => result,
            _ = async {
                done.cancelled().await;
                tokio::time::sleep(STALL_TIMEOUT).await;
            } => {
                self.closed.cancel();
                Err(io::ErrorKind::TimedOut.into())
            }
        }
    }

    async fn read_frames(
        self: &Arc<Self>,
        mut remote: ReadHalf<AnyStream>,
        padding: &CurrentPadding,
    ) -> io::Result<()> {
        loop {
            let (cmd, id, data) = read_frame(&mut remote).await?;
            match cmd {
                CMD_PSH => self.deliver(id, &data).await,
                CMD_FIN => self.end_stream(id),
                CMD_SYNACK if data.is_empty() => {
                    if let Some(slot) = self.streams().get(&id) {
                        slot.answered.store(true, Ordering::Relaxed);
                    }
                }
                CMD_SYNACK => {
                    debug!(
                        "anytls {} server failed to open stream {id}: {}",
                        self.name,
                        String::from_utf8_lossy(&data)
                    );
                    self.end_stream(id);
                }
                CMD_ALERT => {
                    warn!(
                        "anytls {} alert: {}",
                        self.name,
                        String::from_utf8_lossy(&data)
                    );
                    return Ok(());
                }
                CMD_SERVER_SETTINGS => {
                    let v2 = String::from_utf8_lossy(&data)
                        .lines()
                        .filter_map(|line| line.strip_prefix("v="))
                        .any(|v| v.parse::<u32>().is_ok_and(|v| v >= 2));
                    self.peer_v2.store(v2, Ordering::Relaxed);
                }
                CMD_UPDATE_PADDING_SCHEME => match PaddingScheme::parse(&data) {
                    Some(scheme) => padding.set(scheme),
                    None => warn!(
                        "anytls {} ignores an invalid padding scheme",
                        self.name
                    ),
                },
                // Requests that come while a reply waits get no other one.
                CMD_HEART_REQUEST
                    if !self.heartbeat.swap(true, Ordering::Relaxed) =>
                {
                    // Not awaited: a full send buffer must not stop reading.
                    let shared = self.clone();
                    let reply = encode_frame(CMD_HEART_RESPONSE, id, &[])?;
                    tokio::spawn(async move {
                        let _ = shared.send(&reply).await;
                        shared.heartbeat.store(false, Ordering::Relaxed);
                    });
                }
                _ => {}
            }
        }
    }

    async fn deliver(&self, id: u32, data: &[u8]) {
        let Some(slot) = self.streams().get(&id).cloned() else {
            return;
        };
        let mut app = slot.app.lock().await;
        tokio::select! {
            biased;
            _ = slot.done.cancelled() => {}
            result = app.write_all(data) => {
                if let Err(err) = result {
                    debug!("anytls {} stream {id} is gone: {err}", self.name);
                }
            }
        }
    }

    /// Forwards what the app writes until either side ends the stream.
    async fn forward(
        &self,
        id: u32,
        mut app: ReadHalf<DuplexStream>,
        done: CancellationToken,
    ) -> io::Result<()> {
        // The header goes in front of the payload, to avoid a copy.
        let mut buf = vec![0u8; FRAME_HEADER_LEN + relay_buffer_size()];
        loop {
            let n = tokio::select! {
                biased;
                _ = done.cancelled() => return Ok(()),
                result = app.read(&mut buf[FRAME_HEADER_LEN..]) => result?,
            };
            if n == 0 {
                return self.send_for(&done, &encode_frame(CMD_FIN, id, &[])?).await;
            }
            // n <= relay_buffer_size() <= u16::MAX
            put_frame_header(&mut &mut buf[..], CMD_PSH, id, n as u16);
            self.send_for(&done, &buf[..FRAME_HEADER_LEN + n]).await?;
        }
    }
}

pub(super) struct Session {
    shared: Arc<Shared>,
    /// Grows with each session, so the pool can tell the newest.
    pub(super) seq: u64,
    next_stream: AtomicU32,
    _close: DropGuard,
}

impl Session {
    /// Authenticates over `stream`, which is already encrypted.
    pub(super) async fn connect(
        name: &str,
        mut stream: AnyStream,
        password: &str,
        current_padding: Arc<CurrentPadding>,
    ) -> io::Result<Arc<Self>> {
        static SEQ: AtomicU64 = AtomicU64::new(0);

        let padding = current_padding.get();
        // Servers read the authentication from one record.
        let mut auth = BytesMut::from(Sha256::digest(password).as_slice());
        let padding0 = padding.auth_padding();
        auth.put_u16(padding0);
        auth.put_bytes(0, padding0 as usize);
        stream.write_all(&auth).await?;
        stream.flush().await?;

        let (read, write) = tokio::io::split(stream);
        let closed = CancellationToken::new();
        let shared = Arc::new(Shared {
            name: name.to_owned(),
            writer: AsyncMutex::new(Writer {
                io: write,
                padding,
                packets: 1,
            }),
            streams: Default::default(),
            peer_v2: AtomicBool::new(false),
            heartbeat: AtomicBool::new(false),
            closed: closed.clone(),
        });

        let reader = shared.clone();
        tokio::spawn(async move {
            tokio::select! {
                _ = reader.closed.cancelled() => {}
                result = reader.read_frames(read, &current_padding) => {
                    if let Err(err) = result {
                        debug!("anytls {} session ended: {err}", reader.name);
                    }
                }
            }
            reader.closed.cancel();
            reader.streams().clear();
        });

        Ok(Arc::new(Self {
            shared,
            seq: SEQ.fetch_add(1, Ordering::Relaxed),
            next_stream: AtomicU32::new(1),
            _close: closed.drop_guard(),
        }))
    }

    pub(super) fn is_closed(&self) -> bool {
        self.shared.closed.is_cancelled()
    }

    /// Version 1 servers cannot acknowledge a stream, so a dead session would
    /// go unnoticed.
    pub(super) fn is_reusable(&self) -> bool {
        !self.is_closed() && self.shared.peer_v2.load(Ordering::Relaxed)
    }

    /// Opens a stream to `destination`. `on_end` gets the session back when
    /// the stream ends.
    pub(super) async fn open_stream(
        self: Arc<Self>,
        destination: &SocksAddr,
        on_end: impl FnOnce(Arc<Self>) + Send + 'static,
    ) -> io::Result<AnyStream> {
        let shared = self.shared.clone();
        let id = self.next_stream.fetch_add(1, Ordering::Relaxed);
        let (app, relay) = tokio::io::duplex(duplex_buffer_size());
        let (relay_read, relay_write) = tokio::io::split(relay);
        let slot = StreamSlot {
            app: Arc::new(AsyncMutex::new(relay_write)),
            answered: Default::default(),
            done: shared.closed.child_token(),
        };
        let (answered, done) = (slot.answered.clone(), slot.done.clone());
        shared.streams().insert(id, slot);

        let mut frames = BytesMut::new();
        if id == 1 {
            // Goes out with the first stream, as one packet.
            let settings = format!(
                "v=2\nclient=clash-rs/{}\npadding-md5={}",
                env!("CLASH_VERSION_OVERRIDE"),
                shared.writer.lock().await.padding.md5()
            );
            frames = encode_frame(CMD_SETTINGS, 0, settings.as_bytes())?;
        }
        let mut address = BytesMut::new();
        destination.write_buf(&mut address);
        frames.extend_from_slice(&encode_frame(CMD_SYN, id, &[])?);
        frames.extend_from_slice(&encode_frame(CMD_PSH, id, &address)?);

        // The first stream follows a handshake, so the server is there.
        let expect_ack = id > 1 && self.is_reusable();
        let sent = tokio::time::timeout(SYNACK_TIMEOUT, shared.send(&frames)).await;
        if sent.is_err() {
            shared.closed.cancel();
        }
        sent??;

        tokio::spawn(async move {
            let ack_timeout = async {
                if expect_ack {
                    tokio::time::sleep(SYNACK_TIMEOUT).await;
                    if !answered.load(Ordering::Relaxed) {
                        return;
                    }
                }
                std::future::pending().await
            };
            tokio::select! {
                result = shared.forward(id, relay_read, done) => {
                    if let Err(err) = result {
                        debug!("anytls {} stream {id}: {err}", shared.name);
                    }
                }
                _ = ack_timeout => {
                    debug!("anytls {} stream {id} got no reply", shared.name);
                    shared.closed.cancel();
                }
            }
            if expect_ack && !answered.load(Ordering::Relaxed) {
                // It may be dead, so do not let the next stream wait for it.
                shared.closed.cancel();
            }
            shared.end_stream(id);
            on_end(self);
        });

        Ok(Box::new(app))
    }
}

#[cfg(test)]
pub(super) mod tests {
    use tokio::io::{AsyncRead, duplex};

    use super::{super::framing::write_frame, *};

    impl Session {
        pub(in super::super) async fn closed(&self) {
            self.shared.closed.cancelled().await;
        }
    }

    fn destination() -> io::Result<SocksAddr> {
        SocksAddr::try_from(("1.2.3.4".to_owned(), 80))
    }

    async fn connect_with(
        padding: &Arc<CurrentPadding>,
    ) -> io::Result<(Arc<Session>, DuplexStream)> {
        let (client, server) = duplex(1 << 20);
        let session =
            Session::connect("test", Box::new(client), "secret", padding.clone())
                .await?;
        Ok((session, server))
    }

    fn no_padding() -> Arc<CurrentPadding> {
        let padding = CurrentPadding::default();
        if let Some(scheme) = PaddingScheme::parse(b"stop=0") {
            padding.set(scheme);
        }
        Arc::new(padding)
    }

    /// A session with a version 2 server, and the server's end after the
    /// authentication.
    pub(in super::super) async fn connected()
    -> io::Result<(Arc<Session>, DuplexStream)> {
        let (session, mut server) = connect_with(&no_padding()).await?;
        server.read_exact(&mut [0; 34]).await?;
        write_frame(&mut server, CMD_SERVER_SETTINGS, 0, b"v=2").await?;
        while !session.is_reusable() {
            tokio::task::yield_now().await;
        }
        Ok((session, server))
    }

    /// The next frame that is not padding.
    async fn next_frame(
        server: &mut (impl AsyncRead + Unpin),
    ) -> io::Result<(u8, u32, Vec<u8>)> {
        loop {
            let frame = read_frame(server).await?;
            if frame.0 != CMD_WASTE {
                return Ok(frame);
            }
        }
    }

    async fn open(
        session: &Arc<Session>,
        server: &mut DuplexStream,
    ) -> io::Result<(AnyStream, u32)> {
        let stream = session.clone().open_stream(&destination()?, drop).await?;
        loop {
            if let (CMD_PSH, id, _) = next_frame(server).await? {
                return Ok((stream, id));
            }
        }
    }

    #[tokio::test]
    async fn first_stream_sends_the_handshake() -> anyhow::Result<()> {
        let padding = Arc::new(CurrentPadding::default());
        let (session, mut server) = connect_with(&padding).await?;
        let _stream = session.open_stream(&destination()?, drop).await?;

        let mut hash = [0; 32];
        server.read_exact(&mut hash).await?;
        assert_eq!(&hash, Sha256::digest(b"secret").as_slice());
        assert_eq!(server.read_u16().await?, 30);
        server.read_exact(&mut [0; 30]).await?;

        let (cmd, id, data) = next_frame(&mut server).await?;
        assert_eq!((cmd, id), (CMD_SETTINGS, 0));
        let settings = String::from_utf8(data)?;
        assert!(settings.starts_with("v=2\nclient=clash-rs/"));
        assert!(settings.ends_with(padding.get().md5()));

        assert_eq!(next_frame(&mut server).await?, (CMD_SYN, 1, vec![]));
        let mut address = BytesMut::new();
        destination()?.write_buf(&mut address);
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_PSH, 1, address.to_vec())
        );
        Ok(())
    }

    #[tokio::test]
    async fn packets_are_split_and_padded() -> anyhow::Result<()> {
        async fn sent(scheme: &str, payload: &[u8]) -> anyhow::Result<Vec<u8>> {
            let padding = PaddingScheme::parse(scheme.as_bytes())
                .ok_or_else(|| anyhow::anyhow!("invalid scheme"))?;
            let (client, mut server) = duplex(4096);
            let (_read, io) = tokio::io::split(Box::new(client) as AnyStream);
            let mut writer = Writer {
                io,
                padding: Arc::new(padding),
                packets: 1,
            };
            writer.send(payload).await?;
            writer.io.shutdown().await?;
            let mut wire = Vec::new();
            server.read_to_end(&mut wire).await?;
            Ok(wire)
        }
        let waste = |len: usize| -> io::Result<Vec<u8>> {
            Ok(encode_frame(CMD_WASTE, 0, &vec![0; len])?.to_vec())
        };

        // Padded to the size, header included.
        assert_eq!(
            sent("stop=2\n1=20-20", b"abc").await?,
            [b"abc".to_vec(), waste(10)?].concat()
        );
        // No room for a header.
        assert_eq!(sent("stop=2\n1=9-9", b"abc").await?, b"abc");
        // `c` stops once the payload is sent.
        assert_eq!(sent("stop=2\n1=3-3,c,20-20", b"abc").await?, b"abc");
        assert_eq!(
            sent("stop=2\n1=3-3,20-20", b"abc").await?,
            [b"abc".to_vec(), waste(20)?].concat()
        );
        // The rest goes out as it is.
        assert_eq!(sent("stop=2\n1=2-2,c,2-2", b"abcdef").await?, b"abcdef");
        assert_eq!(sent("stop=1\n1=20-20", b"abc").await?, b"abc");
        Ok(())
    }

    #[tokio::test]
    async fn new_sessions_use_the_scheme_from_the_server() -> anyhow::Result<()> {
        let padding = no_padding();
        let (session, mut server) = connect_with(&padding).await?;
        write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, b"stop=1\n0=5-5")
            .await?;
        write_frame(&mut server, CMD_UPDATE_PADDING_SCHEME, 0, b"bad").await?;
        write_frame(&mut server, CMD_ALERT, 0, b"bye").await?;
        session.closed().await;

        let (_session, mut server) = connect_with(&padding).await?;
        server.read_exact(&mut [0; 32]).await?;
        assert_eq!(server.read_u16().await?, 5);
        Ok(())
    }

    #[tokio::test]
    async fn relays_until_the_server_ends_the_stream() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut stream, id) = open(&session, &mut server).await?;
        stream.write_all(b"request").await?;
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_PSH, id, b"request".to_vec())
        );
        write_frame(&mut server, CMD_PSH, id, b"response").await?;
        write_frame(&mut server, CMD_FIN, id, &[]).await?;
        let mut response = Vec::new();
        stream.read_to_end(&mut response).await?;
        assert_eq!(response, b"response");
        drop(stream);

        // It is not answered with a FIN, and the session goes on.
        write_frame(&mut server, CMD_HEART_REQUEST, 0, &[]).await?;
        assert_eq!(
            next_frame(&mut server).await?,
            (CMD_HEART_RESPONSE, 0, vec![])
        );
        assert!(!session.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn unread_data_of_an_ended_stream_does_not_block() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut first, id) = open(&session, &mut server).await?;
        let chunk = vec![0; u16::MAX as usize];
        for _ in 0..=duplex_buffer_size() / chunk.len() {
            write_frame(&mut server, CMD_PSH, id, &chunk).await?;
        }
        first.shutdown().await?;
        assert_eq!(next_frame(&mut server).await?, (CMD_FIN, id, vec![]));

        let (mut second, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_PSH, id, b"ok").await?;
        let mut response = [0; 2];
        second.read_exact(&mut response).await?;
        assert_eq!(&response, b"ok");
        Ok(())
    }

    #[tokio::test]
    async fn refused_stream_ends_but_not_the_session() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (mut stream, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_SYNACK, id, b"refused").await?;
        assert_eq!(stream.read(&mut [0; 1]).await?, 0);
        assert!(!session.is_closed());
        Ok(())
    }

    #[tokio::test]
    async fn session_that_never_answered_is_closed() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        drop(open(&session, &mut server).await?);
        assert_eq!(next_frame(&mut server).await?, (CMD_FIN, 1, vec![]));
        assert!(!session.is_closed(), "the first stream needs no reply");

        drop(open(&session, &mut server).await?);
        session.closed().await;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn opening_a_stream_does_not_wait_forever() -> anyhow::Result<()> {
        let (client, _server) = duplex(40);
        let session =
            Session::connect("test", Box::new(client), "secret", no_padding())
                .await?;
        // The buffer has no room for the frames, and nobody reads it.
        let opened = session.clone().open_stream(&destination()?, drop).await;
        assert!(opened.is_err());
        assert!(session.is_closed());
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn stuck_send_of_an_ended_stream_closes_the_session() -> anyhow::Result<()>
    {
        let (client, mut server) = duplex(256);
        let session =
            Session::connect("test", Box::new(client), "secret", no_padding())
                .await?;
        let mut stream = session.clone().open_stream(&destination()?, drop).await?;
        // More than the connection holds, and nobody reads it.
        stream.write_all(&[0; 1024]).await?;
        tokio::time::sleep(STALL_TIMEOUT * 2).await;
        assert!(!session.is_closed(), "the stream has not ended");
        write_frame(&mut server, CMD_FIN, 1, &[]).await?;
        tokio::time::timeout(STALL_TIMEOUT * 2, session.closed()).await?;
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn heartbeat_replies_do_not_pile_up() -> anyhow::Result<()> {
        let (client, mut server) = duplex(64);
        let _session =
            Session::connect("test", Box::new(client), "secret", no_padding())
                .await?;
        for _ in 0..100 {
            write_frame(&mut server, CMD_HEART_REQUEST, 0, &[]).await?;
        }
        server.read_exact(&mut [0; 34]).await?;
        let mut replies = 0;
        while let Ok(frame) =
            tokio::time::timeout(SYNACK_TIMEOUT, read_frame(&mut server)).await
        {
            assert_eq!(frame?, (CMD_HEART_RESPONSE, 0, vec![]));
            replies += 1;
        }
        assert!((1..20).contains(&replies), "{replies} replies");
        Ok(())
    }

    #[tokio::test(start_paused = true)]
    async fn reused_session_without_a_reply_is_closed() -> anyhow::Result<()> {
        let (session, mut server) = connected().await?;
        let (first, _) = open(&session, &mut server).await?;
        tokio::time::sleep(SYNACK_TIMEOUT * 2).await;
        assert!(!session.is_closed(), "the first stream needs no reply");
        drop(first);

        let (_acked, id) = open(&session, &mut server).await?;
        write_frame(&mut server, CMD_SYNACK, id, &[]).await?;
        tokio::time::sleep(SYNACK_TIMEOUT * 2).await;
        assert!(!session.is_closed());

        let (mut stuck, _) = open(&session, &mut server).await?;
        assert_eq!(stuck.read(&mut [0; 1]).await?, 0);
        assert!(session.is_closed());
        Ok(())
    }
}
