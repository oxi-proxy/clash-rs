//! VMess body framing and encryption, which every byte proxied through a
//! VMess outbound goes through.

use std::io;

use bytes::BytesMut;
use clash_lib::bench::{
    AeadAlgorithm, ChunkDecoder, ChunkEncoder, Frame, VmessCodec,
};
use divan::{Bencher, black_box};

const IV: [u8; 16] = [7; 16];

fn codec(alg: AeadAlgorithm) -> io::Result<VmessCodec> {
    let key: &[u8] = match alg {
        AeadAlgorithm::Aes128Gcm => &[1; 16],
        AeadAlgorithm::Aes256Gcm | AeadAlgorithm::ChaCha20Poly1305 => &[2; 32],
    };
    VmessCodec::loopback(alg, key, &IV)
}

fn round_trip_once(
    codec: &mut VmessCodec,
    payload: &[u8],
    buf: &mut BytesMut,
) -> io::Result<usize> {
    buf.clear();
    codec.encode(black_box(payload), buf)?;
    let header = codec.header_len();
    let body = codec.body_len(&buf[..header])?;
    if header + body != buf.len() {
        return Err(io::Error::other(format!(
            "framed length mismatch: header ({header}) + body ({body}) != {}",
            buf.len()
        )));
    }
    match codec.decode(buf)? {
        Frame::Data(range) => Ok(black_box(&buf[range]).len()),
        frame => Err(io::Error::other(format!("unexpected frame {frame:?}"))),
    }
}

/// Seals one chunk, then opens it as the reader does.
#[divan::bench(
    args = [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305],
    consts = [1024, 16 * 1024 - 20],
)]
fn chunk_round_trip<const PAYLOAD: usize>(bencher: Bencher, alg: AeadAlgorithm) {
    let mut codec = crate::ok_or_fail(codec(alg), "create vmess loopback codec");
    assert!(PAYLOAD <= codec.max_payload());
    let payload = vec![0x5a; PAYLOAD];
    let mut buf = BytesMut::with_capacity(PAYLOAD + 64);

    bencher.bench_local(|| {
        crate::ok_or_fail(
            round_trip_once(&mut codec, &payload, &mut buf),
            "vmess chunk round trip",
        )
    });
}
