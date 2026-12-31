//! VMess body framing and encryption, which every byte proxied through a
//! VMess outbound goes through.

use bytes::BytesMut;
use clash_lib::bench::{
    AeadAlgorithm, ChunkDecoder, ChunkEncoder, Frame, VmessCodec,
};
use divan::{Bencher, black_box};

const IV: [u8; 16] = [7; 16];

fn codec(alg: AeadAlgorithm) -> VmessCodec {
    let key: &[u8] = match alg {
        AeadAlgorithm::Aes128Gcm => &[1; 16],
        AeadAlgorithm::Aes256Gcm | AeadAlgorithm::ChaCha20Poly1305 => &[2; 32],
    };
    VmessCodec::loopback(alg, key, &IV).expect("valid key and IV")
}

/// Seals one chunk, then opens it as the reader does.
#[divan::bench(
    args = [AeadAlgorithm::Aes128Gcm, AeadAlgorithm::ChaCha20Poly1305],
    consts = [1024, 16 * 1024 - 20],
)]
fn chunk_round_trip<const PAYLOAD: usize>(bencher: Bencher, alg: AeadAlgorithm) {
    let mut codec = codec(alg);
    assert!(PAYLOAD <= codec.max_payload());
    let payload = vec![0x5a; PAYLOAD];
    let mut buf = BytesMut::with_capacity(PAYLOAD + 64);

    bencher.bench_local(|| {
        buf.clear();
        codec.encode(black_box(&payload), &mut buf).expect("encode");
        let header = codec.header_len();
        let body = codec.body_len(&buf[..header]).expect("valid length");
        assert_eq!(header + body, buf.len());
        match codec.decode(&mut buf).expect("authentic chunk") {
            Frame::Data(range) => black_box(&buf[range]).len(),
            frame => panic!("unexpected frame {frame:?}"),
        }
    });
}
