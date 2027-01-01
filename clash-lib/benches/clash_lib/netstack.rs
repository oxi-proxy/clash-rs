use divan::{Bencher, black_box};
use std::{
    mem::MaybeUninit,
    pin::Pin,
    task::{Context, Poll, Waker},
};
use tokio::io::{AsyncRead, ReadBuf};

// The dispatcher reuses initialized storage. Readers using spare capacity
// instead pass uninitialized storage to the same stream.
#[divan::bench(args = [64, 512, 1500, 16384, 65536], sample_size = 1)]
fn relay_read(bencher: Bencher, size: usize) {
    let mut storage = [0u8; 65536];
    measure(bencher, size, &mut storage, |s| ReadBuf::new(s));
}

#[divan::bench(args = [64, 512, 1500, 16384, 65536], sample_size = 1)]
fn uninitialized_read(bencher: Bencher, size: usize) {
    let mut storage = [MaybeUninit::uninit(); 65536];
    measure(bencher, size, &mut storage, |s| ReadBuf::uninit(s));
}

fn measure<T>(
    bencher: Bencher,
    size: usize,
    storage: &mut [T],
    buffer: impl Fn(&mut [T]) -> ReadBuf<'_>,
) {
    let payload = vec![0x5a; size];
    let mut cx = Context::from_waker(Waker::noop());
    let mut read = |stream: &mut watfaq_netstack::TcpStream| {
        let mut buf = buffer(black_box(storage));
        assert!(matches!(
            Pin::new(stream).poll_read(&mut cx, &mut buf),
            Poll::Ready(Ok(()))
        ));
        black_box(buf.filled()).len()
    };
    assert_eq!(read(&mut watfaq_netstack::buffered_stream(&payload)), size);
    bencher
        .with_inputs(|| watfaq_netstack::buffered_stream(&payload))
        .bench_local_refs(read);
}
