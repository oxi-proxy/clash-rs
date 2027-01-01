use std::{
    cell::UnsafeCell,
    sync::atomic::{AtomicUsize, Ordering},
};

pub struct LockFreeRingBuffer {
    buffer: Box<[UnsafeCell<u8>]>,
    capacity: usize,
    write_pos: AtomicUsize, // Only TCP thread writes
    read_pos: AtomicUsize,  // Only app thread reads
}

unsafe impl Send for LockFreeRingBuffer {}
unsafe impl Sync for LockFreeRingBuffer {}

impl LockFreeRingBuffer {
    pub fn new(capacity: usize) -> Self {
        let mut storage = Vec::with_capacity(capacity);
        storage.resize_with(capacity, || UnsafeCell::new(0));
        Self {
            buffer: storage.into_boxed_slice(),
            capacity,
            write_pos: AtomicUsize::new(0),
            read_pos: AtomicUsize::new(0),
        }
    }

    // TCP thread calls this (single producer)
    pub fn enqueue_slice(&self, data: &[u8]) -> usize {
        let write_pos = self.write_pos.load(Ordering::Relaxed);
        let read_pos = self.read_pos.load(Ordering::Acquire);

        // Calculate available space
        let available = if read_pos <= write_pos {
            self.capacity - write_pos + read_pos - 1
        } else {
            read_pos - write_pos - 1
        };

        let to_write = std::cmp::min(data.len(), available);
        if to_write == 0 {
            return 0;
        }

        unsafe {
            let base = UnsafeCell::raw_get(self.buffer.as_ptr());

            // Handle wrap-around using strictly disjoint sub-slices.
            if write_pos + to_write <= self.capacity {
                std::slice::from_raw_parts_mut(base.add(write_pos), to_write)
                    .copy_from_slice(&data[..to_write]);
            } else {
                let first_part = self.capacity - write_pos;
                std::slice::from_raw_parts_mut(base.add(write_pos), first_part)
                    .copy_from_slice(&data[..first_part]);
                std::slice::from_raw_parts_mut(base, to_write - first_part)
                    .copy_from_slice(&data[first_part..to_write]);
            }
        }

        // Update write position
        let new_write_pos = (write_pos + to_write) % self.capacity;
        self.write_pos.store(new_write_pos, Ordering::Release);

        to_write
    }

    // App thread calls this (single consumer) without zeroing the full
    // destination ReadBuf.
    pub fn dequeue_to_read_buf(&self, dst: &mut tokio::io::ReadBuf<'_>) -> usize {
        let read_pos = self.read_pos.load(Ordering::Relaxed);
        let write_pos = self.write_pos.load(Ordering::Acquire);

        let available = if write_pos >= read_pos {
            write_pos - read_pos
        } else {
            self.capacity - read_pos + write_pos
        };

        let to_read = std::cmp::min(dst.remaining(), available);
        if to_read == 0 {
            return 0;
        }

        unsafe {
            let base = UnsafeCell::raw_get(self.buffer.as_ptr()).cast_const();
            if read_pos + to_read <= self.capacity {
                dst.put_slice(std::slice::from_raw_parts(
                    base.add(read_pos),
                    to_read,
                ));
            } else {
                let first_part = self.capacity - read_pos;
                dst.put_slice(std::slice::from_raw_parts(
                    base.add(read_pos),
                    first_part,
                ));
                dst.put_slice(std::slice::from_raw_parts(
                    base,
                    to_read - first_part,
                ));
            }
        }

        let new_read_pos = (read_pos + to_read) % self.capacity;
        self.read_pos.store(new_read_pos, Ordering::Release);

        to_read
    }

    // App thread calls this (single consumer)
    pub fn dequeue_slice(&self, buf: &mut [u8]) -> usize {
        let read_pos = self.read_pos.load(Ordering::Relaxed);
        let write_pos = self.write_pos.load(Ordering::Acquire);

        // Calculate available data
        let available = if write_pos >= read_pos {
            write_pos - read_pos
        } else {
            self.capacity - read_pos + write_pos
        };

        let to_read = std::cmp::min(buf.len(), available);
        if to_read == 0 {
            return 0;
        }

        unsafe {
            let base = UnsafeCell::raw_get(self.buffer.as_ptr()).cast_const();

            // Handle wrap-around using strictly disjoint sub-slices.
            if read_pos + to_read <= self.capacity {
                buf[..to_read].copy_from_slice(std::slice::from_raw_parts(
                    base.add(read_pos),
                    to_read,
                ));
            } else {
                let first_part = self.capacity - read_pos;
                buf[..first_part].copy_from_slice(std::slice::from_raw_parts(
                    base.add(read_pos),
                    first_part,
                ));
                buf[first_part..to_read].copy_from_slice(
                    std::slice::from_raw_parts(base, to_read - first_part),
                );
            }
        }

        // Update read position
        let new_read_pos = (read_pos + to_read) % self.capacity;
        self.read_pos.store(new_read_pos, Ordering::Release);

        to_read
    }

    pub fn is_empty(&self) -> bool {
        self.read_pos.load(Ordering::Acquire)
            == self.write_pos.load(Ordering::Acquire)
    }

    pub fn is_full(&self) -> bool {
        let read_pos = self.read_pos.load(Ordering::Acquire);
        let write_pos = self.write_pos.load(Ordering::Acquire);
        ((write_pos + 1) % self.capacity) == read_pos
    }
}

#[cfg(test)]
mod tests {
    use super::LockFreeRingBuffer;
    use std::mem::MaybeUninit;
    use tokio::io::ReadBuf;

    #[test]
    fn dequeue_to_read_buf_handles_wrap_without_zeroing_unfilled() {
        let rb = LockFreeRingBuffer::new(16);
        assert_eq!(rb.enqueue_slice(b"0123456789"), 10);

        let mut storage = [MaybeUninit::<u8>::uninit(); 64];
        let mut out = ReadBuf::uninit(&mut storage);
        assert_eq!(rb.dequeue_to_read_buf(&mut out), 10);
        assert_eq!(out.filled(), b"0123456789");
        // Only the 10 copied bytes should be marked initialized, not 64.
        assert_eq!(out.initialized().len(), 10);

        // Wrap around the 16-byte ring (read_pos=10, write_pos=10).
        assert_eq!(rb.enqueue_slice(b"abcdefghijkl"), 12);
        let mut out2 = ReadBuf::uninit(&mut storage);
        assert_eq!(rb.dequeue_to_read_buf(&mut out2), 12);
        assert_eq!(out2.filled(), b"abcdefghijkl");
        assert_eq!(out2.initialized().len(), 12);
        assert!(rb.is_empty());
    }
}
