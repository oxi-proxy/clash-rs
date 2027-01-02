use std::{collections::HashSet, ops::Range};

const MIN_PORT: u16 = 1025;
const MAX_PORT: u16 = 60000;
const PORT_RANGE: Range<u16> = MIN_PORT..MAX_PORT;

/// The virtual ports in use.
#[derive(Default)]
pub struct PortPool(HashSet<u16>);

impl PortPool {
    /// Takes the first free port from a random one on. An error is returned if
    /// none is available (exhausted max capacity).
    pub fn next(&mut self) -> std::io::Result<u16> {
        let start = rand::random_range(PORT_RANGE);
        (start..MAX_PORT)
            .chain(MIN_PORT..start)
            .find(|port| self.0.insert(*port))
            .ok_or_else(|| {
                std::io::Error::new(
                    std::io::ErrorKind::AddrInUse,
                    "virtual port pool is exhausted",
                )
            })
    }

    pub fn release(&mut self, port: u16) {
        self.0.remove(&port);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hands_out_every_port_once() -> std::io::Result<()> {
        let mut pool = PortPool::default();
        let ports = PORT_RANGE
            .map(|_| pool.next())
            .collect::<Result<HashSet<_>, _>>()?;
        assert_eq!(ports.len(), PORT_RANGE.len());
        assert!(ports.iter().all(|port| PORT_RANGE.contains(port)));
        assert!(pool.next().is_err());
        pool.release(MIN_PORT);
        assert_eq!(pool.next()?, MIN_PORT);
        Ok(())
    }
}
