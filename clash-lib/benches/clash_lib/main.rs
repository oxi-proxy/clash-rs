mod config;
mod geosite;
mod lookup;
mod netstack;
mod protocols;
mod proxy_quality;
mod router;
mod runtime;
mod vmess;

use std::fmt::Display;

/// Fails a benchmark loudly when a fallible fixture or measured step returns an
/// error, since `divan::bench` callbacks must return `()`.
pub(crate) fn ok_or_fail<T, E: Display>(res: Result<T, E>, context: &str) -> T {
    match res {
        Ok(value) => value,
        Err(err) => panic!("{context}: {err}"),
    }
}

fn main() {
    divan::main();
}
