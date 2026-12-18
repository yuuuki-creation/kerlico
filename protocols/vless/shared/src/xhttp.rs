//! Request metadata shared by XHTTP clients and listeners.

mod config;

pub use config::{XhttpConfig, XhttpDownload, XhttpMode, XhttpRequest, XhttpRequestKind};

use std::io::{self, ErrorKind, Write};

fn invalid(message: &'static str) -> io::Error {
    io::Error::new(ErrorKind::InvalidData, message)
}

pub struct XhttpBodyWriter<W: Write> {
    inner: W,
}

impl<W: Write> XhttpBodyWriter<W> {
    pub fn new(inner: W, _chunked: bool) -> Self {
        Self { inner }
    }
}

impl<W: Write> Write for XhttpBodyWriter<W> {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.inner.write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.inner.flush()
    }
}
