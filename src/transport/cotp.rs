//! RFC 1006 TPKT + ISO 8073 COTP (CR/CC/DT) transport layer over any async stream.
//!
//! Generic over `S: AsyncRead + AsyncWrite + Unpin + Send` (defaulting to `TcpStream`)
//! so both production TCP sockets and in-process `tokio::io::duplex` mock PLCs share the
//! exact same framing, COTP handshake, and negotiated TPDU-size logic.

use crate::error::{Result, S7Error};
use bytes::{Buf, BufMut, BytesMut};
use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::net::TcpStream;

pub const TPKT_VERSION: u8 = 0x03;
pub const COTP_PDU_CR: u8 = 0xE0;
pub const COTP_PDU_CC: u8 = 0xD0;
pub const COTP_PDU_DR: u8 = 0x80;
pub const COTP_PDU_DT: u8 = 0xF0;
pub const TPKT_COTP_DT_HEADER_LEN: usize = 7;

/// Negotiated COTP Connection Confirm metadata.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CotpConnectConfirm {
    pub src_ref: u16,
    pub dst_ref: u16,
    pub tpdu_size: usize,
}

/// Build a standard Siemens S7CommPlus COTP Connection Request (CR) packet.
///
/// Matches the wire bytes sent to S7-1200/1500 (`local_tsap = 0x0600`, `remote_tsap = b"SIMATIC-ROOT-HMI"`).
pub fn build_cotp_cr(local_tsap: u16, remote_tsap: &[u8]) -> BytesMut {
    let total_len = 20 + remote_tsap.len();
    let cotp_len = 15 + remote_tsap.len();
    let mut buf = BytesMut::with_capacity(total_len);
    // TPKT header
    buf.put_u8(TPKT_VERSION);
    buf.put_u8(0x00);
    buf.put_u16(total_len as u16);
    // COTP CR header
    buf.put_u8(cotp_len as u8);
    buf.put_u8(COTP_PDU_CR);
    buf.put_u16(0x0000); // dst ref
    buf.put_u16(0x0001); // src ref
    buf.put_u8(0x00); // class + options
    buf.put_u8(0xC0); // TPDU size parameter
    buf.put_u8(0x01);
    buf.put_u8(0x0A); // 1024 bytes (2^10)
    buf.put_u8(0xC1); // Src TSAP
    buf.put_u8(0x02);
    buf.put_u16(local_tsap);
    buf.put_u8(0xC2); // Dst TSAP
    buf.put_u8(remote_tsap.len() as u8);
    buf.put_slice(remote_tsap);
    buf
}

/// Validate a COTP Connection Confirm (CC) frame and extract `(src_ref, dst_ref)` plus negotiated TPDU size.
pub fn parse_cotp_cc_info(frame: &[u8]) -> Result<CotpConnectConfirm> {
    if frame.len() < 11 {
        return Err(S7Error::Cotp(format!(
            "COTP CC frame too short: {} bytes",
            frame.len()
        )));
    }
    if frame[0] != TPKT_VERSION || frame[1] != 0x00 {
        return Err(S7Error::Cotp("invalid TPKT header in COTP CC".into()));
    }
    let tpkt_len = u16::from_be_bytes([frame[2], frame[3]]) as usize;
    if tpkt_len != frame.len() {
        return Err(S7Error::Cotp(format!(
            "TPKT length mismatch: header={tpkt_len}, actual={}",
            frame.len()
        )));
    }
    if frame[5] == COTP_PDU_DR {
        return Err(S7Error::Cotp(
            "PLC sent COTP Disconnect Request (DR)".into(),
        ));
    }
    if frame[5] != COTP_PDU_CC {
        return Err(S7Error::Cotp(format!(
            "expected COTP CC (0xD0), got 0x{:02X}",
            frame[5]
        )));
    }
    let dst_ref = u16::from_be_bytes([frame[6], frame[7]]);
    let src_ref = u16::from_be_bytes([frame[8], frame[9]]);

    // Walk variable COTP CC parameters (starting at byte 11) to discover negotiated TPDU size (0xC0).
    let mut tpdu_size = 1024usize;
    let cotp_end = (5 + usize::from(frame[4])).min(frame.len());
    let mut pos = 11usize;
    while pos + 2 <= cotp_end {
        let code = frame[pos];
        let plen = usize::from(frame[pos + 1]);
        pos += 2;
        if pos + plen > cotp_end {
            break;
        }
        if code == 0xC0 {
            if plen == 1 {
                let exp = frame[pos];
                if (7..=13).contains(&exp) {
                    tpdu_size = 1usize << exp;
                }
            } else if plen == 2 {
                let sz = u16::from_be_bytes([frame[pos], frame[pos + 1]]) as usize;
                if (128..=8192).contains(&sz) {
                    tpdu_size = sz;
                }
            }
        }
        pos += plen;
    }

    Ok(CotpConnectConfirm {
        src_ref,
        dst_ref,
        tpdu_size,
    })
}

/// Validate a COTP Connection Confirm (CC) frame and extract `(src_ref, dst_ref)`.
pub fn parse_cotp_cc(frame: &[u8]) -> Result<(u16, u16)> {
    let info = parse_cotp_cc_info(frame)?;
    Ok((info.src_ref, info.dst_ref))
}

/// Wrap raw payload bytes in a TPKT + COTP DT header (`03 00 <len_be16> 02 F0 80`).
pub fn wrap_cotp_dt(payload: &[u8]) -> BytesMut {
    let total = payload.len() + TPKT_COTP_DT_HEADER_LEN;
    let mut buf = BytesMut::with_capacity(total);
    buf.put_u8(TPKT_VERSION);
    buf.put_u8(0x00);
    buf.put_u16(total as u16);
    buf.put_u8(0x02);
    buf.put_u8(COTP_PDU_DT);
    buf.put_u8(0x80);
    buf.put_slice(payload);
    buf
}

/// Async ISO-on-TCP (TPKT + COTP DT) stream.
///
/// Supports both explicit packet-oriented `send_dt` / `recv_dt` (used for plain V1,
/// V3 SessionKey CSI, pre-TLS `InitSsl`, and `rustls` COTP record framing) and
/// byte-stream `AsyncRead` / `AsyncWrite`.
pub struct CotpStream<S = TcpStream> {
    inner: S,
    /// Buffered unwrapped COTP DT payload bytes awaiting `poll_read`.
    read_payload: BytesMut,
    /// Raw TCP read accumulator for partial TPKT frames.
    raw_read: BytesMut,
    /// Framed TPKT+COTP DT bytes pending write in `poll_write`.
    raw_write: BytesMut,
    /// Negotiated TPDU size (default 1024).
    tpdu_size: usize,
    /// Max payload per single COTP DT frame when used as a byte stream.
    max_dt_payload: usize,
}

impl<S> CotpStream<S> {
    pub fn new(inner: S) -> Self {
        Self {
            inner,
            read_payload: BytesMut::with_capacity(4096),
            raw_read: BytesMut::with_capacity(4096),
            raw_write: BytesMut::with_capacity(2048),
            tpdu_size: 1024,
            max_dt_payload: 1017, // 1024 - 7 TPKT/COTP header
        }
    }

    pub fn tpdu_size(&self) -> usize {
        self.tpdu_size
    }

    pub fn into_inner(self) -> S {
        self.inner
    }

    /// Try to extract one or more complete TPKT+COTP DT frames from `self.raw_read` into `self.read_payload`.
    fn drain_complete_tpkt(&mut self) -> io::Result<()> {
        while self.raw_read.len() >= 4 {
            if self.raw_read[0] != TPKT_VERSION {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid TPKT version 0x{:02X}", self.raw_read[0]),
                ));
            }
            let total_len = u16::from_be_bytes([self.raw_read[2], self.raw_read[3]]) as usize;
            if total_len < TPKT_COTP_DT_HEADER_LEN {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidData,
                    format!("invalid TPKT length {total_len}"),
                ));
            }
            if self.raw_read.len() < total_len {
                break;
            }
            let pkt = self.raw_read.split_to(total_len);
            // Silently ignore empty 7-byte COTP DT keepalives (`03 00 00 07 02 F0 00`).
            if total_len > TPKT_COTP_DT_HEADER_LEN {
                self.read_payload
                    .extend_from_slice(&pkt[TPKT_COTP_DT_HEADER_LEN..]);
            }
        }
        Ok(())
    }
}

impl<S: AsyncRead + AsyncWrite + Unpin> CotpStream<S> {
    /// Perform the COTP CR / CC handshake on an already-connected async stream.
    pub async fn handshake(&mut self, local_tsap: u16, remote_tsap: &[u8]) -> Result<(u16, u16)> {
        let cr = build_cotp_cr(local_tsap, remote_tsap);
        self.inner.write_all(&cr).await?;
        self.inner.flush().await?;

        let mut hdr = [0u8; 4];
        self.inner.read_exact(&mut hdr).await?;
        if hdr[0] != TPKT_VERSION {
            return Err(S7Error::Cotp(format!("bad TPKT magic 0x{:02X}", hdr[0])));
        }
        let total_len = u16::from_be_bytes([hdr[2], hdr[3]]) as usize;
        if total_len < 11 {
            return Err(S7Error::Cotp(format!("COTP CC too short: {total_len}")));
        }
        let mut full = vec![0u8; total_len];
        full[..4].copy_from_slice(&hdr);
        self.inner.read_exact(&mut full[4..]).await?;
        let cc = parse_cotp_cc_info(&full)?;
        self.tpdu_size = cc.tpdu_size;
        self.max_dt_payload = cc.tpdu_size.saturating_sub(TPKT_COTP_DT_HEADER_LEN).max(64);
        Ok((cc.src_ref, cc.dst_ref))
    }

    /// Send one complete COTP DT packet.
    pub async fn send_dt(&mut self, payload: &[u8]) -> Result<()> {
        let frame = wrap_cotp_dt(payload);
        self.inner.write_all(&frame).await?;
        self.inner.flush().await?;
        Ok(())
    }

    /// Receive one complete COTP DT payload (skipping zero-payload keepalive DT frames).
    ///
    /// Cancel-safe: partial TCP reads are retained in `self.raw_read` across cancelled
    /// `tokio::select!` or timeout polls so no TPKT/COTP frame boundary is ever lost.
    pub async fn recv_dt(&mut self) -> Result<Vec<u8>> {
        loop {
            if self.raw_read.len() >= 4 {
                if self.raw_read[0] != TPKT_VERSION {
                    return Err(S7Error::Cotp(format!(
                        "bad TPKT magic 0x{:02X}",
                        self.raw_read[0]
                    )));
                }
                let total_len = u16::from_be_bytes([self.raw_read[2], self.raw_read[3]]) as usize;
                if total_len < TPKT_COTP_DT_HEADER_LEN {
                    return Err(S7Error::Cotp(format!("TPKT length too small: {total_len}")));
                }
                if self.raw_read.len() >= total_len {
                    let pkt = self.raw_read.split_to(total_len);
                    let cotp_len = pkt[4];
                    let cotp_pdu = pkt[5];
                    if cotp_pdu == COTP_PDU_DR {
                        return Err(S7Error::Cotp(
                            "PLC sent COTP Disconnect Request (DR)".into(),
                        ));
                    }
                    if cotp_len != 0x02 || cotp_pdu != COTP_PDU_DT {
                        return Err(S7Error::Cotp(format!(
                            "expected COTP DT (02 F0), got {cotp_len:02X} {cotp_pdu:02X}"
                        )));
                    }
                    if total_len == TPKT_COTP_DT_HEADER_LEN {
                        continue;
                    }
                    return Ok(pkt[TPKT_COTP_DT_HEADER_LEN..].to_vec());
                }
            }

            if self.raw_read.capacity() - self.raw_read.len() < 4096 {
                self.raw_read.reserve(4096);
            }
            let n = self.inner.read_buf(&mut self.raw_read).await?;
            if n == 0 {
                return Err(S7Error::Io(io::Error::new(
                    io::ErrorKind::UnexpectedEof,
                    "COTP peer closed connection",
                )));
            }
        }
    }
}

impl<S: AsyncRead + Unpin> AsyncRead for CotpStream<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = &mut *self;
        loop {
            if !this.read_payload.is_empty() {
                let take = this.read_payload.len().min(buf.remaining());
                buf.put_slice(&this.read_payload.split_to(take));
                return Poll::Ready(Ok(()));
            }

            let mut tmp = [0u8; 4096];
            let mut rbuf = ReadBuf::new(&mut tmp);
            match Pin::new(&mut this.inner).poll_read(cx, &mut rbuf) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(())) => {
                    let n = rbuf.filled().len();
                    if n == 0 {
                        return Poll::Ready(Ok(()));
                    }
                    this.raw_read.extend_from_slice(rbuf.filled());
                    if let Err(e) = this.drain_complete_tpkt() {
                        return Poll::Ready(Err(e));
                    }
                }
            }
        }
    }
}

impl<S: AsyncWrite + Unpin> AsyncWrite for CotpStream<S> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = &mut *self;

        while !this.raw_write.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_write) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "COTP write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_write.advance(n),
            }
        }

        if buf.is_empty() {
            return Poll::Ready(Ok(0));
        }

        let take = buf.len().min(this.max_dt_payload);
        let framed = wrap_cotp_dt(&buf[..take]);
        this.raw_write.extend_from_slice(&framed);

        while !this.raw_write.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_write) {
                Poll::Pending => break,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "COTP write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_write.advance(n),
            }
        }

        Poll::Ready(Ok(take))
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = &mut *self;
        while !this.raw_write.is_empty() {
            match Pin::new(&mut this.inner).poll_write(cx, &this.raw_write) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
                Poll::Ready(Ok(0)) => {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::WriteZero,
                        "COTP flush write zero",
                    )))
                }
                Poll::Ready(Ok(n)) => this.raw_write.advance(n),
            }
        }
        Pin::new(&mut this.inner).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.as_mut().poll_flush(cx) {
            Poll::Pending => return Poll::Pending,
            Poll::Ready(Err(e)) => return Poll::Ready(Err(e)),
            Poll::Ready(Ok(())) => {}
        }
        Pin::new(&mut self.inner).poll_shutdown(cx)
    }
}
