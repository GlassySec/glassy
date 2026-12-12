//! syslog delivery for SIEM sinks (Phase C, C7b): RFC 5424 messages over
//! TLS (RFC 5425, port 6514, the default), or plain TCP or UDP only when
//! the sink's URL says so (`tcp://`, `udp://`): UDP is lossy and
//! spoofable. TCP and TLS use octet-counting framing.

use std::io::Write;
use std::net::{TcpStream, ToSocketAddrs, UdpSocket};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use helmlock_core::siem::{self, SecurityEvent};

use crate::sinks::{Outcome, SinkConfig};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tls,
    Tcp,
    Udp,
}

/// `tls://host:6514`, `tcp://host:514`, `udp://host:514`.
pub fn parse_target(url: &str) -> Result<(Transport, String, u16), String> {
    let (scheme, rest) = url
        .split_once("://")
        .ok_or("the syslog URL must be tls://host:port (or tcp:// or udp://)")?;
    let transport = match scheme {
        "tls" => Transport::Tls,
        "tcp" => Transport::Tcp,
        "udp" => Transport::Udp,
        _ => return Err("the syslog URL must start with tls://, tcp:// or udp://".into()),
    };
    let rest = rest.trim_end_matches('/');
    let (host, port) = match rest.rsplit_once(':') {
        Some((h, p)) => (h, p.parse::<u16>().map_err(|_| "bad syslog port")?),
        None => (
            rest,
            if transport == Transport::Tls {
                6514
            } else {
                514
            },
        ),
    };
    if host.is_empty() {
        return Err("the syslog URL has no host".into());
    }
    Ok((transport, host.to_owned(), port))
}

static SEQUENCE: AtomicU64 = AtomicU64::new(0);

fn messages(s: &SinkConfig, events: &[SecurityEvent]) -> Vec<String> {
    let cef = s.syslog_format.as_deref() == Some("cef");
    events
        .iter()
        .map(|e| {
            siem::syslog_5424(
                e,
                s.facility.unwrap_or(16),
                s.hostname.as_deref().unwrap_or("-"),
                SEQUENCE.fetch_add(1, Ordering::Relaxed),
                cef,
            )
        })
        .collect()
}

fn connect(host: &str, port: u16) -> std::io::Result<TcpStream> {
    let addr = (host, port)
        .to_socket_addrs()?
        .next()
        .ok_or(std::io::ErrorKind::NotFound)?;
    let s = TcpStream::connect_timeout(&addr, Duration::from_secs(10))?;
    s.set_write_timeout(Some(Duration::from_secs(10)))?;
    Ok(s)
}

/// Trust the public CAs, or only the CAs in `ca_file` (PEM) for a
/// collector with a private CA.
fn tls_config(ca_file: Option<&std::path::Path>) -> Result<Arc<rustls::ClientConfig>, String> {
    use rustls::pki_types::CertificateDer;
    use rustls::pki_types::pem::PemObject;
    let mut roots = rustls::RootCertStore::empty();
    match ca_file {
        None => roots.extend(webpki_roots::TLS_SERVER_ROOTS.iter().cloned()),
        Some(path) => {
            for cert in CertificateDer::pem_file_iter(path).map_err(|e| format!("ca_file: {e}"))? {
                roots
                    .add(cert.map_err(|e| format!("ca_file: {e}"))?)
                    .map_err(|e| format!("ca_file: {e}"))?;
            }
        }
    }
    // The one crypto provider in the build (ring) is picked automatically.
    let cfg = rustls::ClientConfig::builder()
        .with_root_certificates(roots)
        .with_no_client_auth();
    Ok(Arc::new(cfg))
}

/// Send a batch; the whole batch succeeds or is retried.
pub fn send(s: &SinkConfig, events: &[SecurityEvent]) -> Outcome {
    let (transport, host, port) = match parse_target(s.url.as_deref().unwrap_or("")) {
        Ok(t) => t,
        Err(e) => return Outcome::Config(e),
    };
    let msgs = messages(s, events);
    let r: Result<(), String> = match transport {
        Transport::Udp => (|| {
            let sock = UdpSocket::bind("0.0.0.0:0").map_err(|e| e.to_string())?;
            for m in &msgs {
                sock.send_to(m.as_bytes(), (host.as_str(), port))
                    .map_err(|e| e.to_string())?;
            }
            Ok(())
        })(),
        Transport::Tcp => (|| {
            let mut stream = connect(&host, port).map_err(|e| e.to_string())?;
            for m in &msgs {
                stream
                    .write_all(siem::octet_frame(m).as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            stream.flush().map_err(|e| e.to_string())
        })(),
        Transport::Tls => (|| {
            let name = rustls::pki_types::ServerName::try_from(host.clone())
                .map_err(|e| format!("bad TLS server name: {e}"))?;
            let conn = rustls::ClientConnection::new(tls_config(s.ca_file.as_deref())?, name)
                .map_err(|e| e.to_string())?;
            let tcp = connect(&host, port).map_err(|e| e.to_string())?;
            let mut tls = rustls::StreamOwned::new(conn, tcp);
            for m in &msgs {
                tls.write_all(siem::octet_frame(m).as_bytes())
                    .map_err(|e| e.to_string())?;
            }
            tls.flush().map_err(|e| e.to_string())
        })(),
    };
    match r {
        Ok(()) => Outcome::Ok,
        Err(e) if e.contains("certificate") || e.contains("InvalidCertificate") => {
            Outcome::Config(format!("TLS: {e}"))
        }
        Err(e) => Outcome::Retry(e, None),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn targets() {
        assert_eq!(
            parse_target("tls://siem.example.com"),
            Ok((Transport::Tls, "siem.example.com".into(), 6514))
        );
        assert_eq!(
            parse_target("udp://10.0.0.5:514"),
            Ok((Transport::Udp, "10.0.0.5".into(), 514))
        );
        assert!(parse_target("http://x").is_err());
        assert!(parse_target("tls://:6514").is_err());
    }
}
