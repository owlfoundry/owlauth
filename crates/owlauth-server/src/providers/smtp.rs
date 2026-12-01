use std::{io, net::SocketAddr, time::Duration};

use async_trait::async_trait;
use base64::{Engine, engine::general_purpose::STANDARD};
use lettre::Message;
use rustls::pki_types::ServerName;
use tokio::{
    io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader},
    net::TcpStream,
    time::timeout,
};
use tokio_rustls::{TlsConnector, client::TlsStream};
use zeroize::Zeroizing;

use super::{
    MailOutcome, MailTransport, SmtpTarget,
    egress::{EgressGuard, EgressPolicy},
};
use crate::error::{AppError, ErrorKind};

const STAGE_TIMEOUT: Duration = Duration::from_secs(4);
const MAX_REPLY_LINE: usize = 8 * 1024;
const MAX_REPLY_LINES: usize = 64;

#[derive(Clone)]
pub(crate) struct SmtpTransport {
    egress: EgressGuard,
    deadline: Duration,
}

impl SmtpTransport {
    pub(crate) const fn new(egress: EgressGuard, deadline: Duration) -> Self {
        Self { egress, deadline }
    }

    async fn send_checked(
        &self,
        target: &SmtpTarget,
        addresses: Vec<SocketAddr>,
        message: &Message,
    ) -> MailOutcome {
        let mut committed = false;
        match timeout(
            self.deadline,
            self.session(target, addresses, message, &mut committed),
        )
        .await
        {
            Ok(Ok(())) => MailOutcome::Sent,
            Ok(Err(Failure::Reply(500..=599))) => MailOutcome::Permanent,
            Ok(Err(Failure::Reply(400..=499))) => MailOutcome::PreDataTransient,
            _ if committed => MailOutcome::PostDataAmbiguous,
            _ => MailOutcome::PreDataTransient,
        }
    }

    async fn session(
        &self,
        target: &SmtpTarget,
        addresses: Vec<SocketAddr>,
        message: &Message,
        committed: &mut bool,
    ) -> Result<(), Failure> {
        let mut connected = None;
        for address in addresses {
            // Give a blackholed first address a bounded share of the overall deadline.
            if let Ok(Ok(socket)) = timeout(
                STAGE_TIMEOUT.min(self.deadline / 4),
                TcpStream::connect(address),
            )
            .await
            {
                connected = Some(socket);
                break;
            }
        }
        let mut stream = BufReader::new(connected.ok_or(Failure::Io)?);
        let connector = TlsConnector::from(self.egress.tls());
        let name = ServerName::try_from(target.hostname.clone()).map_err(|_| Failure::Io)?;
        let mut tls = if target.implicit_tls {
            let mut tls = upgrade(connector, name, stream).await?;
            expect(read_reply(&mut tls).await?, 220)?;
            tls
        } else {
            expect(read_reply(&mut stream).await?, 220)?;
            expect(command(&mut stream, b"EHLO localhost\r\n").await?, 250)?;
            expect(command(&mut stream, b"STARTTLS\r\n").await?, 220)?;
            upgrade(connector, name, stream).await?
        };
        let extensions = expect(command(&mut tls, b"EHLO localhost\r\n").await?, 250)?;
        if let Some((username, password)) = &target.credentials {
            authenticate(&mut tls, &extensions, username, password).await?;
        }
        expect(
            command(
                &mut tls,
                format!("MAIL FROM:<{}>\r\n", target.envelope_from).as_bytes(),
            )
            .await?,
            250,
        )?;
        let recipient = command(
            &mut tls,
            format!("RCPT TO:<{}>\r\n", target.recipient).as_bytes(),
        )
        .await?;
        if !matches!(recipient.code, 250..=252) {
            return Err(Failure::Reply(recipient.code));
        }
        expect(command(&mut tls, b"DATA\r\n").await?, 354)?;
        // Once the complete terminator is written the relay may accept without a reply reaching us.
        let wire = Zeroizing::new(dot_stuff(&message.formatted()));
        stage(tls.write_all(&wire)).await?;
        *committed = true;
        stage(tls.flush()).await?;
        let reply = read_reply(&mut tls).await?;
        if !(200..300).contains(&reply.code) {
            return Err(Failure::Reply(reply.code));
        }
        Ok(())
    }
}

#[async_trait]
impl MailTransport for SmtpTransport {
    async fn send(
        &self,
        target: SmtpTarget,
        message: Message,
        policy: &EgressPolicy,
    ) -> Result<MailOutcome, AppError> {
        if !safe_path(&target.envelope_from) || !safe_path(&target.recipient) {
            return Ok(MailOutcome::Permanent);
        }
        let start = tokio::time::Instant::now();
        let addresses = match timeout(
            self.deadline,
            self.egress
                .resolve_smtp(&target.hostname, target.port, policy),
        )
        .await
        {
            Ok(Ok(addresses)) => addresses,
            Ok(Err(error)) if matches!(error.kind(), ErrorKind::Invalid | ErrorKind::Forbidden) => {
                return Ok(MailOutcome::Permanent);
            }
            _ => return Ok(MailOutcome::PreDataTransient),
        };
        let transport = Self::new(
            self.egress.clone(),
            self.deadline.saturating_sub(start.elapsed()),
        );
        Ok(transport.send_checked(&target, addresses, &message).await)
    }
}

fn safe_path(value: &str) -> bool {
    value
        .bytes()
        .all(|b| b.is_ascii_graphic() && !matches!(b, b'<' | b'>'))
        && value.parse::<lettre::Address>().is_ok()
}

async fn upgrade(
    connector: TlsConnector,
    name: ServerName<'static>,
    stream: BufReader<TcpStream>,
) -> Result<BufReader<TlsStream<TcpStream>>, Failure> {
    // Buffered bytes following the STARTTLS reply would be unauthenticated protocol input.
    if !stream.buffer().is_empty() {
        return Err(Failure::Io);
    }
    let tls = stage(connector.connect(name, stream.into_inner())).await?;
    Ok(BufReader::new(tls))
}

#[derive(Debug)]
enum Failure {
    Io,
    Reply(u16),
}

struct Reply {
    code: u16,
    mechanisms: Vec<String>,
}

fn expect(reply: Reply, code: u16) -> Result<Reply, Failure> {
    if reply.code == code {
        Ok(reply)
    } else {
        Err(Failure::Reply(reply.code))
    }
}

async fn stage<T>(future: impl Future<Output = io::Result<T>>) -> Result<T, Failure> {
    timeout(STAGE_TIMEOUT, future)
        .await
        .map_err(|_| Failure::Io)?
        .map_err(|_| Failure::Io)
}

async fn read_reply<S: AsyncRead + Unpin>(stream: &mut BufReader<S>) -> Result<Reply, Failure> {
    stage(async {
        let mut line = Vec::new();
        let mut reply = Reply {
            code: 0,
            mechanisms: Vec::new(),
        };
        for _ in 0..MAX_REPLY_LINES {
            line.clear();
            // `take` limits allocation even if the peer never terminates a line.
            (&mut *stream)
                .take(MAX_REPLY_LINE as u64)
                .read_until(b'\n', &mut line)
                .await?;
            let invalid = || io::Error::from(io::ErrorKind::InvalidData);
            let rest = line.strip_suffix(b"\r\n").ok_or_else(invalid)?;
            let digits = rest.get(..3).ok_or_else(invalid)?;
            let code: u16 = std::str::from_utf8(digits)
                .ok()
                .and_then(|s| s.parse().ok())
                .filter(|code| (200..600).contains(code))
                .ok_or_else(invalid)?;
            if reply.code != 0 && reply.code != code {
                return Err(invalid());
            }
            reply.code = code;
            if let Some(text) = rest
                .get(4..)
                .and_then(|bytes| std::str::from_utf8(bytes).ok())
            {
                let mut tokens = text.split(|c: char| c.is_ascii_whitespace() || c == '=');
                if tokens
                    .next()
                    .is_some_and(|token| token.eq_ignore_ascii_case("AUTH"))
                {
                    reply.mechanisms.extend(
                        tokens
                            .filter(|s| !s.is_empty())
                            .map(str::to_ascii_uppercase),
                    );
                }
            }
            match rest.get(3) {
                Some(b'-') => (),
                None | Some(b' ') => return Ok(reply),
                _ => return Err(invalid()),
            }
        }
        Err(io::Error::from(io::ErrorKind::InvalidData))
    })
    .await
}

async fn command<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    bytes: &[u8],
) -> Result<Reply, Failure> {
    stage(stream.write_all(bytes)).await?;
    stage(stream.flush()).await?;
    read_reply(stream).await
}

async fn authenticate<S: AsyncRead + AsyncWrite + Unpin>(
    stream: &mut BufReader<S>,
    extensions: &Reply,
    username: &str,
    password: &str,
) -> Result<(), Failure> {
    if extensions.mechanisms.iter().any(|m| m == "PLAIN") {
        let secret = Zeroizing::new(format!("\0{username}\0{password}"));
        let encoded = Zeroizing::new(STANDARD.encode(secret.as_bytes()));
        let request = Zeroizing::new(format!("AUTH PLAIN {}\r\n", *encoded));
        let mut reply = command(stream, request.as_bytes()).await?;
        if reply.code == 334 {
            let request = Zeroizing::new(format!("{}\r\n", *encoded));
            reply = command(stream, request.as_bytes()).await?;
        }
        expect(reply, 235)?;
    } else if extensions.mechanisms.iter().any(|m| m == "LOGIN") {
        expect(command(stream, b"AUTH LOGIN\r\n").await?, 334)?;
        let name = Zeroizing::new(STANDARD.encode(username));
        let request = Zeroizing::new(format!("{}\r\n", *name));
        expect(command(stream, request.as_bytes()).await?, 334)?;
        let secret = Zeroizing::new(STANDARD.encode(password));
        let request = Zeroizing::new(format!("{}\r\n", *secret));
        expect(command(stream, request.as_bytes()).await?, 235)?;
    } else {
        return Err(Failure::Reply(504));
    }
    Ok(())
}

fn dot_stuff(message: &[u8]) -> Vec<u8> {
    let mut wire = Vec::with_capacity(message.len() + 8);
    for line in message.split_inclusive(|b| *b == b'\n') {
        if line.starts_with(b".") {
            wire.push(b'.');
        }
        wire.extend_from_slice(line);
    }
    if !wire.ends_with(b"\r\n") {
        wire.extend_from_slice(b"\r\n");
    }
    wire.extend_from_slice(b".\r\n");
    wire
}

#[cfg(test)]
mod tests {
    use super::*;
    use rustls::{
        ServerConfig,
        pki_types::{CertificateDer, PrivateKeyDer, pem::PemObject},
    };
    use tokio::net::TcpListener;
    use tokio_rustls::TlsAcceptor;

    // Public fixture CA and leaf key for tests only; neither is used outside this module.
    const CA: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIBRzCB7qADAgECAhQZMrmfUacB7Qnr1iRYMhJS2W8Y+jAKBggqhkjOPQQDAjAX
MRUwEwYDVQQDDAxTTVRQIHRlc3QgQ0EwIBcNMjAwMTAxMDAwMDAwWhgPMjEwMDAx
MDEwMDAwMDBaMBcxFTATBgNVBAMMDFNNVFAgdGVzdCBDQTBZMBMGByqGSM49AgEG
CCqGSM49AwEHA0IABPTcCf0OmK3QvrD6k7M++yKi+l6r9RA911g7rosIx2DKSuT7
Qnia7nnQo6PqyqRoGJ3QqLZNe6Nq4llE6ZoO7ZyjFjAUMBIGA1UdEwEB/wQIMAYB
Af8CAQAwCgYIKoZIzj0EAwIDSAAwRQIgfKGhltsrK43chWSV1BZOXOQu9bhytssV
sMnBRFiAHJACIQD7TJ/53lz+lISsSBNqYDVDHpxZJx7ih5ci7DeERIGG/Q==
-----END CERTIFICATE-----
";
    const CERT: &[u8] = br"-----BEGIN CERTIFICATE-----
MIIBaTCCARCgAwIBAgIUIBkGSfCQZYeJy3QV5z3h0MeqWZkwCgYIKoZIzj0EAwIw
FzEVMBMGA1UEAwwMU01UUCB0ZXN0IENBMCAXDTIwMDEwMTAwMDAwMFoYDzIxMDAw
MTAxMDAwMDAwWjAUMRIwEAYDVQQDDAlzbXRwLnRlc3QwWTATBgcqhkjOPQIBBggq
hkjOPQMBBwNCAATmxdfpmEfLxJWB1+3G/nz1Us2HzmXPlvVHfgWKqoGtkubc1a0Y
unqgVk4k6LfAR0rrQbKQH/vIU8feXlQ/aAI8ozswOTAMBgNVHRMBAf8EAjAAMBQG
A1UdEQQNMAuCCXNtdHAudGVzdDATBgNVHSUEDDAKBggrBgEFBQcDATAKBggqhkjO
PQQDAgNHADBEAiAe2eD/bm8I3aUNaXG5vQBO4fM5Q6hVt9C94sy50K+vOwIgAIpc
gu3jIhjS+2JG658odJxlZIGzojtEUfxKEahpcKw=
-----END CERTIFICATE-----
";
    const KEY: &[u8] = br"-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQg+rMR16U7H8eAuhnP
bZvcHBpGiQN6kUcpARniBenKCRGhRANCAATmxdfpmEfLxJWB1+3G/nz1Us2HzmXP
lvVHfgWKqoGtkubc1a0YunqgVk4k6LfAR0rrQbKQH/vIU8feXlQ/aAI8
-----END PRIVATE KEY-----
";

    enum RelayReply {
        BeforeData(&'static [u8]),
        AfterData(Option<&'static [u8]>),
    }

    fn tls_acceptor() -> TlsAcceptor {
        let server = ServerConfig::builder_with_provider(
            rustls::crypto::aws_lc_rs::default_provider().into(),
        )
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(
            vec![CertificateDer::from_pem_slice(CERT).unwrap()],
            PrivateKeyDer::from_pem_slice(KEY).unwrap(),
        )
        .unwrap();
        TlsAcceptor::from(std::sync::Arc::new(server))
    }

    async fn smtp_case(implicit: bool, reply: RelayReply) -> MailOutcome {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let guard = EgressGuard::new(Duration::from_secs(5), Some(CA), false).unwrap();
        let acceptor = tls_acceptor();
        let relay = tokio::spawn(async move {
            let (mut socket, _) = listener.accept().await.unwrap();
            if !implicit {
                socket.write_all(b"220 relay\r\n").await.unwrap();
                let mut stream = BufReader::new(socket);
                exchange(
                    &mut stream,
                    "EHLO localhost",
                    b"250-relay\r\n250 STARTTLS\r\n",
                )
                .await;
                exchange(&mut stream, "STARTTLS", b"220 go ahead\r\n").await;
                socket = stream.into_inner();
            }
            let mut tls = BufReader::new(acceptor.accept(socket).await.unwrap());
            if implicit {
                tls.write_all(b"220 relay\r\n").await.unwrap();
                tls.flush().await.unwrap();
            }
            if implicit {
                exchange(
                    &mut tls,
                    "EHLO localhost",
                    b"250-relay\r\n250 AUTH LOGIN\r\n",
                )
                .await;
                exchange(&mut tls, "AUTH LOGIN", b"334 VXNlcm5hbWU6\r\n").await;
                exchange(&mut tls, "dXNlcg==", b"334 UGFzc3dvcmQ6\r\n").await;
                exchange(&mut tls, "cGFzcw==", b"235 authenticated\r\n").await;
            } else {
                exchange(
                    &mut tls,
                    "EHLO localhost",
                    b"250-relay\r\n250 AUTH PLAIN\r\n",
                )
                .await;
                exchange(
                    &mut tls,
                    "AUTH PLAIN AHVzZXIAcGFzcw==",
                    b"235 authenticated\r\n",
                )
                .await;
            }
            exchange(
                &mut tls,
                "MAIL FROM:<sender@example.com>",
                b"250 accepted\r\n",
            )
            .await;
            exchange(
                &mut tls,
                "RCPT TO:<recipient@example.com>",
                b"250 accepted\r\n",
            )
            .await;
            match reply {
                RelayReply::BeforeData(failure) => exchange(&mut tls, "DATA", failure).await,
                RelayReply::AfterData(after) => {
                    exchange(&mut tls, "DATA", b"354 send message\r\n").await;
                    read_data(&mut tls).await;
                    if let Some(response) = after {
                        tls.write_all(response).await.unwrap();
                        tls.flush().await.unwrap();
                    }
                }
            }
        });
        let target = SmtpTarget {
            hostname: "smtp.test".into(),
            port: address.port(),
            implicit_tls: implicit,
            envelope_from: "sender@example.com".into(),
            recipient: "recipient@example.com".into(),
            credentials: Some(("user".into(), Zeroizing::new("pass".into()))),
        };
        let message = Message::builder()
            .from("sender@example.com".parse().unwrap())
            .to("recipient@example.com".parse().unwrap())
            .body(".proof\r\n".to_owned())
            .unwrap();
        // First address is the unopened IPv6 port; the checked IPv4 address must still work.
        let unavailable = SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, address.port()));
        let outcome = SmtpTransport::new(guard, Duration::from_secs(5))
            .send_checked(&target, vec![unavailable, address], &message)
            .await;
        relay.await.unwrap();
        outcome
    }

    async fn read_data<S: AsyncRead + Unpin>(tls: &mut BufReader<S>) {
        let mut body = Vec::new();
        loop {
            let mut line = Vec::new();
            assert_ne!(tls.read_until(b'\n', &mut line).await.unwrap(), 0);
            if line == b".\r\n" {
                break;
            }
            body.extend_from_slice(&line);
        }
        assert!(String::from_utf8(body).unwrap().contains("\r\n..proof\r\n"));
    }

    async fn exchange<S: AsyncRead + AsyncWrite + Unpin>(
        stream: &mut BufReader<S>,
        expected: &str,
        reply: &[u8],
    ) {
        let mut request = String::new();
        stream.read_line(&mut request).await.unwrap();
        assert_eq!(request.strip_suffix("\r\n"), Some(expected));
        stream.write_all(reply).await.unwrap();
        stream.flush().await.unwrap();
    }

    #[tokio::test]
    async fn smtp_starttls_and_implicit_tls_authenticate_and_deliver() {
        for implicit in [false, true] {
            assert_eq!(
                smtp_case(implicit, RelayReply::AfterData(Some(b"250 queued\r\n"))).await,
                MailOutcome::Sent
            );
        }
    }

    #[tokio::test]
    async fn smtp_classifies_explicit_rejections_and_lost_final_reply() {
        for (reply, expected) in [
            (
                RelayReply::BeforeData(b"451 try later\r\n"),
                MailOutcome::PreDataTransient,
            ),
            (
                RelayReply::BeforeData(b"550 rejected\r\n"),
                MailOutcome::Permanent,
            ),
            (RelayReply::AfterData(None), MailOutcome::PostDataAmbiguous),
            (
                RelayReply::AfterData(Some(b"451 try later\r\n")),
                MailOutcome::PreDataTransient,
            ),
            (
                RelayReply::AfterData(Some(b"550 rejected\r\n")),
                MailOutcome::Permanent,
            ),
        ] {
            assert_eq!(smtp_case(false, reply).await, expected);
        }
    }

    #[tokio::test]
    async fn smtp_reply_lines_are_bounded() {
        let mut reader = BufReader::new(&b"250 hello\r\n"[..]);
        assert_eq!(read_reply(&mut reader).await.unwrap().code, 250);
        let flood = vec![b'x'; MAX_REPLY_LINE + 32];
        let mut reader = BufReader::new(flood.as_slice());
        assert!(matches!(read_reply(&mut reader).await, Err(Failure::Io)));
    }
}
