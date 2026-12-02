use std::{
    net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr},
    sync::Arc,
    time::Duration,
};

use hickory_resolver::{
    TokioResolver,
    lookup::Lookup,
    net::{DnsError, NetError},
    proto::{
        op::ResponseCode,
        rr::{RData, Record, RecordType},
    },
};
use ipnet::IpNet;
use reqwest::{Method, RequestBuilder};
use rustls::{
    ClientConfig, RootCertStore,
    pki_types::{CertificateDer, pem::PemObject},
};
use url::{Host, Url};

use crate::error::{AppError, ErrorKind};

const MAX_CNAME_RECORDS: usize = 8;
const MAX_ADDRESSES: usize = 32;

/// Project-level origin and address policy for outbound destinations.
#[derive(Default)]
pub(crate) struct EgressPolicy {
    /// `None` admits any origin subject to address validation; `Some([])` denies every origin.
    pub origins: Option<Vec<String>>,
    pub ip_allowlist: Vec<IpNet>,
}

#[derive(Clone)]
pub(crate) struct EgressGuard {
    dns: TokioResolver,
    tls: Arc<ClientConfig>,
    timeout: Duration,
    allow_http_loopback: bool,
}

impl EgressGuard {
    pub(crate) fn new(
        timeout: Duration,
        extra_ca_pem: Option<&[u8]>,
        allow_http_loopback: bool,
    ) -> Result<Self, AppError> {
        let mut builder = TokioResolver::builder_tokio().map_err(|cause| {
            AppError::new(ErrorKind::Internal, "load DNS resolver").with_cause(cause)
        })?;
        // A cached CNAME target can hide the alias prefix from Hickory's returned records.
        // Preserve records and bypass this local cache so that the checked chain is complete.
        builder.options_mut().cache_size = 0;
        builder.options_mut().preserve_intermediates = true;
        Self::build(
            builder.build().map_err(|cause| {
                AppError::new(ErrorKind::Internal, "build DNS resolver").with_cause(cause)
            })?,
            timeout,
            extra_ca_pem,
            allow_http_loopback,
        )
    }

    fn build(
        dns: TokioResolver,
        timeout: Duration,
        extra_ca_pem: Option<&[u8]>,
        allow_http_loopback: bool,
    ) -> Result<Self, AppError> {
        let mut roots = RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        if let Some(pem) = extra_ca_pem {
            let mut count = 0;
            for cert in CertificateDer::pem_slice_iter(pem) {
                let cert = cert
                    .map_err(|_| AppError::new(ErrorKind::Invalid, "parse additional egress CA"))?;
                roots
                    .add(cert)
                    .map_err(|_| AppError::new(ErrorKind::Invalid, "load additional egress CA"))?;
                count += 1;
            }
            if count == 0 {
                return Err(AppError::new(
                    ErrorKind::Invalid,
                    "egress CA file has no certificates",
                ));
            }
        }
        let tls = ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::aws_lc_rs::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .map_err(|_| AppError::new(ErrorKind::Internal, "configure egress TLS"))?
        .with_root_certificates(roots)
        .with_no_client_auth();
        Ok(Self {
            dns,
            tls: Arc::new(tls),
            timeout,
            allow_http_loopback,
        })
    }

    /// Return a request for the checked URL only. The caller cannot reuse the pinned client
    /// for arbitrary URLs; redirects must be rejected (or separately passed through this guard).
    pub(crate) async fn request(
        &self,
        method: Method,
        url: Url,
        policy: &EgressPolicy,
    ) -> Result<RequestBuilder, AppError> {
        self.pinned_request(method, url, policy, false).await
    }

    pub(crate) async fn webhook_request(
        &self,
        url: Url,
        policy: &EgressPolicy,
    ) -> Result<RequestBuilder, AppError> {
        self.pinned_request(Method::POST, url, policy, true).await
    }

    async fn pinned_request(
        &self,
        method: Method,
        url: Url,
        policy: &EgressPolicy,
        webhook: bool,
    ) -> Result<RequestBuilder, AppError> {
        let (host, port, local_http, literal) =
            check_url(&url, policy, self.allow_http_loopback && !webhook)?;
        let mut client = reqwest::Client::builder()
            .tls_backend_preconfigured((*self.tls).clone())
            .redirect(reqwest::redirect::Policy::none())
            .no_proxy()
            .timeout(self.timeout);
        if let Some(ip) = literal {
            // An IP-literal URL already fixes the socket address; there is no DNS to pin.
            if webhook {
                check_addresses(std::iter::once(ip), port, &[], false)?;
            }
        } else {
            let networks = if webhook {
                &[][..]
            } else {
                &policy.ip_allowlist
            };
            let addresses = self.resolve(host, port, networks, local_http).await?;
            client = client.resolve_to_addrs(host, &addresses);
        }
        let client = client.build().map_err(|cause| {
            AppError::new(ErrorKind::Internal, "build pinned HTTP client").with_cause(cause)
        })?;
        Ok(client.request(method, url))
    }

    pub(crate) fn tls(&self) -> Arc<ClientConfig> {
        self.tls.clone()
    }

    /// `SMTP` uses the checked socket addresses directly while retaining the requested hostname for TLS.
    pub(crate) async fn resolve_smtp(
        &self,
        host: &str,
        port: u16,
        policy: &EgressPolicy,
    ) -> Result<Vec<SocketAddr>, AppError> {
        self.resolve(host, port, &policy.ip_allowlist, false).await
    }

    async fn resolve(
        &self,
        host: &str,
        port: u16,
        allowlist: &[IpNet],
        local_http: bool,
    ) -> Result<Vec<SocketAddr>, AppError> {
        if !valid_dns_host(host) || port == 0 {
            return Err(blocked("egress requires a DNS hostname and a valid port"));
        }
        // A trailing dot prevents resolver search domains changing the destination.
        let fully_qualified = format!("{}.", host.trim_end_matches('.'));
        let (ipv4, ipv6) = tokio::time::timeout(self.timeout, async {
            tokio::join!(
                self.dns.lookup(fully_qualified.as_str(), RecordType::A),
                self.dns.lookup(fully_qualified.as_str(), RecordType::AAAA),
            )
        })
        .await
        .map_err(|_| {
            AppError::new(ErrorKind::Unavailable, "resolve egress destination")
                .with_detail("deadline elapsed")
        })?;
        vetted_addresses(ipv4, ipv6, port, allowlist, local_http)
    }
}

fn vetted_addresses(
    ipv4: Result<Lookup, NetError>,
    ipv6: Result<Lookup, NetError>,
    port: u16,
    allowlist: &[IpNet],
    local_http: bool,
) -> Result<Vec<SocketAddr>, AppError> {
    // Unlike lookup_ip's dual-stack convenience API, a failure in either family is fatal.
    // Only a definitive NODATA response may contribute zero addresses for a family.
    let ipv4 = lookup_family(ipv4)?;
    let ipv6 = lookup_family(ipv6)?;
    let answers = || {
        [&ipv4, &ipv6]
            .into_iter()
            .filter_map(Option::as_ref)
            .flat_map(Lookup::answers)
    };
    check_cnames(answers())?;
    check_addresses(
        answers().filter_map(|record| match record.data {
            RData::A(ip) => Some(IpAddr::from(*ip)),
            RData::AAAA(ip) => Some(IpAddr::from(*ip)),
            _ => None,
        }),
        port,
        allowlist,
        local_http,
    )
}

fn lookup_family(result: Result<Lookup, NetError>) -> Result<Option<Lookup>, AppError> {
    match result {
        Ok(answer) => Ok(Some(answer)),
        Err(NetError::Dns(DnsError::NoRecordsFound(negative)))
            if negative.response_code == ResponseCode::NoError && negative.soa.is_some() =>
        {
            Ok(None)
        }
        Err(cause) => Err(
            AppError::new(ErrorKind::Unavailable, "resolve egress destination")
                .with_detail("DNS lookup failed")
                .with_cause(cause),
        ),
    }
}

fn blocked(reason: &'static str) -> AppError {
    AppError::new(ErrorKind::Forbidden, reason)
}

fn check_url<'u>(
    url: &'u Url,
    policy: &EgressPolicy,
    allow_http_loopback: bool,
) -> Result<(&'u str, u16, bool, Option<IpAddr>), AppError> {
    let host = url
        .host_str()
        .ok_or_else(|| blocked("invalid egress URL host"))?;
    let literal = match url.host() {
        Some(Host::Ipv4(ip)) => Some(IpAddr::V4(ip)),
        Some(Host::Ipv6(ip)) => Some(IpAddr::V6(ip)),
        _ => None,
    };
    let local_http = url.scheme() == "http"
        && allow_http_loopback
        && literal.map_or_else(
            || host.trim_end_matches('.') == "localhost",
            |ip| ip.is_loopback(),
        );
    if let Some(ip) = literal
        && !local_http
        && !(url.scheme() == "https"
            && !matches!(ip, IpAddr::V6(addr) if addr.to_ipv4_mapped().is_some())
            && policy.ip_allowlist.iter().any(|net| net.contains(&ip)))
    {
        return Err(blocked("egress IP literal not allowlisted"));
    }
    if !(url.scheme() == "https" || local_http)
        || !url.username().is_empty()
        || url.password().is_some()
        || url.fragment().is_some()
    {
        return Err(blocked("invalid egress URL"));
    }
    if policy
        .origins
        .as_ref()
        .is_some_and(|origins| !origins.contains(&url.origin().ascii_serialization()))
    {
        return Err(blocked("egress origin not allowlisted"));
    }
    let port = url
        .port_or_known_default()
        .ok_or_else(|| blocked("invalid egress port"))?;
    if port == 0 {
        return Err(blocked("invalid egress port"));
    }
    Ok((host, port, local_http, literal))
}

fn valid_dns_host(host: &str) -> bool {
    let host = host.strip_suffix('.').unwrap_or(host);
    host.len() <= 253
        && host.parse::<IpAddr>().is_err()
        && host.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|byte| byte.is_ascii_alphanumeric() || byte == b'-')
        })
}

fn check_cnames<'a>(records: impl IntoIterator<Item = &'a Record>) -> Result<(), AppError> {
    // Hickory limits recursive lookups; this separately bounds chains delivered in one DNS answer.
    let mut aliases = std::collections::BTreeMap::new();
    for record in records {
        if let RData::CNAME(target) = &record.data {
            if let Some(previous) = aliases.insert(&record.name, &target.0)
                && previous != &target.0
            {
                return Err(blocked("ambiguous egress CNAME"));
            }
            if aliases.len() > MAX_CNAME_RECORDS || !valid_dns_host(&target.0.to_ascii()) {
                return Err(blocked("unacceptable egress CNAME chain"));
            }
        }
    }
    for mut name in aliases.keys().copied() {
        for hops in 0..=MAX_CNAME_RECORDS {
            let Some(next) = aliases.get(name) else {
                break;
            };
            if hops == MAX_CNAME_RECORDS {
                return Err(blocked("cyclic egress CNAME chain"));
            }
            name = next;
        }
    }
    Ok(())
}

fn check_addresses(
    addresses: impl Iterator<Item = IpAddr>,
    port: u16,
    allowlist: &[IpNet],
    local_http: bool,
) -> Result<Vec<SocketAddr>, AppError> {
    let mut checked = Vec::new();
    for address in addresses {
        let mapped = match address {
            IpAddr::V6(addr) => addr.to_ipv4_mapped(),
            IpAddr::V4(_) => None,
        };
        let canonical = mapped.map_or(address, IpAddr::V4);
        let allowed = if local_http {
            mapped.is_none() && canonical.is_loopback()
        } else {
            let public = mapped.is_none()
                && match canonical {
                    IpAddr::V4(ip) => public_v4(ip),
                    IpAddr::V6(ip) => public_v6(ip),
                };
            public || allowlist.iter().any(|network| network.contains(&canonical))
        };
        if !allowed {
            return Err(blocked("DNS returned a blocked egress address"));
        }
        let address = SocketAddr::new(canonical, port);
        if !checked.contains(&address) {
            checked.push(address);
        }
        if checked.len() > MAX_ADDRESSES {
            return Err(blocked("too many egress addresses"));
        }
    }
    if checked.is_empty() {
        return Err(AppError::new(
            ErrorKind::Unavailable,
            "no usable DNS address",
        ));
    }
    Ok(checked)
}

fn public_v4(ip: Ipv4Addr) -> bool {
    let [a, b, c, _] = ip.octets();
    !ip.is_private()
        && !ip.is_loopback()
        && !ip.is_link_local()
        && !ip.is_documentation()
        && !matches!(
            (a, b, c),
            (0 | 224..=255, _, _)
                | (100, 64..=127, _)
                | (192, 0, 0)
                | (192, 88, 99)
                | (198, 18..=19, _)
                | (168, 63, 129)
        )
}

fn public_v6(ip: Ipv6Addr) -> bool {
    let [a, b, ..] = ip.segments();
    // Only global unicast; no IPv4 transition forms, local/metadata, or reserved/documentation space.
    a & 0xe000 == 0x2000 && !matches!((a, b), (0x2001, 0..=0x1ff | 0x0db8) | (0x2002 | 0x3fff, _))
}

#[cfg(test)]
mod tests {
    use super::*;
    use hickory_resolver::proto::rr::{Name, rdata::CNAME};

    #[test]
    fn a_successful_address_family_cannot_mask_failure_of_the_other() {
        use hickory_resolver::{
            net::NoRecords,
            proto::{op::Query, rr::rdata::SOA},
        };
        let name = Name::from_ascii("example.com.").unwrap();
        let answer = || {
            Lookup::from_rdata(
                Query::query(name.clone(), RecordType::A),
                RData::A("8.8.8.8".parse::<Ipv4Addr>().unwrap().into()),
            )
        };
        let negative = |code| NoRecords::new(Query::query(name.clone(), RecordType::AAAA), code);
        assert!(
            vetted_addresses(
                Ok(answer()),
                Err(negative(ResponseCode::ServFail).into()),
                443,
                &[],
                false
            )
            .is_err()
        );
        assert!(
            vetted_addresses(
                Ok(answer()),
                Err(negative(ResponseCode::NoError).into()),
                443,
                &[],
                false
            )
            .is_err()
        );
        let mut absent = negative(ResponseCode::NoError);
        absent.soa = Some(Box::new(Record::from_rdata(
            name.clone(),
            60,
            SOA::new(name.clone(), name.clone(), 1, 60, 60, 60, 60),
        )));
        assert_eq!(
            vetted_addresses(Ok(answer()), Err(absent.into()), 443, &[], false).unwrap(),
            ["8.8.8.8:443".parse().unwrap()]
        );
    }

    #[tokio::test]
    async fn development_loopback_is_explicit_and_does_not_follow_http_redirects() {
        use axum::{Router, response::Redirect, routing::get};
        use std::sync::atomic::{AtomicUsize, Ordering};
        let listener = tokio::net::TcpListener::bind((Ipv4Addr::LOCALHOST, 0))
            .await
            .unwrap();
        let port = listener.local_addr().unwrap().port();
        let hit = Arc::new(AtomicUsize::new(0));
        let redirect_target = hit.clone();
        let app = Router::new()
            .route("/", get(|| async { Redirect::to("/never") }))
            .route(
                "/never",
                get(move || async move {
                    redirect_target.fetch_add(1, Ordering::Relaxed);
                }),
            );
        let server = tokio::spawn(async move { axum::serve(listener, app).await });
        let url = Url::parse(&format!("http://localhost:{port}/")).unwrap();
        let policy = EgressPolicy::default();
        let timeout = Duration::from_secs(3);
        assert!(
            EgressGuard::new(timeout, None, false)
                .unwrap()
                .request(Method::GET, url.clone(), &policy)
                .await
                .is_err()
        );
        let response = EgressGuard::new(timeout, None, true)
            .unwrap()
            .request(Method::GET, url, &policy)
            .await
            .unwrap()
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), reqwest::StatusCode::SEE_OTHER);
        assert_eq!(hit.load(Ordering::Relaxed), 0);
        server.abort();
    }

    #[tokio::test]
    async fn permits_explicit_provider_literals_but_rejects_local_webhook_destinations() {
        let policy = EgressPolicy {
            ip_allowlist: vec![
                "10.20.0.0/16".parse().unwrap(),
                "127.0.0.0/8".parse().unwrap(),
                "::ffff:0:0/96".parse().unwrap(),
            ],
            ..EgressPolicy::default()
        };
        let guard = EgressGuard::new(Duration::from_secs(1), None, true).unwrap();
        for url in [
            "http://127.0.0.1/",
            "https://127.0.0.1/",
            "https://10.20.0.4/",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(
                guard
                    .request(Method::GET, url.clone(), &policy)
                    .await
                    .is_ok()
            );
            assert!(guard.webhook_request(url, &policy).await.is_err());
        }
        for url in [
            "https://10.21.0.4/",
            "https://[::ffff:10.20.0.4]/",
            "http://10.20.0.4/",
        ] {
            let url = Url::parse(url).unwrap();
            assert!(guard.request(Method::GET, url, &policy).await.is_err());
        }
    }

    #[test]
    fn rejects_literal_credentials_and_non_https_urls() {
        for url in [
            "https://127.0.0.1/",
            "https://2130706433/",
            "https://[::1]/",
            "https://example.com/#fragment",
            "https://u:p@example.com",
            "http://example.com",
            "http://localhost",
        ] {
            assert!(
                check_url(&Url::parse(url).unwrap(), &EgressPolicy::default(), false).is_err(),
                "{url}"
            );
        }
        assert!(
            check_url(
                &Url::parse("http://localhost:18080").unwrap(),
                &EgressPolicy::default(),
                true
            )
            .unwrap()
            .2
        );
        let policy = EgressPolicy {
            origins: Some(vec!["https://example.com".into()]),
            ..EgressPolicy::default()
        };
        assert!(
            check_url(
                &Url::parse("https://example.com/resource").unwrap(),
                &policy,
                false
            )
            .is_ok()
        );
        assert!(
            check_url(
                &Url::parse("https://example.com:8443/resource").unwrap(),
                &policy,
                false
            )
            .is_err()
        );
    }

    #[test]
    fn refuses_mixed_resolutions_and_ipv4_mapped_ipv6_without_explicit_override() {
        for blocked in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "100.100.100.200",
            "168.63.129.16",
            "::1",
            "fc00::1",
            "fe80::1",
            "::ffff:169.254.169.254",
            "::ffff:8.8.8.8",
            "64:ff9b::a00:1",
        ] {
            assert!(
                check_addresses(
                    ["8.8.8.8".parse().unwrap(), blocked.parse().unwrap()].into_iter(),
                    443,
                    &[],
                    false
                )
                .is_err(),
                "{blocked}"
            );
        }
        let allowlist = ["10.0.0.0/24".parse().unwrap()];
        let addresses = check_addresses(
            ["::ffff:10.0.0.1".parse().unwrap()].into_iter(),
            443,
            &allowlist,
            false,
        )
        .unwrap();
        assert_eq!(addresses, ["10.0.0.1:443".parse().unwrap()]);
        assert!(check_addresses(["8.8.8.8".parse().unwrap()].into_iter(), 80, &[], true).is_err());
    }

    #[test]
    fn bounds_cname_depth_without_trusting_the_alias_target_address() {
        let alias = |from: &str, to: &str| {
            Record::from_rdata(
                Name::from_ascii(from).unwrap(),
                60,
                RData::CNAME(CNAME(Name::from_ascii(to).unwrap())),
            )
        };
        let mut chain = (0..MAX_CNAME_RECORDS)
            .map(|i| {
                alias(
                    &format!("host{i}.example."),
                    &format!("host{}.example.", i + 1),
                )
            })
            .collect::<Vec<_>>();
        assert!(check_cnames(&chain).is_ok());
        assert!(
            check_addresses(["127.0.0.1".parse().unwrap()].into_iter(), 443, &[], false).is_err()
        );
        chain.push(alias("host8.example.", "host9.example."));
        assert!(check_cnames(&chain).is_err());
        assert!(
            check_cnames(&[
                alias("a.example.", "b.example."),
                alias("b.example.", "a.example.")
            ])
            .is_err()
        );
    }
}
