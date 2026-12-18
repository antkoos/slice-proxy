use anyhow::{anyhow, bail, Context, Result};
use serde::Deserialize;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::frame::Target;

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Protocol {
    Tcp,
    Udp,
    #[default]
    Both,
}

impl Protocol {
    fn matches(self, actual: Protocol) -> bool {
        self == Protocol::Both || self == actual
    }
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OutboundConfig {
    pub name: String,
    #[serde(rename = "type")]
    pub kind: OutboundKind,
    pub server: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum OutboundKind {
    Socks5,
}

#[derive(Clone, Debug, Deserialize)]
#[serde(untagged)]
pub enum PortSpec {
    Int(u16),
    Str(String),
}

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RouteConfig {
    pub outbound: String,
    #[serde(default)]
    pub protocol: Protocol,
    #[serde(default)]
    pub domains: Vec<String>,
    #[serde(default)]
    pub ips: Vec<String>,
    #[serde(default)]
    pub ports: Vec<PortSpec>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Outbound {
    Proxy,
    Direct,
    Block,
    Socks5 { server: String },
}

impl Outbound {
    pub fn name(&self) -> &str {
        match self {
            Outbound::Proxy => "proxy",
            Outbound::Direct => "direct",
            Outbound::Block => "block",
            Outbound::Socks5 { .. } => "socks5",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RoutingTable {
    rules: Vec<Rule>,
    default: Outbound,
}

#[derive(Clone, Debug)]
struct Rule {
    outbound: Outbound,
    protocol: Protocol,
    domains: Vec<DomainPattern>,
    ips: Vec<IpNet>,
    ports: Vec<PortRange>,
}

impl RoutingTable {
    pub fn build(
        default: Option<&str>,
        routes: &[RouteConfig],
        outbounds: &[OutboundConfig],
    ) -> Result<Self> {
        let mut named: HashMap<String, Outbound> = HashMap::new();
        for (name, outbound) in [
            ("proxy", Outbound::Proxy),
            ("direct", Outbound::Direct),
            ("block", Outbound::Block),
        ] {
            named.insert(name.to_string(), outbound);
        }
        for ob in outbounds {
            let name = ob.name.trim();
            if name.is_empty() {
                bail!("outbound name must not be empty");
            }
            if name != ob.name {
                bail!("outbound name {:?} has surrounding whitespace", ob.name);
            }
            if named.contains_key(name) {
                bail!("duplicate or reserved outbound name {name:?}");
            }
            if ob.server.trim().is_empty() {
                bail!("socks5 outbound {name:?} requires a non-empty 'server'");
            }
            named.insert(
                name.to_string(),
                Outbound::Socks5 {
                    server: ob.server.clone(),
                },
            );
        }

        let default_name = default.unwrap_or("proxy");
        let default = named
            .get(default_name)
            .cloned()
            .ok_or_else(|| anyhow!("unknown default_outbound {default_name:?}"))?;

        let mut rules = Vec::with_capacity(routes.len());
        for (index, route) in routes.iter().enumerate() {
            let outbound = named.get(&route.outbound).cloned().ok_or_else(|| {
                anyhow!("route {}: unknown outbound {:?}", index + 1, route.outbound)
            })?;
            let domains = route
                .domains
                .iter()
                .map(|p| DomainPattern::parse(p))
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("route {}: invalid domain pattern", index + 1))?;
            let ips = route
                .ips
                .iter()
                .map(|p| IpNet::parse(p))
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("route {}: invalid IP network", index + 1))?;
            let ports = route
                .ports
                .iter()
                .map(|p| PortRange::parse(p))
                .collect::<Result<Vec<_>>>()
                .with_context(|| format!("route {}: invalid port", index + 1))?;
            rules.push(Rule {
                outbound,
                protocol: route.protocol,
                domains,
                ips,
                ports,
            });
        }

        Ok(Self { rules, default })
    }

    pub fn select(&self, target: &Target, protocol: Protocol) -> &Outbound {
        self.rules
            .iter()
            .find(|rule| rule.matches(target, protocol))
            .map(|rule| &rule.outbound)
            .unwrap_or(&self.default)
    }

    pub fn has_direct(&self) -> bool {
        matches!(self.default, Outbound::Direct)
            || self
                .rules
                .iter()
                .any(|rule| matches!(rule.outbound, Outbound::Direct))
    }
}

impl Rule {
    fn matches(&self, target: &Target, protocol: Protocol) -> bool {
        if !self.protocol.matches(protocol) {
            return false;
        }
        let port = target_port(target);
        if !self.ports.is_empty() && !self.ports.iter().any(|range| range.contains(port)) {
            return false;
        }

        let no_target_filters = self.domains.is_empty() && self.ips.is_empty();
        match target {
            Target::Ip(sa) => {
                no_target_filters
                    || self
                        .ips
                        .iter()
                        .any(|net| net.contains(sa.ip().to_canonical()))
            }
            Target::Domain(domain, _) => {
                no_target_filters || self.domains.iter().any(|pat| pat.matches(domain))
            }
        }
    }
}

#[derive(Clone, Debug)]
enum DomainPattern {
    Exact(String),
    Suffix(String),
    Glob(String),
}

impl DomainPattern {
    fn parse(raw: &str) -> Result<Self> {
        let mut pattern = raw.trim().trim_end_matches('.').to_ascii_lowercase();
        if pattern.is_empty() {
            bail!("empty domain pattern");
        }
        if pattern.len() > 253 {
            bail!("domain pattern too long");
        }
        if pattern
            .chars()
            .any(|c| c.is_whitespace() || c == '/' || c == ':' || c == '\\')
        {
            bail!("invalid character in domain pattern {raw:?}");
        }
        if pattern.starts_with('.') {
            pattern.remove(0);
            if pattern.is_empty() || pattern.contains('*') {
                bail!("invalid postfix domain pattern {raw:?}");
            }
            validate_name(&pattern)?;
            return Ok(Self::Suffix(pattern));
        }
        if pattern.contains('*') {
            return Ok(Self::Glob(pattern));
        }
        validate_name(&pattern)?;
        Ok(Self::Exact(pattern))
    }

    fn matches(&self, domain: &str) -> bool {
        let domain = canonical_domain(domain);
        match self {
            Self::Exact(expected) => domain == *expected,
            Self::Suffix(suffix) => {
                domain == *suffix
                    || (domain.len() > suffix.len()
                        && domain.ends_with(suffix)
                        && domain.as_bytes()[domain.len() - suffix.len() - 1] == b'.')
            }
            Self::Glob(pattern) => glob_match(pattern.as_bytes(), domain.as_bytes()),
        }
    }
}

fn validate_name(name: &str) -> Result<()> {
    if name.is_empty() || name.starts_with('.') || name.ends_with('.') || name.contains("..") {
        bail!("invalid domain pattern {name:?}");
    }
    Ok(())
}

fn canonical_domain(domain: &str) -> String {
    domain.trim().trim_end_matches('.').to_ascii_lowercase()
}

/// Full-string glob where `*` matches any run of characters, including dots.
fn glob_match(pattern: &[u8], text: &[u8]) -> bool {
    let (mut p, mut t) = (0usize, 0usize);
    let mut star: Option<usize> = None;
    let mut star_match = 0usize;
    while t < text.len() {
        if p < pattern.len() && pattern[p] == text[t] {
            p += 1;
            t += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            star = Some(p);
            star_match = t;
            p += 1;
        } else if let Some(sp) = star {
            p = sp + 1;
            star_match += 1;
            t = star_match;
        } else {
            return false;
        }
    }
    while p < pattern.len() && pattern[p] == b'*' {
        p += 1;
    }
    p == pattern.len()
}

#[derive(Clone, Copy, Debug)]
struct PortRange {
    start: u16,
    end: u16,
}

impl PortRange {
    fn parse(spec: &PortSpec) -> Result<Self> {
        let text = match spec {
            PortSpec::Int(p) => p.to_string(),
            PortSpec::Str(s) => s.trim().to_string(),
        };
        if text.is_empty() {
            bail!("empty port");
        }
        if let Some((a, b)) = text.split_once('-') {
            let start: u16 = a.trim().parse().context("port range start")?;
            let end: u16 = b.trim().parse().context("port range end")?;
            if start > end {
                bail!("port range {text:?} is reversed");
            }
            Ok(Self { start, end })
        } else {
            let port: u16 = text.parse().context("port")?;
            Ok(Self {
                start: port,
                end: port,
            })
        }
    }

    fn contains(self, port: u16) -> bool {
        port >= self.start && port <= self.end
    }
}

#[derive(Clone, Copy, Debug)]
struct IpNet {
    base: IpAddr,
    prefix: u8,
}

impl IpNet {
    fn parse(raw: &str) -> Result<Self> {
        let raw = raw.trim();
        let (addr, prefix) = match raw.split_once('/') {
            Some((a, p)) => {
                let addr: IpAddr = a.trim().parse().context("IP address")?;
                let prefix: u8 = p.trim().parse().context("prefix length")?;
                (addr, prefix)
            }
            None => {
                let addr: IpAddr = raw.parse().context("IP address")?;
                let prefix = if addr.is_ipv4() { 32 } else { 128 };
                (addr, prefix)
            }
        };
        let addr = addr.to_canonical();
        let max = if addr.is_ipv4() { 32 } else { 128 };
        if prefix > max {
            bail!("prefix /{prefix} is too large for {addr}");
        }
        Ok(Self { base: addr, prefix })
    }

    fn contains(self, ip: IpAddr) -> bool {
        match (self.base, ip) {
            (IpAddr::V4(base), IpAddr::V4(ip)) => {
                let mask = ipv4_mask(self.prefix);
                (u32::from(base) & mask) == (u32::from(ip) & mask)
            }
            (IpAddr::V6(base), IpAddr::V6(ip)) => {
                let mask = ipv6_mask(self.prefix);
                (u128::from(base) & mask) == (u128::from(ip) & mask)
            }
            _ => false,
        }
    }
}

fn ipv4_mask(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn ipv6_mask(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

pub fn target_port(target: &Target) -> u16 {
    match target {
        Target::Ip(sa) => sa.port(),
        Target::Domain(_, port) => *port,
    }
}

/// Reject destinations that should never be reachable through a proxy egress.
pub fn is_non_global(ip: IpAddr) -> bool {
    match ip.to_canonical() {
        IpAddr::V4(ip) => is_non_global_v4(ip),
        IpAddr::V6(ip) => is_non_global_v6(ip),
    }
}

fn is_non_global_v4(ip: Ipv4Addr) -> bool {
    let o = ip.octets();
    o[0] == 0
        || o[0] == 10
        || (o[0] == 100 && (64..=127).contains(&o[1]))
        || o[0] == 127
        || (o[0] == 169 && o[1] == 254)
        || (o[0] == 172 && (16..=31).contains(&o[1]))
        || (o[0] == 192 && o[1] == 0 && o[2] == 0)
        || (o[0] == 192 && o[1] == 0 && o[2] == 2)
        || (o[0] == 192 && o[1] == 168)
        || (o[0] == 198 && (o[1] == 18 || o[1] == 19))
        || (o[0] == 198 && o[1] == 51 && o[2] == 100)
        || (o[0] == 203 && o[1] == 0 && o[2] == 113)
        || o[0] >= 224
}

fn is_non_global_v6(ip: Ipv6Addr) -> bool {
    if ip.is_unspecified() || ip.is_loopback() {
        return true;
    }
    let seg = ip.segments();
    (seg[0] & 0xfe00) == 0xfc00
        || (seg[0] & 0xffc0) == 0xfe80
        || (seg[0] & 0xffc0) == 0xfec0
        || (seg[0] & 0xff00) == 0xff00
        || (seg[0] == 0x2001 && seg[1] == 0x0db8)
}

pub fn target_ip_is_non_global(target: &Target) -> bool {
    match target {
        Target::Ip(sa) => is_non_global(sa.ip()),
        Target::Domain(_, _) => false,
    }
}

pub async fn resolve_public_host(domain: &str, port: u16) -> Result<SocketAddr> {
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((domain, port))
        .await
        .with_context(|| format!("resolve {domain}:{port}"))?
        .collect();
    if addrs.is_empty() {
        bail!("no addresses for {domain}:{port}");
    }
    if addrs.iter().any(|addr| is_non_global(addr.ip())) {
        bail!("{domain}:{port} resolves to a non-global address");
    }
    Ok(canonical_addr(addrs[0]))
}

pub fn canonical_addr(addr: SocketAddr) -> SocketAddr {
    SocketAddr::new(addr.ip().to_canonical(), addr.port())
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use std::str::FromStr;

    fn table(routes: &[RouteConfig]) -> RoutingTable {
        RoutingTable::build(None, routes, &[]).unwrap()
    }

    fn ip(s: &str) -> Target {
        Target::Ip(SocketAddr::from_str(s).unwrap())
    }

    fn route(outbound: &str, domains: &[&str], ips: &[&str], ports: &[&str]) -> RouteConfig {
        RouteConfig {
            outbound: outbound.to_string(),
            protocol: Protocol::Both,
            domains: domains.iter().map(|s| s.to_string()).collect(),
            ips: ips.iter().map(|s| s.to_string()).collect(),
            ports: ports.iter().map(|s| PortSpec::Str(s.to_string())).collect(),
        }
    }

    #[test]
    fn domain_patterns() {
        let exact = DomainPattern::parse("example.com").unwrap();
        assert!(exact.matches("Example.COM."));
        assert!(!exact.matches("www.example.com"));
        let suffix = DomainPattern::parse(".example.com").unwrap();
        assert!(suffix.matches("example.com"));
        assert!(suffix.matches("a.b.example.com"));
        assert!(!suffix.matches("badexample.com"));
        let glob = DomainPattern::parse("*.example.com").unwrap();
        assert!(glob.matches("a.example.com"));
        assert!(glob.matches("a.b.example.com"));
        assert!(!glob.matches("example.com"));
        assert!(DomainPattern::parse("track*.example.com")
            .unwrap()
            .matches("tracker.example.com"));
    }

    #[test]
    fn ip_networks_and_ports() {
        let net = IpNet::parse("10.0.0.0/8").unwrap();
        assert!(net.contains(IpAddr::from_str("10.1.2.3").unwrap()));
        assert!(!net.contains(IpAddr::from_str("11.1.2.3").unwrap()));
        let net6 = IpNet::parse("2001:db8::/32").unwrap();
        assert!(net6.contains(IpAddr::from_str("2001:db8::1").unwrap()));
        assert!(!net6.contains(IpAddr::from_str("2001:db9::1").unwrap()));
        let range = PortRange::parse(&PortSpec::Str("8000-8100".to_string())).unwrap();
        assert!(range.contains(8000));
        assert!(range.contains(8100));
        assert!(!range.contains(8101));
    }

    #[test]
    fn first_match_and_target_families() {
        let t = table(&[
            route("direct", &[".lan"], &[], &[]),
            route("block", &[], &["192.168.0.0/16"], &[]),
            route("proxy", &[], &[], &["443"]),
        ]);
        assert_eq!(
            t.select(&Target::Domain("printer.lan".into(), 80), Protocol::Tcp),
            &Outbound::Direct
        );
        assert_eq!(
            t.select(&ip("192.168.1.2:80"), Protocol::Tcp),
            &Outbound::Block
        );
        assert_eq!(
            t.select(&ip("1.1.1.1:443"), Protocol::Tcp),
            &Outbound::Proxy
        );
        assert_eq!(
            t.select(&Target::Domain("example.com".into(), 443), Protocol::Udp),
            &Outbound::Proxy
        );
    }

    #[test]
    fn protocol_and_combined_selectors() {
        let mut r = route("direct", &[".local"], &["10.0.0.0/8"], &[]);
        r.protocol = Protocol::Udp;
        let t = table(&[r]);
        assert_eq!(
            t.select(&Target::Domain("x.local".into(), 53), Protocol::Udp),
            &Outbound::Direct
        );
        assert_eq!(
            t.select(&Target::Domain("x.local".into(), 53), Protocol::Tcp),
            &Outbound::Proxy
        );
        assert_eq!(
            t.select(&ip("10.1.2.3:53"), Protocol::Udp),
            &Outbound::Direct
        );
    }

    #[test]
    fn non_global_ranges() {
        for s in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.1.1",
            "100.64.0.1",
            "224.0.0.1",
            "0.0.0.0",
            "::1",
            "fc00::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(is_non_global(IpAddr::from_str(s).unwrap()), "{s}");
        }
        for s in ["1.1.1.1", "8.8.8.8", "2001:4860:4860::8888"] {
            assert!(!is_non_global(IpAddr::from_str(s).unwrap()), "{s}");
        }
    }
}
