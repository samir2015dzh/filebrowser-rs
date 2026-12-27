//! Who is asking, and which addresses may not try passwords any more.
//!
//! Behind a reverse proxy every connection comes from the proxy, so the client's address has to be
//! taken from X-Forwarded-For. Banning the proxy itself would lock everyone out; that is why
//! private addresses are never banned, only slowed down by `Throttle`.

use axum::http::HeaderMap;
use std::collections::HashMap;
use std::net::{IpAddr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Failures further apart than this are not counted together.
const MEMORY: Duration = Duration::from_secs(3600);

#[derive(Clone, Copy)]
struct Net(IpAddr, u8);

impl Net {
    fn parse(s: &str) -> Option<Self> {
        let (ip, bits) = match s.split_once('/') {
            Some((ip, bits)) => (ip.parse::<IpAddr>().ok()?, Some(bits.parse().ok()?)),
            None => (s.parse::<IpAddr>().ok()?, None),
        };
        let max = if ip.is_ipv4() { 32 } else { 128 };
        let bits = bits.unwrap_or(max);
        (bits <= max).then_some(Self(ip, bits))
    }

    fn contains(&self, ip: IpAddr) -> bool {
        match (self.0, ip) {
            (IpAddr::V4(a), IpAddr::V4(b)) => (u32::from(a) ^ u32::from(b)).checked_shr(32 - u32::from(self.1)).unwrap_or(0) == 0,
            (IpAddr::V6(a), IpAddr::V6(b)) => (u128::from(a) ^ u128::from(b)).checked_shr(128 - u32::from(self.1)).unwrap_or(0) == 0,
            _ => false,
        }
    }
}

/// Loopback, home and container networks, carrier NAT (also used by Tailscale) and link-local.
const PRIVATE: &str = "127.0.0.0/8,10.0.0.0/8,172.16.0.0/12,192.168.0.0/16,100.64.0.0/10,169.254.0.0/16,::1,fc00::/7,fe80::/10";

fn nets(list: &str) -> Result<Vec<Net>, String> {
    list.split(',').map(str::trim).filter(|s| !s.is_empty()).map(|s| Net::parse(s).ok_or(format!("无效的地址或网段：{s}"))).collect()
}

#[derive(Clone, PartialEq, Debug)]
pub struct Client {
    /// An IPv4 address, or the /64 network of an IPv6 address: one line usually owns a whole /64.
    pub ip: String,
    /// Private addresses may stand for a proxy or a container gateway, and so for everyone.
    pub private: bool,
    /// The connection carries X-Forwarded-For but comes from an address that is not trusted to set it.
    pub untrusted_proxy: bool,
}

pub struct Guard {
    private: Vec<Net>,
    trusted: Vec<Net>,
    /// Failures before a ban; 0 turns banning off.
    pub tries: u32,
    pub hours: i64,
    fails: Mutex<HashMap<String, (u32, Instant)>>,
}

impl Guard {
    /// `proxies` lists addresses and networks trusted in addition to the private ones.
    pub fn new(proxies: &str, tries: u32, hours: i64) -> Result<Self, String> {
        let private = nets(PRIVATE)?;
        let trusted = private.iter().copied().chain(nets(proxies)?).collect();
        Ok(Self { private, trusted, tries, hours, fails: Default::default() })
    }

    pub fn client(&self, peer: SocketAddr, headers: &HeaderMap) -> Client {
        let within = |nets: &[Net], ip| nets.iter().any(|n| n.contains(ip));
        let mut ip = peer.ip().to_canonical();
        let forwarded: Vec<&str> =
            headers.get_all("x-forwarded-for").iter().filter_map(|v| v.to_str().ok()).flat_map(|v| v.split(',')).collect();
        let untrusted_proxy = !forwarded.is_empty() && !within(&self.trusted, ip);
        // Each proxy appends the address it saw, so only the part right of the first untrusted
        // address is reliable. Everything left of it may be made up by the client.
        for hop in forwarded.iter().rev() {
            if !within(&self.trusted, ip) {
                break;
            }
            let Some(next) = parse_hop(hop) else { break };
            ip = next;
        }
        let private = within(&self.private, ip);
        let ip = match ip {
            IpAddr::V6(v) if !private => format!("{}/64", Ipv6Addr::from(u128::from(v) >> 64 << 64)),
            ip => ip.to_string(),
        };
        Client { ip, private, untrusted_proxy }
    }

    /// Counts a wrong password or code. True if the client is to be banned now.
    pub fn failed(&self, c: &Client) -> bool {
        if self.tries == 0 || c.private {
            return false;
        }
        let mut m = self.fails.lock().unwrap();
        if m.len() > 10_000 {
            m.retain(|_, (_, t)| t.elapsed() < MEMORY);
        }
        let e = m.entry(c.ip.clone()).or_insert((0, Instant::now()));
        if e.1.elapsed() >= MEMORY {
            e.0 = 0;
        }
        *e = (e.0 + 1, Instant::now());
        let ban = e.0 >= self.tries;
        if ban {
            m.remove(&c.ip);
        }
        ban
    }
}

/// An address as proxies write it: plain, "1.2.3.4:567" or "[::1]:567".
fn parse_hop(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    let ip = s.parse().or_else(|_| s.parse::<SocketAddr>().map(|a| a.ip())).ok()?;
    Some(IpAddr::to_canonical(&ip))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn who(g: &Guard, peer: &str, xff: &[&str]) -> Client {
        let mut h = HeaderMap::new();
        xff.iter().for_each(|v| {
            h.append("x-forwarded-for", v.parse().unwrap());
        });
        g.client(SocketAddr::new(peer.parse().unwrap(), 1), &h)
    }

    #[test]
    fn finds_the_real_client() {
        let g = Guard::new("203.0.113.7, 198.51.100.0/24", 3, 24).unwrap();
        let ip = |peer, xff: &[&str]| who(&g, peer, xff).ip;
        assert_eq!(ip("172.18.0.1", &["8.8.8.8"]), "8.8.8.8");
        // Made-up entries on the left do not count.
        assert_eq!(ip("172.18.0.1", &["1.1.1.1, 192.168.1.2, 8.8.8.8"]), "8.8.8.8");
        assert_eq!(ip("172.18.0.1", &["1.1.1.1", "8.8.8.8, 10.0.0.3"]), "8.8.8.8");
        assert_eq!(ip("203.0.113.7", &["8.8.8.8, 198.51.100.9"]), "8.8.8.8");
        // A client that connects directly cannot pass itself off as another.
        let direct = who(&g, "9.9.9.9", &["8.8.8.8"]);
        assert_eq!((direct.ip.as_str(), direct.private, direct.untrusted_proxy), ("9.9.9.9", false, true));
        assert_eq!(ip("::ffff:9.9.9.9", &[]), "9.9.9.9");
        assert_eq!(ip("127.0.0.1", &["8.8.8.8:4444"]), "8.8.8.8");
        assert_eq!(ip("127.0.0.1", &["[2001:db8:1:2:3::4]:55"]), "2001:db8:1:2::/64");
        assert_eq!(ip("127.0.0.1", &["8.8.8.8, unknown"]), "127.0.0.1");
        assert!(who(&g, "172.18.0.1", &[]).private && who(&g, "10.0.0.1", &["192.168.1.9"]).private);
        assert!(!who(&g, "203.0.113.7", &[]).private);
        assert!(Guard::new("nonsense", 1, 1).is_err() && Guard::new("1.2.3.4/33", 1, 1).is_err());
    }

    #[test]
    fn bans_only_public_addresses() {
        let g = Guard::new("", 3, 24).unwrap();
        let bad = who(&g, "9.9.9.9", &[]);
        assert_eq!([1, 2, 3, 4].map(|_| g.failed(&bad)), [false, false, true, false]);
        assert!((0..50).all(|_| !g.failed(&who(&g, "172.18.0.1", &[]))));
        let off = Guard::new("", 0, 24).unwrap();
        assert!((0..50).all(|_| !off.failed(&bad)));
    }
}
