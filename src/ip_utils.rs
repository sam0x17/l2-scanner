use crate::report::DerivedPrefixes;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

pub fn ip_family(ip: &IpAddr) -> &'static str {
    match ip {
        IpAddr::V4(_) => "v4",
        IpAddr::V6(_) => "v6",
    }
}

pub fn derive_prefixes(ip: &IpAddr) -> DerivedPrefixes {
    match ip {
        IpAddr::V4(v4) => DerivedPrefixes {
            v4_28: Some(prefix_v4(*v4, 28)),
            v4_24: Some(prefix_v4(*v4, 24)),
            v6_64: None,
            v6_48: None,
        },
        IpAddr::V6(v6) => DerivedPrefixes {
            v4_28: None,
            v4_24: None,
            v6_64: Some(prefix_v6(*v6, 64)),
            v6_48: Some(prefix_v6(*v6, 48)),
        },
    }
}

fn prefix_v4(ip: Ipv4Addr, prefix: u8) -> String {
    let mask = if prefix == 0 { 0 } else { (!0u32) << (32 - prefix) };
    let net = u32::from(ip) & mask;
    let net_ip = Ipv4Addr::from(net);
    format!("{}/{}", net_ip, prefix)
}

fn prefix_v6(ip: Ipv6Addr, prefix: u8) -> String {
    let mask = if prefix == 0 { 0 } else { (!0u128) << (128 - prefix) };
    let net = u128::from(ip) & mask;
    let net_ip = Ipv6Addr::from(net);
    format!("{}/{}", net_ip, prefix)
}
