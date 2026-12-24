//! Tells the addresses of the internet from those of the local network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Returns true for an address that the IANA special-purpose registries leave to the internet
/// at large. IPv6 has its global unicast addresses only in `2000::/3` so far, which keeps out
/// loopback, unique local, link-local and multicast ones. An IPv4 address inside an IPv6 one counts as itself.
pub(super) fn is_public(address: IpAddr) -> bool {
    match address {
        IpAddr::V4(address) => is_public_v4(address),
        IpAddr::V6(address) => embedded_v4(address).map_or_else(
            || matches!(address.segments(), [0x2000..=0x3fff, ..]) && !is_reserved_v6(address),
            is_public_v4,
        ),
    }
}

/// Returns true for an address on the network of the host itself, whose own address is `own`.
/// Over IPv6 the devices of a home have public addresses, and what they share is the first 64
/// bits. An IPv4 address says nothing about its network, so only the host itself is told.
pub(super) fn is_on_own_network(own: IpAddr, address: IpAddr) -> bool {
    match (own.to_canonical(), address.to_canonical()) {
        (IpAddr::V6(own), IpAddr::V6(address)) => {
            own.to_bits().wrapping_shr(64) == address.to_bits().wrapping_shr(64)
        }
        (own, address) => own == address,
    }
}

/// `2001::/23` is for protocols such as Teredo, `2002::/16` is 6to4, and the other two are for
/// documentation.
const fn is_reserved_v6(address: Ipv6Addr) -> bool {
    matches!(
        address.segments(),
        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..]
    )
}

const fn is_public_v4(address: Ipv4Addr) -> bool {
    let is_reserved = matches!(
        address.octets(),
        [0 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [192, 0, 0, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
    );
    !(is_reserved
        || address.is_private()
        || address.is_loopback()
        || address.is_link_local()
        || address.is_documentation())
}

/// Returns the IPv4 address that a socket or a NAT64 gateway would reach instead (RFC 4291
/// §2.5.5.2 and RFC 6052 §2.1).
fn embedded_v4(address: Ipv6Addr) -> Option<Ipv4Addr> {
    if let [0x64, 0xff9b, 0, 0, 0, 0, _, _] = address.segments() {
        let [.., a, b, c, d] = address.octets();
        return Some(Ipv4Addr::new(a, b, c, d));
    }
    address.to_ipv4_mapped()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_address_of_the_internet_is_public() {
        for address in [
            "1.1.1.1",
            "9.255.255.255",
            "11.0.0.0",
            "100.63.255.255",
            "100.128.0.0",
            "172.15.255.255",
            "172.32.0.0",
            "192.0.1.0",
            "192.88.98.255",
            "192.88.100.0",
            "192.167.255.255",
            "192.169.0.0",
            "198.17.255.255",
            "198.20.0.0",
            "223.255.255.255",
            "2001:200::1",
            "2001:db7:ffff::1",
            "2001:db9::1",
            "2003::1",
            "2606:4700::1111",
            "3fff:1000::1",
            "::ffff:1.1.1.1",
            "64:ff9b::1.1.1.1",
        ] {
            assert!(is_public(address.parse().unwrap()), "{address}");
        }
    }

    #[test]
    fn an_address_of_the_local_network_or_of_no_network_is_not_public() {
        for address in [
            "0.0.0.0",
            "0.255.255.255",
            "10.0.0.1",
            "100.64.0.0",
            "100.127.255.255",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.2",
            "192.168.1.1",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::1",
            "::127.0.0.1",
            "::ffff:192.168.1.1",
            "64:ff9b::192.168.1.1",
            "64:ff9b:1::1.1.1.1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:c0a8:101::1",
            "3fff::1",
            "3fff:fff::1",
            "4000::1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "ff02::1",
        ] {
            assert!(!is_public(address.parse().unwrap()), "{address}");
        }
    }
    #[test]
    fn an_ipv6_address_is_on_the_own_network_when_the_first_64_bits_are_equal() {
        for (own, address, expected) in [
            ("2600:1:2:3::50", "2600:1:2:3::1", true),
            ("2600:1:2:3::50", "2600:1:2:3:ffff:ffff:ffff:ffff", true),
            ("2600:1:2:3::50", "2600:1:2:4::1", false),
            ("2600:1:2:3::50", "2600:1:2:2:ffff:ffff:ffff:ffff", false),
            ("1.1.1.1", "1.1.1.1", true),
            ("1.1.1.1", "1.1.1.2", false),
            ("::ffff:1.1.1.1", "1.1.1.1", true),
            ("::ffff:192.168.1.5", "::ffff:1.1.1.1", false),
        ] {
            let (own_address, other) = (own.parse().unwrap(), address.parse().unwrap());
            let found = is_on_own_network(own_address, other);
            assert_eq!(found, expected, "{own} {address}");
        }
    }
}
