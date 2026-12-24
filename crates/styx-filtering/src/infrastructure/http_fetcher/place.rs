//! Tells the addresses of the internet from those of the local network.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Where an address is, seen from a home.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Place {
    /// On this host or on a private network, which may also be one beyond the router.
    Local,
    /// On the internet at large, by the special-purpose registries of the IANA.
    Internet,
    /// Neither for certain. Some of these reach a server far away, such as 6to4, Teredo and the
    /// addresses that a provider shares among its customers.
    Special,
}

/// Returns where `address` is. IPv6 has its global unicast addresses only in `2000::/3` so far.
/// An IPv4 address inside an IPv6 one counts as itself.
pub(super) fn place_of(address: IpAddr) -> Place {
    match address {
        IpAddr::V4(address) => place_of_v4(address),
        IpAddr::V6(address) => {
            embedded_v4(address).map_or_else(|| place_of_v6(address), place_of_v4)
        }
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

const fn place_of_v4(address: Ipv4Addr) -> Place {
    if address.is_private() || address.is_loopback() || address.is_link_local() {
        return Place::Local;
    }
    let is_special = matches!(
        address.octets(),
        [0 | 224..=255, ..]
            | [100, 64..=127, ..]
            | [192, 0, 0, _]
            | [192, 88, 99, _]
            | [198, 18 | 19, ..]
    );
    if is_special || address.is_documentation() {
        return Place::Special;
    }
    Place::Internet
}

/// `2001::/23` is for protocols such as Teredo, `2002::/16` is 6to4, and `2001:db8::/32` and
/// `3fff::/20` are for documentation.
const fn place_of_v6(address: Ipv6Addr) -> Place {
    if address.is_loopback() || address.is_unique_local() || address.is_unicast_link_local() {
        return Place::Local;
    }
    match address.segments() {
        [0x2001, 0..=0x1ff | 0xdb8, ..] | [0x2002, ..] | [0x3fff, 0..=0xfff, ..] => Place::Special,
        [0x2000..=0x3fff, ..] => Place::Internet,
        _ => Place::Special,
    }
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
    fn an_address_of_the_internet_is_on_the_internet() {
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
            let place = place_of(address.parse().unwrap());
            assert_eq!(place, Place::Internet, "{address}");
        }
    }

    #[test]
    fn a_private_address_is_local() {
        for address in [
            "10.0.0.1",
            "127.0.0.1",
            "169.254.169.254",
            "172.16.0.0",
            "172.31.255.255",
            "192.168.1.1",
            "::1",
            "::ffff:192.168.1.1",
            "64:ff9b::192.168.1.1",
            "fc00::1",
            "fdff::1",
            "fe80::1",
            "febf::1",
        ] {
            let place = place_of(address.parse().unwrap());
            assert_eq!(place, Place::Local, "{address}");
        }
    }

    #[test]
    fn an_address_that_may_be_anywhere_is_neither_local_nor_on_the_internet() {
        for address in [
            "0.0.0.0",
            "0.255.255.255",
            "100.64.0.0",
            "100.127.255.255",
            "192.0.0.1",
            "192.0.2.1",
            "192.88.99.2",
            "198.18.0.0",
            "198.19.255.255",
            "198.51.100.1",
            "203.0.113.1",
            "224.0.0.1",
            "240.0.0.1",
            "255.255.255.255",
            "::",
            "::127.0.0.1",
            "::ffff:100.64.0.1",
            "64:ff9b:1::1.1.1.1",
            "100::1",
            "2001::1",
            "2001:1ff::1",
            "2001:db8::1",
            "2002:c0a8:101::1",
            "3fff::1",
            "3fff:fff::1",
            "4000::1",
            "fec0::1",
            "ff02::1",
        ] {
            let place = place_of(address.parse().unwrap());
            assert_eq!(place, Place::Special, "{address}");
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
