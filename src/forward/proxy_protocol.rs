use crate::config::forward::ProxyProtocol;
use std::io::Write;
use std::net::{IpAddr, SocketAddr};

const SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
const VERSION_2_PROXY: u8 = 0x21;
const TCP_OVER_IPV4: u8 = 0x11;
const TCP_OVER_IPV6: u8 = 0x21;

/// The header of a connection the proxy opens for itself, such as a health check.
pub(crate) fn local(version: Option<ProxyProtocol>) -> &'static [u8] {
    match version {
        None => b"",
        Some(ProxyProtocol::V1) => b"PROXY UNKNOWN\r\n",
        Some(ProxyProtocol::V2) => b"\r\n\r\n\0\r\nQUIT\n\x20\0\0\0",
    }
}

pub(crate) fn header(version: ProxyProtocol, client: SocketAddr, server: SocketAddr) -> Vec<u8> {
    let mut out = Vec::with_capacity(108);
    let ports = (client.port(), server.port());
    match (client.ip().to_canonical(), server.ip().to_canonical()) {
        (IpAddr::V4(client), IpAddr::V4(server)) => match version {
            ProxyProtocol::V1 => write_v1(&mut out, "TCP4", (&client, &server), ports),
            ProxyProtocol::V2 => {
                let addresses = [client.octets(), server.octets()].concat();
                write_v2(&mut out, TCP_OVER_IPV4, &addresses, ports);
            }
        },
        (client, server) => {
            let six = |ip: IpAddr| match ip {
                IpAddr::V4(ip) => ip.to_ipv6_mapped(),
                IpAddr::V6(ip) => ip,
            };
            let (client, server) = (six(client), six(server));
            match version {
                ProxyProtocol::V1 => write_v1(&mut out, "TCP6", (&client, &server), ports),
                ProxyProtocol::V2 => {
                    let addresses = [client.octets(), server.octets()].concat();
                    write_v2(&mut out, TCP_OVER_IPV6, &addresses, ports);
                }
            }
        }
    }
    out
}

fn write_v1(
    out: &mut Vec<u8>,
    family: &str,
    (client, server): (&dyn std::fmt::Display, &dyn std::fmt::Display),
    (from, to): (u16, u16),
) {
    write!(out, "PROXY {family} {client} {server} {from} {to}\r\n").expect("a Vec takes any write");
}

fn write_v2(out: &mut Vec<u8>, family: u8, addresses: &[u8], (from, to): (u16, u16)) {
    out.extend_from_slice(SIGNATURE);
    out.extend_from_slice(&[VERSION_2_PROXY, family]);
    out.extend_from_slice(&(addresses.len() as u16 + 4).to_be_bytes());
    out.extend_from_slice(addresses);
    out.extend_from_slice(&from.to_be_bytes());
    out.extend_from_slice(&to.to_be_bytes());
}

#[cfg(test)]
mod tests {
    use super::*;
    use ProxyProtocol::{V1, V2};

    fn sent(version: ProxyProtocol, client: &str, server: &str) -> Vec<u8> {
        header(version, client.parse().unwrap(), server.parse().unwrap())
    }

    #[test]
    fn version_1_is_a_line_of_text() {
        assert_eq!(
            sent(V1, "192.0.2.1:50000", "198.51.100.7:5432"),
            b"PROXY TCP4 192.0.2.1 198.51.100.7 50000 5432\r\n"
        );
        assert_eq!(
            sent(V1, "[2001:db8::1]:50000", "[2001:db8::2]:5432"),
            b"PROXY TCP6 2001:db8::1 2001:db8::2 50000 5432\r\n"
        );
    }

    #[test]
    fn version_2_is_binary() {
        let mut want = SIGNATURE.to_vec();
        want.extend([0x21, 0x11, 0, 12]);
        want.extend([192, 0, 2, 1, 198, 51, 100, 7, 0xc3, 0x50, 0x15, 0x38]);
        assert_eq!(sent(V2, "192.0.2.1:50000", "198.51.100.7:5432"), want);

        let six = sent(V2, "[2001:db8::1]:50000", "[2001:db8::2]:5432");
        assert_eq!(six.len(), 16 + 36);
        assert_eq!(six[12..16], [0x21, 0x21, 0, 36]);
        assert_eq!(six[16..20], [0x20, 0x01, 0x0d, 0xb8]);
        assert_eq!(six[48..], [0xc3, 0x50, 0x15, 0x38]);
    }

    #[test]
    fn an_ipv4_address_mapped_into_ipv6_is_sent_as_ipv4() {
        assert_eq!(
            sent(V1, "[::ffff:192.0.2.1]:1", "[::ffff:198.51.100.7]:2"),
            b"PROXY TCP4 192.0.2.1 198.51.100.7 1 2\r\n"
        );
    }

    #[test]
    fn a_health_check_speaks_for_no_client() {
        assert_eq!(local(None), b"");
        assert_eq!(local(Some(V1)), b"PROXY UNKNOWN\r\n");
        let v2 = local(Some(V2));
        assert_eq!(
            (&v2[..12], &v2[12..]),
            (&SIGNATURE[..], &[0x20, 0, 0, 0][..])
        );
    }
}
