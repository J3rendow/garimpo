//! Que endereços a sonda aceita contatar ou contar.
//!
//! A base é a regra comum (`garimpo_comum::magnet::ip_publico`). Aqui ela fica
//! mais estrita no IPv6: só vale unicast global (2000::/3), sem as faixas que
//! embutem um IPv4 qualquer (6to4, Teredo, NAT64, IPv4 compatível) e sem as de
//! documentação. Por elas um endereço "público" poderia apontar para a LAN.

use std::net::{IpAddr, Ipv6Addr};

use garimpo_comum::magnet::ip_publico;

pub fn ip_aceito(ip: IpAddr) -> bool {
    ip_publico(ip)
        && match ip {
            IpAddr::V4(_) => true,
            IpAddr::V6(v6) => ipv6_global(v6),
        }
}

fn ipv6_global(ip: Ipv6Addr) -> bool {
    let s = ip.segments();
    (s[0] & 0xe000) == 0x2000 // 2000::/3; fora dele ficam ::/8, 64:ff9b::/96, fc00::/7...
        && !(s[0] == 0x2001 && (s[1] & 0xfe00) == 0) // 2001::/23: Teredo, testes
        && !(s[0] == 0x2001 && s[1] == 0x0db8) // 2001:db8::/32, documentação
        && s[0] != 0x2002 // 2002::/16, 6to4
        && !(s[0] == 0x3fff && (s[1] & 0xf000) == 0) // 3fff::/20, documentação
}

#[cfg(test)]
mod testes {
    use super::*;

    #[test]
    fn recusa_ips_privados_e_reservados() {
        for ip in [
            "10.1.2.3", "172.31.0.1", "192.168.1.1", "127.0.0.1", "169.254.0.9", "100.64.0.1",
            "100.120.192.104", "0.0.0.0", "255.255.255.255", "224.0.0.1", "198.18.0.1",
            "::1", "::", "fc00::1", "fd7a:115c:a1e0::1", "fe80::1", "ff02::1",
            "::ffff:192.168.0.1", "::10.0.0.1", "64:ff9b::c0a8:1", "2002:c0a8:1::", "2001::1",
            "2001:db8::5", "3fff::1",
        ] {
            let ip: IpAddr = ip.parse().expect("ip de teste");
            assert!(!ip_aceito(ip), "{ip}");
        }
    }

    #[test]
    fn aceita_ips_publicos() {
        for ip in ["1.1.1.1", "8.8.8.8", "93.184.216.34", "2606:4700:4700::1111", "2a00:1450:4001::200e"] {
            let ip: IpAddr = ip.parse().expect("ip de teste");
            assert!(ip_aceito(ip), "{ip}");
        }
    }
}
