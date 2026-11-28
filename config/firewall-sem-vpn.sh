#!/bin/sh
# Modo SEM VPN (temporário): o contêiner que seria a VPN vira só a rede do
# lado do torrent (qBittorrent, Prowlarr, sonda). O torrent sai pelo IP de
# casa, mas este firewall impede que ele alcance a rede local (roteador, PC,
# outros aparelhos) e a tailnet, como o firewall do gluetun faria.
set -eu

# Redes do Docker ligadas a este contêiner: a API fala com o torrent por elas.
redes=$(ip -4 route show scope link | awk '{print $1}')

iptables -P OUTPUT ACCEPT
iptables -F OUTPUT
iptables -A OUTPUT -o lo -j ACCEPT
iptables -A OUTPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
for r in $redes; do
  iptables -A OUTPUT -d "$r" -j ACCEPT
done
for r in 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 100.64.0.0/10 169.254.0.0/16 \
         0.0.0.0/8 127.0.0.0/8 192.0.0.0/24 198.18.0.0/15 224.0.0.0/4 240.0.0.0/4; do
  iptables -A OUTPUT -d "$r" -j REJECT
done

# IPv6 só pela interface local: nada de link-local, ULA ou a tailnet.
ip6tables -P OUTPUT DROP 2>/dev/null || true
ip6tables -F OUTPUT 2>/dev/null || true
ip6tables -A OUTPUT -o lo -j ACCEPT 2>/dev/null || true

echo "firewall sem VPN aplicado; redes liberadas: $redes"
touch /tmp/firewall-pronto

trap 'exit 0' TERM INT
while :; do
  sleep 3600 &
  wait $!
done
