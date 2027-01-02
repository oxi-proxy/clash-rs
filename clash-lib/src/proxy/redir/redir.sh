iptables -t nat -N CLASH # Create a new chain named CLASH
for addr in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16; do
  iptables -t nat -A CLASH -d "$addr" -j RETURN # Directly connect loopback and private networks
done
iptables -t nat -A CLASH -p tcp -j RETURN -m mark --mark 0xff # Directly connect traffic with SO_MARK 0xff (0xff is hexadecimal, equivalent to 255 above); this rule is to avoid proxying local (gateway) traffic and causing loopback issues
iptables -t nat -A CLASH -p tcp -j REDIRECT --to-ports 8901 # Redirect all other traffic to port 8901 (i.e., CLASH)
iptables -t nat -A PREROUTING -p tcp -j CLASH # Transparent proxy for other LAN devices
iptables -t nat -A OUTPUT -p tcp -j CLASH # Transparent proxy for local machine