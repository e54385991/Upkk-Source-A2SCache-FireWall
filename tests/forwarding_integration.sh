#!/usr/bin/env bash
set -euo pipefail

if [[ ${EUID} -ne 0 ]]; then
  echo "SKIP: forwarding integration test requires root"
  exit 77
fi
for tool in ip python3 curl; do
  command -v "$tool" >/dev/null || { echo "SKIP: missing $tool"; exit 77; }
done

source_dir=${1:?source directory required}
build_dir=${2:?build directory required}
daemon_pid=
runtime_config=

cleanup() {
  [[ -z ${daemon_pid} ]] || kill "${daemon_pid}" 2>/dev/null || true
  [[ -z ${runtime_config} ]] || rm -f "${runtime_config}"
  for namespace in lf-client lf-gw lf-backend; do
    ip netns pids "${namespace}" 2>/dev/null | xargs -r kill 2>/dev/null || true
    ip netns del "${namespace}" 2>/dev/null || true
  done
}
diagnose() {
  echo "forwarding integration diagnostics:" >&2
  [[ -z ${daemon_pid} ]] || ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats >&2 || true
  sed -n '1,120p' /tmp/linux-filter-forwarding-test.log >&2 2>/dev/null || true
}
trap 'diagnose; cleanup' ERR
trap cleanup EXIT
cleanup

ip netns add lf-client
ip netns add lf-gw
ip netns add lf-backend
ip link add lf-c0 type veth peer name lf-gw0
ip link add lf-b0 type veth peer name lf-gw1
ip link set lf-c0 netns lf-client
ip link set lf-gw0 netns lf-gw
ip link set lf-b0 netns lf-backend
ip link set lf-gw1 netns lf-gw

ip -n lf-client addr add 10.10.0.2/24 dev lf-c0
ip -n lf-client link set lo up
ip -n lf-client link set lf-c0 up
ip -n lf-client route add default via 10.10.0.1
ip -n lf-gw addr add 10.10.0.1/24 dev lf-gw0
ip -n lf-gw addr add 10.10.0.100/32 dev lf-gw0
ip -n lf-gw addr add 10.20.0.1/24 dev lf-gw1
ip -n lf-gw link set lo up
ip -n lf-gw link set lf-gw0 up
ip -n lf-gw link set lf-gw1 up
ip netns exec lf-gw sysctl -q -w net.ipv4.ip_forward=1
ip -n lf-backend addr add 10.20.0.2/24 dev lf-b0
ip -n lf-backend link set lo up
ip -n lf-backend link set lf-b0 up
ip -n lf-backend route add default via 10.20.0.1

ip netns exec lf-gw ping -c1 -W1 10.10.0.2 >/dev/null
ip netns exec lf-gw ping -c1 -W1 10.20.0.2 >/dev/null
runtime_config=$(mktemp /tmp/linux-filter-forwarding-config.XXXXXX.json)
cp "${source_dir}/tests/forwarding_config.json" "${runtime_config}"
ip netns exec lf-gw "${build_dir}/linux-filterd" \
  --config "${runtime_config}" \
  --bpf-object "${build_dir}/filter_xdp.bpf.o" --web-dir "${source_dir}/web" \
  --port 18787 >/tmp/linux-filter-forwarding-test.log 2>&1 &
daemon_pid=$!
for _ in {1..30}; do
  ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/health >/dev/null 2>&1 && break
  sleep 0.1
done
kill -0 "${daemon_pid}"

ip netns exec lf-backend python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.20.0.2",27016)); d,a=s.recvfrom(4096); s.sendto(b"udp:"+d,a)' &
udp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"hello-capture-1234",("10.10.0.100",27015)); d,a=s.recvfrom(4096); assert d==b"udp:hello-capture-1234",(d,a); assert a==("10.10.0.100",27015),a; print("UDP forward OK",a)'
wait "${udp_server}"

ip netns exec lf-backend python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("10.20.0.2",27016)); s.listen(1); c,a=s.accept(); d=c.recv(4096); c.sendall(b"tcp:"+d); c.close(); s.close()' &
tcp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; s=socket.create_connection(("10.10.0.100",27015),3); s.sendall(b"hello"); d=s.recv(4096); assert d==b"tcp:hello",d; print("TCP forward OK")'
wait "${tcp_server}"

ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["stats"]; f=x["forwarding"]; assert x["forward_in_packets"]>=2,x; assert x["forward_out_packets"]>=2,x; assert f["state"]=="ready" and f["installed_rules"]==2 and not f["creates_socket_listener"],f; assert all(r["wildcard"] and r["installed"] for r in f["rules"]),f; print("forward stats OK",x["forward_in_packets"],x["forward_out_packets"])'
ip netns exec lf-gw curl -fsS 'http://127.0.0.1:18787/api/capture/events?after=0&limit=200' | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["capture"]["events"]; assert any(e["protocol"]=="udp" and e["dst_port"]==27015 and e["captured_len"]>=8 and e["packet_hex"].split()[2:4]==["69","87"] for e in x),x; assert any(e["protocol"]=="tcp" and e["dst_port"]==27015 and e["captured_len"]>=20 for e in x),x; print("capture events OK",len(x))'

# TC NAT supports a backend listening on the firewall host itself.
ip netns exec lf-gw sysctl -q -w net.ipv4.conf.lf-gw0.route_localnet=1
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["port_forwarding"]["rules"]=[{"enabled":True,"protocol":p,"dataplane":"tc_nat","bind_ip":"0.0.0.0","bind_port":27015,"backend_ip":"127.0.0.1","backend_port":28016} for p in ("udp","tcp")]; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null
ip netns exec lf-gw python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("127.0.0.1",28016)); d,a=s.recvfrom(4096); s.sendto(b"local-udp:"+d,a)' &
udp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(3); s.sendto(b"hello",("10.10.0.100",27015)); d,a=s.recvfrom(4096); assert d==b"local-udp:hello",(d,a); assert a==("10.10.0.100",27015),a; print("TC local UDP OK",a)'
wait "${udp_server}"
ip netns exec lf-gw python3 -c 'import socket; s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(("127.0.0.1",28016)); s.listen(1); c,a=s.accept(); d=c.recv(4096); c.sendall(b"local-tcp:"+d); c.close(); s.close()' &
tcp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; s=socket.create_connection(("10.10.0.100",27015),3); s.sendall(b"hello"); d=s.recv(4096); assert d==b"local-tcp:hello",d; print("TC local TCP OK")'
wait "${tcp_server}"
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats | \
  python3 -c 'import json,sys; f=json.load(sys.stdin)["stats"]["forwarding"]; assert f["state"]=="ready" and f["dataplane"]=="xdp+tc",f; assert f["loopback_backend_configured"] and f["route_localnet_enabled"],f; print("TC local stats OK")'

# Restore the remote XDP route rules for the remaining policy-order tests.
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["port_forwarding"]["rules"]=[{"enabled":True,"protocol":p,"dataplane":"xdp_route","bind_ip":"0.0.0.0","bind_port":27015,"backend_ip":"10.20.0.2","backend_port":27016} for p in ("udp","tcp")]; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null

# Prove that a matching UDP rule does not bypass the firewall.
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["drop_all_udp"]=True; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null
ip netns exec lf-client python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(.4); s.sendto(b"must-drop",("10.10.0.100",27015));
try: s.recvfrom(4096); raise AssertionError("firewall was bypassed")
except socket.timeout: print("firewall-before-forward OK")'
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["stats"]; assert x["drop_all_udp"]>=1,x'

# Default-deny admits only QConnect until the source passes the retry gate.
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["drop_all_udp"]=False; x["qconnect_enabled"]=True; x["qconnect_default_deny"]=True; x["qconnect_attempts"]=1; x["qconnect_allow_hours"]=6; x["overview_stats_enabled"]=True; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null
ip netns exec lf-backend python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.20.0.2",27016));
for _ in range(2):
 d,a=s.recvfrom(4096); s.sendto(b"udp:"+d,a)' &
udp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(.35); target=("10.10.0.100",27015)
for payload,label in [(b"before-gate","ordinary before gate"),(b"qconnect","first qconnect")]:
 s.sendto(payload,target)
 try: s.recvfrom(4096); raise AssertionError(label+" was not dropped")
 except socket.timeout: pass
s.sendto(b"qconnect",target); d,_=s.recvfrom(4096); assert d==b"udp:qconnect",d
s.sendto(b"after-gate",target); d,_=s.recvfrom(4096); assert d==b"udp:after-gate",d
print("qconnect-default-deny OK")'
wait "${udp_server}"
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["stats"]; o=x["overview"]; assert x["drop_qconnect_default_deny"]>=1,x; assert x["qconnect_granted"]>=1,x; assert o["qconnect_active_ips"]>=1,o; assert any(e["ip"]=="10.10.0.2" and e["qconnect_queries"]>=2 for e in o["top_query_ips"]),o; print("qconnect overview OK",o["qconnect_active_ips"])'
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/qconnect/allowlist | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["temporary_whitelist"]; assert x["count"]>=1,x; assert any(e["ip"]=="10.10.0.2" and e["remaining_seconds"]>0 for e in x["entries"]),x; print("temporary whitelist API OK",x["count"])'

# An A2S rate ban is visible with its reason and can be cleared through the API.
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["qconnect_default_deny"]=False; x["qconnect_enabled"]=False; x["a2s_enabled"]=True; x["a2s_per_ip_pps"]=1; x["a2s_ban_seconds"]=60; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null
ip netns exec lf-backend python3 -c 'import socket; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.bind(("10.20.0.2",27016)); d,a=s.recvfrom(4096); s.sendto(b"udp:"+d,a)' &
udp_server=$!
sleep 0.1
ip netns exec lf-client python3 -c 'import socket; q=b"\xff\xff\xff\xffTSource Engine Query\x00"; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(.4); target=("10.10.0.100",27015); s.sendto(q,target); d,_=s.recvfrom(4096); assert d==b"udp:"+q,d; s.sendto(q,target)
try: s.recvfrom(4096); raise AssertionError("A2S rate violation was not dropped")
except socket.timeout: print("A2S temporary ban OK")'
wait "${udp_server}"
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/bans | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["temporary_blacklist"]; assert x["count"]>=1,x; assert any(e["ip"]=="10.10.0.2" and "A2S 单来源速率" in e["reasons"] for e in x["entries"]),x; print("temporary blacklist API OK",x["count"])'
ip netns exec lf-gw curl -fsS -X DELETE http://127.0.0.1:18787/api/bans >/dev/null
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/bans | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["temporary_blacklist"]; assert x["count"]==0,x; print("temporary blacklist clear OK")'

# Cache-only must drop an A2S miss before the matching forwarding rule.
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/config | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["config"]; x["drop_all_udp"]=False; x["qconnect_default_deny"]=False; x["qconnect_enabled"]=False; x["a2s_per_ip_pps"]=600; x["query_cache"]["enabled"]=True; x["query_cache"]["active_probe_enabled"]=True; x["query_cache"]["cache_only"]=True; x["query_cache"]["tx_enabled"]=True; x["query_cache"]["endpoints"]=[{"frontend_ip":"10.10.0.100","frontend_port":27015,"probe_mode":"backend","probe_ip":"10.20.0.2","probe_port":27016,"cache_info":True,"cache_player":True,"cache_rules":True}]; print(json.dumps(x))' | \
  ip netns exec lf-gw curl -fsS -X PUT -H 'Content-Type: application/json' --data-binary @- \
    http://127.0.0.1:18787/api/config >/dev/null
ip netns exec lf-client python3 -c 'import socket; q=b"\xff\xff\xff\xffTSource Engine Query\x00"; s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.settimeout(.4); s.sendto(q,("10.10.0.100",27015));
try: s.recvfrom(4096); raise AssertionError("cache-only miss reached backend")
except socket.timeout: print("cache-only-no-backend OK")'
ip netns exec lf-gw curl -fsS http://127.0.0.1:18787/api/stats | \
  python3 -c 'import json,sys; x=json.load(sys.stdin)["stats"]; assert x["drop_cache_only"]>=1,x'
