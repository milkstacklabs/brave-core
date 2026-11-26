#!/usr/bin/python3
"""Privileged Linux per-route namespace manager and in-namespace SOCKS5 proxy."""
import base64
import ipaddress
import json
import os
import secrets
import select
import signal
import socket
import socketserver
import struct
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path

IP, WG, NFT = "/usr/sbin/ip", "/usr/bin/wg", "/usr/sbin/nft"
SOCKET = "/run/comntr-vpn-route.sock"
RUNDIR = Path("/run/comntr-vpn-route")
LIMIT = 1 << 20
MULLVAD_RELAYS_URL = "https://api.mullvad.net/public/relays/wireguard/v1/"
MULLVAD_WG_URL = "https://api.mullvad.net/wg/"


def _mullvad_request(url, *, data=None, headers=None):
    request = urllib.request.Request(url, data=data, headers=headers or {})
    try:
        with urllib.request.urlopen(request, timeout=10) as response:
            body = response.read(4 * 1024 * 1024 + 1)
        if len(body) > 4 * 1024 * 1024:
            raise RuntimeError("Mullvad response exceeded the size limit")
        return body
    except urllib.error.HTTPError as e:
        raise RuntimeError(f"Mullvad API returned HTTP {e.code}") from e
    except (OSError, ValueError) as e:
        raise RuntimeError("Mullvad API request failed") from e


def create_mullvad_profile(account, country):
    """Register a new WireGuard key with Mullvad and return its profile."""
    if (not isinstance(account, str) or len(account) != 16 or
            not account.isascii() or not account.isdigit()):
        raise RuntimeError("Mullvad account number must contain 16 digits")
    if (not isinstance(country, str) or len(country) != 2 or
            not country.isascii() or not country.isalpha()):
        raise RuntimeError("country must be a two-letter code")
    country = country.lower()
    try:
        private_key = run([WG, "genkey"]).stdout.strip()
        public_key = run([WG, "pubkey"], text=private_key + "\n").stdout.strip()
        if (len(base64.b64decode(private_key, validate=True)) != 32 or
                len(base64.b64decode(public_key, validate=True)) != 32):
            raise ValueError()
    except (RuntimeError, ValueError) as e:
        raise RuntimeError("could not generate WireGuard key") from e

    data = urllib.parse.urlencode(
        {"account": account, "pubkey": public_key}).encode()
    addresses = _mullvad_request(
        MULLVAD_WG_URL, data=data,
        headers={"Content-Type": "application/x-www-form-urlencoded"})
    try:
        addresses = addresses.decode("ascii").strip()
    except UnicodeError as e:
        raise RuntimeError("Mullvad returned an invalid WireGuard address") from e
    try:
        parsed_addresses = [str(ipaddress.ip_interface(value.strip()))
                            for value in addresses.split(",")]
    except ValueError as e:
        raise RuntimeError("Mullvad returned an invalid WireGuard address") from e

    try:
        relays = json.loads(_mullvad_request(MULLVAD_RELAYS_URL))
    except (ValueError, TypeError) as e:
        raise RuntimeError("Mullvad returned an invalid relay list") from e
    eligible = []
    for entry in relays.get("countries", []):
        if entry.get("code", "").lower() != country:
            continue
        for city in entry.get("cities", []):
            for relay in city.get("relays", []):
                if relay.get("active", True):
                    eligible.append(relay)
    if not eligible:
        raise RuntimeError("no active Mullvad relay for the selected country")
    relay = secrets.choice(eligible)
    try:
        endpoint = ipaddress.IPv4Address(relay["ipv4_addr_in"])
        peer_key = relay.get("public_key", relay.get("pubkey"))
        if len(base64.b64decode(peer_key, validate=True)) != 32:
            raise ValueError()
    except (KeyError, TypeError, ValueError) as e:
        raise RuntimeError("Mullvad returned an invalid relay") from e
    return (f"[Interface]\nPrivateKey = {private_key}\n"
            f"Address = {', '.join(parsed_addresses)}\nDNS = 10.64.0.1\n\n"
            f"[Peer]\nPublicKey = {peer_key}\n"
            f"Endpoint = {endpoint}:51820\n"
            "AllowedIPs = 0.0.0.0/0, ::/0\n"
            "PersistentKeepalive = 25\n")


def run(argv, text=None, check=True, timeout=30):
    try:
        p = subprocess.run(argv, input=text, text=True, stdout=subprocess.PIPE,
                           stderr=subprocess.PIPE, timeout=timeout, check=False,
                           close_fds=True)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise RuntimeError("network helper operation failed") from e
    if check and p.returncode:
        raise RuntimeError("network helper operation failed")
    return p


def parse_profile(data):
    if not isinstance(data, str) or not data or len(data) > 65536:
        raise RuntimeError("invalid WireGuard profile")
    section, interface, peer, addresses, dns = None, {}, {}, [], None
    for raw in data.splitlines():
        line = raw.strip()
        if not line or line.startswith(("#", ";")):
            continue
        if line.startswith("[") and line.endswith("]"):
            if line not in ("[Interface]", "[Peer]"):
                raise RuntimeError("unsupported WireGuard section")
            section = line[1:-1]
            if section == "Peer" and peer:
                raise RuntimeError("only one WireGuard peer is supported")
            continue
        if not section or "=" not in line:
            raise RuntimeError("malformed WireGuard profile")
        key, value = (x.strip() for x in line.split("=", 1))
        dest = interface if section == "Interface" else peer
        if not key or not value or key in dest or "\x00" in value:
            raise RuntimeError("invalid WireGuard setting")
        if section == "Interface" and key == "Address":
            try:
                addresses = [str(ipaddress.ip_interface(x.strip())) for x in value.split(",")]
            except ValueError as e:
                raise RuntimeError("invalid WireGuard address") from e
        elif section == "Interface" and key == "DNS":
            try:
                dns = str(ipaddress.ip_address(value.split(",")[0].strip()))
            except ValueError as e:
                raise RuntimeError("a numeric tunnel DNS server is required") from e
        elif section == "Interface" and key in ("PrivateKey", "ListenPort"):
            interface[key] = value
        elif section == "Peer" and key in ("PublicKey", "PresharedKey", "AllowedIPs", "Endpoint", "PersistentKeepalive"):
            peer[key] = value
        else:
            raise RuntimeError("unsupported WireGuard setting")
    if not interface.get("PrivateKey") or not peer.get("PublicKey") or not peer.get("AllowedIPs") or not addresses or not dns:
        raise RuntimeError("WireGuard profile requires key, peer, addresses and DNS")
    try:
        if len(base64.b64decode(interface["PrivateKey"], validate=True)) != 32 or len(base64.b64decode(peer["PublicKey"], validate=True)) != 32:
            raise ValueError()
        allowed = [str(ipaddress.ip_network(v.strip(), strict=False)) for v in peer["AllowedIPs"].split(",")]
        endpoint_host, endpoint_port = peer.get("Endpoint", "").rsplit(":", 1)
        endpoint = ipaddress.ip_address(endpoint_host.strip("[]"))
        port = int(endpoint_port)
        if endpoint.version != 4 or not 1 <= port <= 65535:
            raise ValueError()
        if "PresharedKey" in peer and len(base64.b64decode(peer["PresharedKey"], validate=True)) != 32:
            raise ValueError()
        if "ListenPort" in interface and not 1 <= int(interface["ListenPort"]) <= 65535:
            raise ValueError()
        if "PersistentKeepalive" in peer and not 0 <= int(peer["PersistentKeepalive"]) <= 65535:
            raise ValueError()
    except (ValueError, TypeError) as e:
        raise RuntimeError("invalid WireGuard key, endpoint or prefix") from e
    lines = ["[Interface]", "PrivateKey = " + interface["PrivateKey"], "FwMark = 51820"]
    if "ListenPort" in interface:
        lines.append("ListenPort = " + interface["ListenPort"])
    lines += ["", "[Peer]", "PublicKey = " + peer["PublicKey"],
              f"Endpoint = {endpoint}:{port}", "AllowedIPs = " + ", ".join(allowed)]
    if "PresharedKey" in peer:
        lines.append("PresharedKey = " + peer["PresharedKey"])
    if "PersistentKeepalive" in peer:
        lines.append("PersistentKeepalive = " + peer["PersistentKeepalive"])
    return dict(wg="\n".join(lines) + "\n", addresses=addresses, dns=dns,
                endpoint=str(endpoint), port=port,
                peer_public_key=peer["PublicKey"])


def parse_latest_handshake(output, expected_peer, not_before):
    """Validate wg(8)'s latest-handshakes output for this fresh interface."""
    rows = output.splitlines()
    if len(rows) != 1:
        raise RuntimeError("unexpected WireGuard peer handshake state")
    fields = rows[0].split()
    if len(fields) != 2 or fields[0] != expected_peer:
        raise RuntimeError("WireGuard handshake peer does not match route")
    try:
        timestamp = int(fields[1])
    except ValueError as e:
        raise RuntimeError("invalid WireGuard handshake timestamp") from e
    if timestamp <= 0 or timestamp < not_before:
        raise RuntimeError("WireGuard handshake is missing or stale")
    return timestamp


def route_names():
    while True:
        token = secrets.token_hex(4)
        ns = "cvr" + token
        if ns not in run([IP, "netns", "list"], check=False).stdout:
            # Allocate a private /30; verify no existing connected route overlaps.
            a, b, c, d = 10, 192 + int(token[:2], 16) % 32, int(token[2:4], 16), int(token[4:6], 16) & 0xfc
            host, inside = f"{a}.{b}.{c}.{d+1}", f"{a}.{b}.{c}.{d+2}"
            routes = run([IP, "route", "show", "table", "all"], check=False).stdout
            if f"{a}.{b}.{c}.{d}/30" in routes:
                continue
            return token, host, inside


class Route:
    def __init__(self, rid, uid, gid, pid, profile):
        self.rid, self.uid, self.gid, self.owner_pid, self.p = rid, uid, gid, pid, profile
        self.lifecycle_token = secrets.token_urlsafe(32)
        self.created_at = None
        self.cancelled = threading.Event()
        if not hasattr(os, "pidfd_open"):
            raise RuntimeError("Linux pidfd support is required")
        try:
            self.owner_pidfd = os.pidfd_open(pid, 0)
        except OSError as e:
            raise RuntimeError("could not authenticate route owner process") from e
        self.token, self.host, self.inside = route_names()
        self.ns, self.vh, self.vn = "cvr"+self.token, "cvh"+self.token, "cvn"+self.token
        self.table, self.nat = "cnr"+self.token, "cnm"+self.token
        self.process = None
        self.created = self.fw = self.bound = self.allowed = False

    def nsrun(self, *args, **kw):
        return run([IP, "netns", "exec", self.ns, *args], **kw)

    def init_firewall(self):
        # Empty sets are deny-by-default. Helper toggles elements only after
        # the tunnel/gateway are ready, and atomically empties them on Block.
        rules = f'''table inet {self.table} {{
 set tunnel_ifaces {{ type ifname; }}
 set gateway_sources {{ type ipv4_addr; }}
 chain input {{ type filter hook input priority 0; policy drop;
  iifname "lo" accept
  iifname "wg0" accept
  iifname "{self.vn}" ip saddr {self.p['endpoint']} udp sport {self.p['port']} accept
  iifname "{self.vn}" ip saddr @gateway_sources tcp dport 1080 accept
 }}
 chain output {{ type filter hook output priority 0; policy drop;
  oifname "lo" accept
  oifname @tunnel_ifaces accept
  oifname "{self.vn}" ip daddr {self.p['endpoint']} udp dport {self.p['port']} accept
  oifname "{self.vn}" ip daddr {self.host} tcp sport 1080 accept
 }}
 chain forward {{ type filter hook forward priority 0; policy drop; }}
}}'''
        self.nsrun(NFT, "-f", "-", text=rules)
        self.fw = True

    def create(self):
        run([IP, "netns", "add", self.ns]); self.created = True
        run([IP, "link", "add", self.vh, "type", "veth", "peer", "name", self.vn])
        run([IP, "link", "set", self.vn, "netns", self.ns])
        run([IP, "addr", "add", self.host+"/30", "dev", self.vh])
        self.nsrun(IP, "addr", "add", self.inside+"/30", "dev", self.vn)
        self.nsrun(IP, "link", "set", "lo", "up")
        self.nsrun(IP, "link", "add", "wg0", "type", "wireguard")
        self.created_at = int(time.time())
        self.init_firewall()
        with tempfile.NamedTemporaryFile(mode="w", dir=RUNDIR, prefix="wg-", delete=False) as f:
            os.fchmod(f.fileno(), 0o600); f.write(self.p["wg"]); path=f.name
        try:
            self.nsrun(WG, "setconf", "wg0", path)
        finally:
            os.unlink(path)
        for address in self.p["addresses"]:
            self.nsrun(IP, "addr", "add", address, "dev", "wg0")
        self.nsrun(IP, "link", "set", self.vn, "up")
        self.nsrun(IP, "link", "set", "wg0", "up")
        # Unmarked traffic looks up a tunnel-only table; fwmark 51820 used by
        # WireGuard itself falls through to main, whose route is the host veth.
        self.nsrun(IP, "route", "add", "default", "dev", "wg0", "table", "51820")
        self.nsrun(IP, "-6", "route", "add", "default", "dev", "wg0", "table", "51820")
        self.nsrun(IP, "rule", "add", "not", "fwmark", "51820", "table", "51820", "priority", "100")
        self.nsrun(IP, "-6", "rule", "add", "not", "fwmark", "51820", "table", "51820", "priority", "100")
        self.nsrun(IP, "route", "add", "default", "via", self.host, "dev", self.vn)
        run([IP, "link", "set", self.vh, "up"])
        # Host forwards only WireGuard UDP to its configured numeric peer.
        host_rules = f'''table inet {self.table} {{
 chain forward {{ type filter hook forward priority -200; policy accept;
  iifname "{self.vh}" ip saddr {self.inside} ip daddr {self.p['endpoint']} udp dport {self.p['port']} accept
  iifname "{self.vh}" drop
  oifname "{self.vh}" ip daddr {self.inside} ct state established,related accept
  oifname "{self.vh}" drop
 }}
}}
table ip {self.nat} {{ chain postrouting {{ type nat hook postrouting priority 100;
 ip saddr {self.inside} ip daddr {self.p['endpoint']} udp dport {self.p['port']} masquerade
 }} }}'''
        run([NFT, "-f", "-"], text=host_rules)
        # Preserve the host setting before changing it. One state file is shared
        # by concurrent routes and restored only after the last route is removed.
        state = RUNDIR / "ip_forward.original"
        if not state.exists():
            original = Path("/proc/sys/net/ipv4/ip_forward").read_text().strip()
            fd = os.open(state, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
            with os.fdopen(fd, "w") as saved:
                saved.write(original + "\n")
                saved.flush()
                os.fsync(saved.fileno())
        # Enable forwarding only after namespace deny and host allow/drop rules.
        Path("/proc/sys/net/ipv4/ip_forward").write_text("1")

    def start_gateway(self):
        if self.process and self.process.poll() is None:
            raise RuntimeError("gateway already running")
        read_fd, write_fd = os.pipe()
        try:
            self.process = subprocess.Popen(
                [IP, "netns", "exec", self.ns, sys.executable,
                 str(Path(__file__).resolve()), "--gateway", self.inside,
                 self.p["dns"], str(self.uid), str(self.gid), str(write_fd)],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL, close_fds=True,
                pass_fds=(write_fd,), start_new_session=True)
        finally:
            os.close(write_fd)
        ready, _, _ = select.select([read_fd], [], [], 5)
        try:
            if not ready or os.read(read_fd, 1) != b"1" or self.process.poll() is not None:
                raise RuntimeError("route gateway failed to bind its namespace socket")
        finally:
            os.close(read_fd)

    def stop_gateway(self):
        if self.process:
            self.process.terminate()
            try: self.process.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.process.kill(); self.process.wait(timeout=3)
            self.process=None

    def block(self):
        self.cancelled.set()
        if self.created and self.fw:
            self.nsrun(NFT, "-f", "-", text=(
                f"flush set inet {self.table} tunnel_ifaces\n"
                f"flush set inet {self.table} gateway_sources\n"))
        self.allowed=self.bound=False

    def bind(self):
        if not self.process or self.process.poll() is not None:
            raise RuntimeError("gateway is not running")
        # Proxy admission stays closed until AllowRoute; only helper state changes.
        self.bound=True

    def allow(self):
        if not self.bound: raise RuntimeError("route must be bound before allow")
        changes=(f"add element inet {self.table} tunnel_ifaces {{ wg0 }}\n"
                 f"add element inet {self.table} gateway_sources {{ {self.host} }}\n")
        self.nsrun(NFT,"-f","-",text=changes)
        self.allowed=True

    def cleanup(self):
        self.cancelled.set()
        if self.created and self.fw: self.block()
        self.stop_gateway()
        if self.created:
            # Deleting the namespace removes its default-drop firewall only after
            # all namespace flows and interfaces have been cut off.
            run([IP,"netns","del",self.ns])
            run([IP,"link","del",self.vh],check=False)
            run([NFT,"delete","table","inet",self.table],check=False)
            run([NFT,"delete","table","ip",self.nat],check=False)
        self.created=False
        if self.owner_pidfd is not None:
            os.close(self.owner_pidfd)
            self.owner_pidfd=None

    def wait_for_handshake(self, timeout):
        deadline = time.monotonic() + timeout
        while True:
            if self.cancelled.is_set():
                raise RuntimeError("WireGuard handshake verification cancelled")
            if (not self.bound or not self.allowed or not self.process or
                    self.process.poll() is not None):
                raise RuntimeError("route gateway or enforcement was revoked")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            result = self.nsrun(WG, "show", "wg0", "latest-handshakes",
                                check=False, timeout=min(3, remaining))
            if result.returncode:
                raise RuntimeError("could not read route WireGuard handshake")
            try:
                parse_latest_handshake(result.stdout, self.p["peer_public_key"],
                                       self.created_at)
                if self.cancelled.is_set():
                    raise RuntimeError(
                        "WireGuard handshake verification cancelled")
                if (not self.bound or not self.allowed or not self.process or
                        self.process.poll() is not None):
                    raise RuntimeError(
                        "route gateway or enforcement was revoked")
                return True
            except RuntimeError as e:
                if str(e) != "WireGuard handshake is missing or stale":
                    raise
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return False
            self.cancelled.wait(min(0.25, remaining))


def restore_forwarding_if_unused():
    names=run([IP,"netns","list"],check=False).stdout.splitlines()
    if any(row.split()[0].startswith("cvr") for row in names):
        return
    state=RUNDIR/"ip_forward.original"
    if state.exists():
        Path("/proc/sys/net/ipv4/ip_forward").write_text(state.read_text().strip())
        state.unlink(missing_ok=True)


class State:
    def __init__(self):
        self.lock=threading.RLock(); self.routes={}
        self.allowed_uid=int(os.environ.get("COMNTR_ALLOWED_UID","-1"))
    def reap_dead_owners(self):
        while True:
            time.sleep(1)
            with self.lock:
                for rid, route in list(self.routes.items()):
                    poller=select.poll(); poller.register(route.owner_pidfd,select.POLLIN)
                    if not poller.poll(0):
                        continue
                    try:
                        route.cleanup()
                        del self.routes[rid]
                        restore_forwarding_if_unused()
                    except Exception:
                        # A failed block/cleanup keeps the route and retries.
                        pass
    def request(self, req, uid, gid, pid):
        op,rid=req.get("op"),req.get("route_id")
        if op == "mullvad_create":
            if not isinstance(rid, str) or rid != "mullvad-provision":
                raise RuntimeError("invalid Mullvad provisioning request")
            account = req.get("account")
            country = req.get("country")
            if not isinstance(account, str) or not isinstance(country, str):
                raise RuntimeError("invalid Mullvad provisioning request")
            return {"profile": create_mullvad_profile(account, country)}
        if not isinstance(rid,str) or not 1<=len(rid)<=64 or not all(c.isascii() and (c.isalnum() or c in "._-") for c in rid):
            raise RuntimeError("invalid route ID")
        if op == "verify_handshake":
            with self.lock:
                r = self.routes.get(rid)
                if not r or r.owner_pid != pid:
                    raise RuntimeError("route is not owned by this browser process")
                if (req.get("tunnel_handle") != r.ns or
                        req.get("lifecycle_token") != r.lifecycle_token):
                    raise RuntimeError("route handshake lifecycle does not match")
                if (not r.bound or not r.allowed or not r.process or
                        r.process.poll() is not None):
                    raise RuntimeError(
                        "route gateway and enforcement are not active")
            timeout = req.get("timeout_ms")
            if type(timeout) is not int or not 1 <= timeout <= 20000:
                raise RuntimeError("invalid handshake verification timeout")
            return {"handshake_verified": r.wait_for_handshake(timeout / 1000)}
        with self.lock:
            r=self.routes.get(rid)
            if op in ("block", "disconnect") and not r: return {}
            if op=="connect":
                if r or len(self.routes)>=2: raise RuntimeError("route exists or route limit reached")
                r=Route(rid,uid,gid,pid,parse_profile(req.get("profile")))
                self.routes[rid]=r
                try: r.create()
                except Exception:
                    try:
                        r.cleanup()
                        del self.routes[rid]
                        restore_forwarding_if_unused()
                    except Exception:
                        # Keep ownership state for a later disconnect/reaper retry.
                        pass
                    raise
                return {"tunnel_handle":r.ns,
                        "lifecycle_token":r.lifecycle_token}
            if not r: raise RuntimeError("route not managed by helper")
            if r.owner_pid != pid: raise RuntimeError("route belongs to another browser process")
            if op=="gateway_start":
                if req.get("tunnel_handle")!=r.ns: raise RuntimeError("invalid tunnel handle")
                r.start_gateway(); return {"endpoint":f"socks5://{r.inside}:1080","remote_dns":True}
            if op=="gateway_stop": r.block(); r.stop_gateway(); return {}
            if op=="block": r.block(); return {}
            if op=="bind":
                if req.get("tunnel_handle")!=r.ns or req.get("proxy_rules")!=f"socks5://{r.inside}:1080": raise RuntimeError("invalid route binding")
                r.bind(); return {}
            if op=="allow": r.allow(); return {}
            if op=="disconnect":
                r.cleanup(); del self.routes[rid]; restore_forwarding_if_unused(); return {}
            raise RuntimeError("unsupported helper operation")

STATE=State()
class Handler(socketserver.StreamRequestHandler):
    def handle(self):
        op = "unknown"
        try:
            pid,uid,gid=struct.unpack("3i",self.connection.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
            if uid==0 or uid!=STATE.allowed_uid: raise RuntimeError("unauthorized helper client")
            executable=os.readlink(f"/proc/{pid}/exe")
            allowed_exe=os.environ.get("COMNTR_ALLOWED_EXE", "")
            if not allowed_exe or executable!=allowed_exe:
                raise RuntimeError("unauthorized helper process")
            raw=self.rfile.readline(LIMIT+1)
            if not raw or len(raw)>LIMIT: raise RuntimeError("invalid request size")
            req=json.loads(raw)
            if not isinstance(req,dict): raise RuntimeError("invalid request")
            version, op = req.get("version"), req.get("op")
            print(f"VPN helper request received: op={op!r}",
                  file=sys.stderr, flush=True)
            if type(version) is not int:
                raise RuntimeError("unsupported IPC version")
            if version == 1 and op == "verify_handshake":
                raise RuntimeError("handshake verification requires protocol v2")
            if version == 2 and op != "verify_handshake":
                raise RuntimeError("protocol v2 only supports handshake verification")
            if version == 3 and op != "mullvad_create":
                raise RuntimeError("protocol v3 only supports Mullvad provisioning")
            if version not in (1, 2, 3):
                raise RuntimeError("unsupported IPC version")
            out={"ok":True,**STATE.request(req,uid,gid,pid)}
        except Exception as e:
            # Log only the operation and exception type. Request bodies can
            # contain account credentials and generated WireGuard keys.
            print(f"VPN helper request failed: op={op!r} "
                  f"error_type={type(e).__name__}", file=sys.stderr, flush=True)
            out={"ok":False,"error":str(e)[:200]}
        try:
            self.wfile.write((json.dumps(out,separators=(",",":"))+"\n").encode())
            print(f"VPN helper response sent: op={op!r} ok={out['ok']}",
                  file=sys.stderr, flush=True)
        except OSError as e:
            print(f"VPN helper response write failed: op={op!r} "
                  f"error_type={type(e).__name__}", file=sys.stderr, flush=True)

class Server(socketserver.ThreadingUnixStreamServer):
    daemon_threads=True
    allow_reuse_address=True


def dns_query(host,dns,family):
    qtype=1 if family==socket.AF_INET else 28
    labels=host.rstrip(".").split(".")
    if any(not x or len(x.encode())>63 for x in labels): return None
    ident=secrets.token_bytes(2); packet=ident+b"\x01\0\0\x01\0\0\0\0\0\0"
    for label in labels: packet+=bytes([len(label.encode())])+label.encode()
    packet+=b"\0"+struct.pack("!HH",qtype,1)
    af=socket.AF_INET6 if ":" in dns else socket.AF_INET
    with socket.socket(af,socket.SOCK_DGRAM) as s:
        s.settimeout(4); s.connect((dns,53)); s.send(packet); data=s.recv(4096)
    if len(data)<12 or data[:2]!=ident or not data[2]&128 or data[3]&15: return None
    qd,an=struct.unpack("!HH",data[4:8]); off=12
    def skip(pos):
        while pos<len(data):
            n=data[pos]; pos+=1
            if n&192==192: return pos+1
            if n&192 or pos+n>len(data): raise ValueError()
            if n==0: return pos
            pos+=n
        raise ValueError()
    try:
        for _ in range(qd): off=skip(off)+4
        for _ in range(an):
            off=skip(off); typ,cls,ttl,n=struct.unpack("!HHIH",data[off:off+10]); off+=10
            if cls==1 and typ==qtype and n==(4 if qtype==1 else 16): return str(ipaddress.ip_address(data[off:off+n]))
            off+=n
    except (ValueError,struct.error,IndexError): return None
    return None


def readn(s,n):
    out=b""
    while len(out)<n:
        b=s.recv(n-len(out))
        if not b: raise OSError()
        out+=b
    return out


def relay(a,b):
    import selectors
    sel=selectors.DefaultSelector(); sel.register(a,1,b); sel.register(b,1,a)
    try:
        while True:
            events=sel.select(30)
            if not events: return
            for key,_ in events:
                data=key.fileobj.recv(32768)
                if not data: return
                key.data.sendall(data)
    except OSError: pass
    finally: sel.close()


def client_thread(c,dns):
    with c:
        remote=None
        try:
            c.settimeout(15); ver,n=readn(c,2)
            if ver!=5 or not 1<=n<=32: return
            if 0 not in readn(c,n): c.sendall(b"\x05\xff"); return
            c.sendall(b"\x05\0"); ver,cmd,res,atyp=readn(c,4)
            if ver!=5 or cmd!=1 or res: c.sendall(b"\x05\x07\0\x01\0\0\0\0\0\0"); return
            family=socket.AF_INET
            if atyp==1: host=socket.inet_ntop(socket.AF_INET,readn(c,4))
            elif atyp==4: family=socket.AF_INET6; host=socket.inet_ntop(socket.AF_INET6,readn(c,16))
            elif atyp==3: host=readn(c,readn(c,1)[0]).decode("ascii")
            else: c.sendall(b"\x05\x08\0\x01\0\0\0\0\0\0"); return
            port=struct.unpack("!H",readn(c,2))[0]
            try: ipaddress.ip_address(host); addr=host
            except ValueError:
                addr=dns_query(host,dns,family)
                if not addr and family==socket.AF_INET: family=socket.AF_INET6; addr=dns_query(host,dns,family)
            if not addr: c.sendall(b"\x05\x04\0\x01\0\0\0\0\0\0"); return
            remote=socket.socket(family,socket.SOCK_STREAM); remote.settimeout(15); remote.connect((addr,port)); remote.settimeout(None)
            c.sendall(b"\x05\0\0\x01\0\0\0\0\0\0"); c.settimeout(None); relay(c,remote)
        except (OSError,ValueError,UnicodeError,struct.error):
            try: c.sendall(b"\x05\x05\0\x01\0\0\0\0\0\0")
            except OSError: pass
        finally:
            if remote: remote.close()


def gateway_main(address,dns,uid,gid,ready_fd):
    os.setgroups([]); os.setgid(int(gid)); os.setuid(int(uid))
    server=socket.socket(); server.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); server.bind((address,1080)); server.listen(64)
    os.write(int(ready_fd),b"1"); os.close(int(ready_fd))
    while True:
        c,_=server.accept(); threading.Thread(target=client_thread,args=(c,dns),daemon=True).start()


def cleanup_stale():
    # On helper restart/stop, install a higher-priority deny policy before
    # deleting any abandoned namespace. Failure to lock one aborts cleanup.
    for row in run([IP,"netns","list"],check=False).stdout.splitlines():
        ns=row.split()[0]
        if len(ns)==11 and ns.startswith("cvr"):
            token=ns[3:]; emergency="cne"+token+secrets.token_hex(2)
            cmd=f"table inet {emergency} {{ chain input {{ type filter hook input priority -300; policy drop; }} chain output {{ type filter hook output priority -300; policy drop; }} chain forward {{ type filter hook forward priority -300; policy drop; }} }}"
            if run([IP,"netns","exec",ns,NFT,"-f","-"],text=cmd,check=False).returncode:
                raise RuntimeError("could not install emergency namespace deny policy")
            run([IP,"netns","del",ns])
            run([IP,"link","del","cvh"+token],check=False)
            run([NFT,"delete","table","inet","cnr"+token],check=False)
            run([NFT,"delete","table","ip","cnm"+token],check=False)
    restore_forwarding_if_unused()


def main():
    if os.geteuid()!=0: raise SystemExit("must run as root")
    if len(sys.argv)>1 and sys.argv[1]=="--cleanup":
        cleanup_stale()
        return
    if STATE.allowed_uid<0 or not os.environ.get("COMNTR_ALLOWED_EXE"):
        raise SystemExit("COMNTR_ALLOWED_UID and COMNTR_ALLOWED_EXE must be set")
    RUNDIR.mkdir(mode=0o700,parents=True,exist_ok=True)
    cleanup_stale()
    threading.Thread(target=STATE.reap_dead_owners,daemon=True).start()
    if os.environ.get("LISTEN_PID")==str(os.getpid()) and int(os.environ.get("LISTEN_FDS","0"))>0:
        sock=socket.fromfd(3,socket.AF_UNIX,socket.SOCK_STREAM); sock.set_inheritable(False)
        server=Server.__new__(Server); server.socket=sock; socketserver.BaseServer.__init__(server,SOCKET,Handler)
    else:
        Path(SOCKET).unlink(missing_ok=True); server=Server(SOCKET,Handler); os.chmod(SOCKET,0o660)
    server.serve_forever(poll_interval=.5)

if __name__=="__main__":
    if len(sys.argv)>1 and sys.argv[1]=="--gateway": gateway_main(*sys.argv[2:])
    else: main()
