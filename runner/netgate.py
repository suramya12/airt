"""Entry point of a gated container: lock the network down to a list of address/port pairs, then run one tool.

    python netgate.py --uid 1000 --gid 1000 --rate 50 --allow 10.0.0.5/tcp/1-1000 --allow 10.0.0.5/tcp/8443 -- nmap ...

It runs as root with NET_ADMIN, SETUID and SETGID only. Order of work:
  1. firewall: INPUT, FORWARD and OUTPUT default to DROP for IPv4 and IPv6; OUTPUT accepts only the listed pairs
     (new TCP connections are rate limited when --rate is given);
  2. routes: the default route is pointed at the loopback device and one host route per allowed address is added,
     so nothing else has a path even if a rule were wrong, and the firewall still sees and counts the attempt;
  3. the tool runs as the unprivileged user in a child process that cannot get root back;
  4. after the tool exits the parent reads the packet counters and prints one line
        AIRT-NETGATE {"dropped": 3, "accepted": 1200, "exit": 0}
     so AIRT can log what the firewall refused.
Any failure before step 3 exits 97 and the tool never starts. Standard library only.
"""
import ipaddress
import json
import os
import re
import socket
import subprocess
import sys

FAIL = 97
MARK = "AIRT-NETGATE "
PROTOCOLS = ("tcp", "udp")


def parse_allow(text):
    """'10.0.0.5/tcp/443', or a group '10.0.0.5,10.0.0.6/tcp/22,80-90' (IPv6 in brackets)
    -> (addresses, protocol, [(low, high), ...]). One group is one set of addresses sharing the same ports."""
    m = re.fullmatch(r"([0-9a-fA-F:.,\[\]]+)/(tcp|udp)/([0-9,-]+)", text.strip())
    if not m:
        raise ValueError(f"bad --allow value '{text}'")
    addresses = [ipaddress.ip_address(a.strip("[]")) for a in m.group(1).split(",") if a]
    spans = []
    for part in m.group(3).split(","):
        s = re.fullmatch(r"(\d{1,5})(?:-(\d{1,5}))?", part)
        if not s:
            raise ValueError(f"bad port range in '{text}'")
        lo, hi = int(s.group(1)), int(s.group(2) or s.group(1))
        if not 1 <= lo <= hi <= 65535:
            raise ValueError(f"bad port range in '{text}'")
        spans.append((lo, hi))
    if not addresses or not spans or len({a.version for a in addresses}) != 1:
        raise ValueError(f"bad --allow value '{text}'")
    return addresses, m.group(2), spans


def firewall_commands(allows, rate=0):
    """Every iptables and ip6tables call, in order. Pure: the tests check this list.
    Policy DROP everywhere. Each group gets its own chain holding the port rules; an address reaches that chain only
    by an exact destination match, so the rule count is addresses + port ranges, not their product. OUTPUT ends
    with a DROP rule of its own: a rule has a packet counter on every iptables backend, the chain policy has not."""
    out = []
    for tool, loopback in (("iptables", "127.0.0.0/8"), ("ip6tables", "::1/128")):
        out += [[tool, "-F"], [tool, "-X"], [tool, "-P", "INPUT", "DROP"], [tool, "-P", "FORWARD", "DROP"],
                [tool, "-P", "OUTPUT", "DROP"],
                [tool, "-A", "INPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED,RELATED", "-j", "ACCEPT"],
                [tool, "-A", "INPUT", "-i", "lo", "-j", "ACCEPT"],
                [tool, "-A", "OUTPUT", "-o", "lo", "-d", loopback, "-j", "ACCEPT"],
                [tool, "-A", "OUTPUT", "-m", "conntrack", "--ctstate", "ESTABLISHED", "-j", "ACCEPT"]]
    for n, (addresses, proto, spans) in enumerate(allows):
        tool = "iptables" if addresses[0].version == 4 else "ip6tables"
        chain = f"AIRT{n}"
        out.append([tool, "-N", chain])
        for lo, hi in spans:
            rule = [tool, "-A", chain, "-p", proto, "--dport", str(lo) if lo == hi else f"{lo}:{hi}"]
            if rate and proto == "tcp":
                rule += ["--syn", "-m", "limit", "--limit", f"{int(rate)}/second", "--limit-burst",
                         str(max(int(rate), 5))]
            out.append(rule + ["-j", "ACCEPT"])
        out.append([tool, "-A", chain, "-j", "DROP"])
        for addr in addresses:
            out.append([tool, "-A", "OUTPUT", "-d", str(addr), "-p", proto, "-j", chain])
    for tool in ("iptables", "ip6tables"):
        out.append([tool, "-A", "OUTPUT", "-j", "DROP"])          # everything else, counted
    return out


def route_commands(allows, default_route):
    """Point the default route at the loopback device and give each allowed address a host route through the real
    gateway. A packet to any other address still passes the OUTPUT chain, so the firewall drops it and counts it,
    and it has nowhere to go even if a rule were wrong. With the route simply removed the kernel refuses such a
    packet before the firewall sees it, and the refusal would not be counted."""
    out = []
    m = re.search(r"default via (\S+) dev (\S+)", default_route or "")
    if m:
        gateway, device = m.group(1), m.group(2)
        for addr in sorted({a for group, _, _ in allows for a in group if a.version == 4}):
            out.append(["ip", "route", "replace", f"{addr}/32", "via", gateway, "dev", device])
    out.append(["ip", "route", "replace", "default", "dev", "lo"])
    return out


def counters(listing):
    """(dropped, accepted) packets of the OUTPUT chain from `iptables -L OUTPUT -v -x -n` text."""
    dropped = accepted = 0
    m = re.search(r"Chain OUTPUT \(policy DROP (\d+) packets", listing)
    if m:
        dropped = int(m.group(1))
    chain = ""
    for line in listing.splitlines():
        head = re.match(r"Chain (\S+)", line)
        if head:
            chain = head.group(1)
            continue
        cells = line.split()
        if len(cells) < 4 or not cells[0].isdigit():
            continue
        if chain.startswith("AIRT") and cells[2] == "ACCEPT":
            accepted += int(cells[0])
        elif chain.startswith("AIRT") and cells[2] == "DROP":
            dropped += int(cells[0])                 # an allowed address on a port outside its list
        elif chain == "OUTPUT" and cells[2] == "DROP":
            dropped += int(cells[0])                 # any other address
    return dropped, accepted


def _run(cmd):
    return subprocess.run(cmd, capture_output=True, text=True)


def _fail(message):
    print(f"netgate: {message}; the tool was not started", file=sys.stderr, flush=True)
    return FAIL


def ipv6_open(routes, addresses):
    """True when the container can send IPv6: a route that does not lead to loopback, or an address besides ::1.
    `routes` is `ip -6 route show`, `addresses` is `ip -6 -o addr show`. With IPv6 switched off both are empty."""
    for line in routes.splitlines():
        if line.strip() and not re.search(r"\bdev lo\b", line):
            return True
    for line in addresses.splitlines():
        m = re.search(r"\binet6 (\S+)", line)
        if m and m.group(1).split("/")[0] != "::1":
            return True
    return False


def lock_down(allows, rate):
    wants6 = any(g[0].version == 6 for g, *_ in allows)
    unfiltered6 = False
    for cmd in firewall_commands(allows, rate):
        p = _run(cmd)
        if p.returncode != 0 and cmd[0] == "ip6tables" and not wants6:
            unfiltered6 = True                       # tolerated only when the container has no IPv6 at all (below)
        elif p.returncode != 0:
            return f"cannot install the firewall ({' '.join(cmd[:4])}: {(p.stderr or '').strip()[:160]})"
    if unfiltered6:
        routes, addresses = _run(["ip", "-6", "route", "show"]), _run(["ip", "-6", "-o", "addr", "show"])
        if routes.returncode != 0 or addresses.returncode != 0 or ipv6_open(routes.stdout, addresses.stdout):
            return "the IPv6 firewall cannot be installed and the container has IPv6 (an address or a route)"
    check = _run(["iptables", "-S", "OUTPUT"])
    if check.returncode != 0 or "-P OUTPUT DROP" not in check.stdout:
        return "the firewall did not take effect"
    routes = _run(["ip", "-4", "route", "show", "default"])
    for cmd in route_commands(allows, routes.stdout if routes.returncode == 0 else ""):
        p = _run(cmd)
        if p.returncode != 0:
            return f"cannot set routes ({' '.join(cmd)}: {(p.stderr or '').strip()[:160]})"
    left = _run(["ip", "-4", "route", "show", "default"])
    if left.returncode != 0 or not re.fullmatch(r"default dev lo( .*)?", left.stdout.strip()):
        return "the default route still leads out of the container"
    return None


def drop_privileges(uid, gid):
    os.setgroups([])
    os.setgid(gid)
    os.setuid(uid)
    try:
        os.setuid(0)
    except OSError:
        return
    raise RuntimeError("root could be regained")


def main(argv=None):
    argv = list(sys.argv[1:] if argv is None else argv)
    if "--" not in argv:
        return _fail("usage: netgate.py [--uid N] [--gid N] [--rate N] --allow ADDR/PROTO/PORTS ... -- command")
    cut = argv.index("--")
    opts, command = argv[:cut], argv[cut + 1:]
    uid = gid = 1000
    rate, allows = 0, []
    try:
        it = iter(opts)
        for o in it:
            if o == "--allow":
                allows.append(parse_allow(next(it)))
            elif o == "--uid":
                uid = int(next(it))
            elif o == "--gid":
                gid = int(next(it))
            elif o == "--rate":
                rate = int(next(it))
            else:
                raise ValueError(f"unknown option {o}")
    except (ValueError, StopIteration) as e:
        return _fail(str(e) or "missing option value")
    if not command or uid == 0:
        return _fail("no command, or uid 0")
    problem = lock_down(allows, rate)
    if problem:
        return _fail(problem)
    pid = os.fork()
    if pid == 0:
        try:
            drop_privileges(uid, gid)
            os.execvp(command[0], command)  # noqa: S606
        except BaseException as e:               # exec failed or privileges did not drop: never run as root
            print(f"netgate: cannot start {command[0]} ({type(e).__name__}: {e})", file=sys.stderr, flush=True)
            os._exit(FAIL)
    _, status = os.waitpid(pid, 0)
    code = os.waitstatus_to_exitcode(status)
    listing = _run(["iptables", "-L", "-v", "-x", "-n"]).stdout
    if any(g[0].version == 6 for g, *_ in allows):
        listing6 = _run(["ip6tables", "-L", "-v", "-x", "-n"]).stdout
    else:
        listing6 = ""
    d4, a4 = counters(listing)
    d6, a6 = counters(listing6)
    print(MARK + json.dumps({"dropped": d4 + d6, "accepted": a4 + a6, "exit": code, "source": source_address(allows)}),
          file=sys.stderr, flush=True)
    return code if code >= 0 else 128 - code


def source_address(allows):
    """The address of this container that packets to the first allowed target leave from. Nothing is sent: a UDP
    socket is only connected. The evidence record names it, so a reader can match it with the target's own logs."""
    for entry in allows:
        target = entry[0][0]
        family = socket.AF_INET6 if target.version == 6 else socket.AF_INET
        try:
            with socket.socket(family, socket.SOCK_DGRAM) as s:
                s.connect((str(target), 9))
                return str(s.getsockname()[0])
        except OSError:
            continue
    return "unknown"


if __name__ == "__main__":
    sys.exit(main())
