#!/usr/bin/env python3
"""Sync MetaCubeX + Anti-AD upstream rulesets into Clash (.mrs), QX (.list), and Loon (.list)."""
import datetime
import ipaddress
import os
import sys
import urllib.request

DIST_DIR = os.environ.get("DIST_DIR", "dist")
CLASH_DIR = os.path.join(DIST_DIR, "clash")
QX_DIR = os.path.join(DIST_DIR, "quantumultx")
LOON_DIR = os.path.join(DIST_DIR, "loon")
ADGUARD_DIR = os.path.join(DIST_DIR, "adguard")

MCX_BASE = "https://raw.githubusercontent.com/MetaCubeX/meta-rules-dat/meta/geo"
ANTI_AD_MRS = "https://raw.githubusercontent.com/privacy-protection-tools/anti-ad.github.io/master/docs/mihomo.mrs"
ANTI_AD_DOMAINS = "https://anti-ad.net/domains.txt"

# 16 Clash / Stash binary .mrs rulesets
CLASH_TASKS = [
    ("private.mrs", f"{MCX_BASE}/geosite/private.mrs"),
    ("private-ip.mrs", f"{MCX_BASE}/geoip/private.mrs"),
    ("anti-ad.mrs", ANTI_AD_MRS),
    ("ai.mrs", f"{MCX_BASE}/geosite/category-ai-!cn.mrs"),
    ("apple.mrs", f"{MCX_BASE}/geosite/apple.mrs"),
    ("youtube.mrs", f"{MCX_BASE}/geosite/youtube.mrs"),
    ("google.mrs", f"{MCX_BASE}/geosite/google.mrs"),
    ("google-ip.mrs", f"{MCX_BASE}/geoip/google.mrs"),
    ("microsoft.mrs", f"{MCX_BASE}/geosite/microsoft.mrs"),
    ("github.mrs", f"{MCX_BASE}/geosite/github.mrs"),
    ("docker.mrs", f"{MCX_BASE}/geosite/docker.mrs"),
    ("paypal.mrs", f"{MCX_BASE}/geosite/paypal.mrs"),
    ("oracle.mrs", f"{MCX_BASE}/geosite/oracle.mrs"),
    ("amazon.mrs", f"{MCX_BASE}/geosite/amazon.mrs"),
    ("cn.mrs", f"{MCX_BASE}/geosite/cn.mrs"),
    ("gfw.mrs", f"{MCX_BASE}/geosite/gfw.mrs"),
    ("geolocation-!cn.mrs", f"{MCX_BASE}/geosite/geolocation-!cn.mrs"),
    ("cn-ip.mrs", f"{MCX_BASE}/geoip/cn.mrs"),
]

# 13 Quantumult X & Loon text .list rulesets (pure lowercase filenames)
# (filename, qx_default_policy, sources, qx_extras, loon_extras)
TEXT_TASKS = [
    ("lan.list", "direct", [
        ("domain", f"{MCX_BASE}/geosite/private.list"),
        ("ip", f"{MCX_BASE}/geoip/private.list"),
    ], [], []),
    ("anti-ad.list", "reject", [
        ("plain_domain", ANTI_AD_DOMAINS),
    ], [], []),
    ("ai.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/category-ai-!cn.list"),
    ], [], []),
    ("apple.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/apple.list"),
    ], ["ip-cidr, 17.0.0.0/8, proxy"], ["IP-CIDR,17.0.0.0/8,no-resolve"]),
    ("youtube.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/youtube.list"),
    ], [], []),
    ("google.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/google.list"),
        ("ip", f"{MCX_BASE}/geoip/google.list"),
    ], [], []),
    ("microsoft.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/microsoft.list"),
    ], [], []),
    ("github.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/github.list"),
    ], [], []),
    ("docker.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/docker.list"),
    ], [], []),
    ("paypal.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/paypal.list"),
    ], [], []),
    ("oracle.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/oracle.list"),
    ], [], []),
    ("amazon.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/amazon.list"),
    ], [], []),
    ("gfw.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/gfw.list"),
    ], [], []),
    ("china.list", "direct", [
        ("domain", f"{MCX_BASE}/geosite/cn.list"),
        ("ip", f"{MCX_BASE}/geoip/cn.list"),
    ], [], []),
    ("global.list", "proxy", [
        ("domain", f"{MCX_BASE}/geosite/geolocation-!cn.list"),
    ], [], []),
]


def fetch_bytes(url: str) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "proxy-rules-sync/1.0"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return resp.read()


def convert_domain_qx(raw: str, policy: str, is_plain: bool = False) -> str | None:
    s = raw.strip()
    if not s or s.startswith("#") or s.startswith(";"):
        return None
    if is_plain:
        return f"host-wildcard, {s}, {policy}" if "*" in s else f"host-suffix, {s}, {policy}"
    if s.startswith("+."):
        dom = s[2:]
        return f"host-wildcard, *.{dom}, {policy}" if "*" in dom else f"host-suffix, {dom}, {policy}"
    if s.startswith("."):
        dom = s[1:]
        return f"host-wildcard, *.{dom}, {policy}" if "*" in dom else f"host-suffix, {dom}, {policy}"
    if "*" in s:
        return f"host-wildcard, {s}, {policy}"
    return f"host, {s}, {policy}"


def convert_domain_loon(raw: str, is_plain: bool = False) -> str | None:
    s = raw.strip()
    if not s or s.startswith("#") or s.startswith(";"):
        return None
    if is_plain:
        return None if "*" in s else f"DOMAIN-SUFFIX,{s}"
    if s.startswith("+."):
        dom = s[2:]
        return None if "*" in dom else f"DOMAIN-SUFFIX,{dom}"
    if s.startswith("."):
        dom = s[1:]
        return None if "*" in dom else f"DOMAIN-SUFFIX,{dom}"
    if "*" in s:
        return None
    return f"DOMAIN,{s}"


def convert_ip(raw: str) -> tuple[str | None, str | None]:
    s = raw.strip()
    if not s or s.startswith("#") or s.startswith(";"):
        return None, None
    try:
        net = ipaddress.ip_network(s, strict=False)
    except ValueError:
        return None, None
    cidr = net.with_prefixlen
    if net.version == 4:
        return f"ip-cidr, {cidr}", f"IP-CIDR,{cidr},no-resolve"
    return f"ip6-cidr, {cidr}", f"IP-CIDR6,{cidr},no-resolve"


def main() -> int:
    os.makedirs(CLASH_DIR, exist_ok=True)
    os.makedirs(QX_DIR, exist_ok=True)
    os.makedirs(LOON_DIR, exist_ok=True)
    os.makedirs(ADGUARD_DIR, exist_ok=True)
    now = datetime.datetime.now(datetime.timezone.utc).strftime("%Y-%m-%d %H:%M:%S UTC")
    failed = 0

    for filename, url in CLASH_TASKS:
        try:
            data = fetch_bytes(url)
            if len(data) < 32:
                raise RuntimeError(f"response too small ({len(data)} bytes)")
            with open(os.path.join(CLASH_DIR, filename), "wb") as f:
                f.write(data)
            print(f"[OK] clash/{filename:22s} {len(data):>9d} bytes")
        except Exception as e:
            failed += 1
            print(f"[ERR] clash/{filename}: {e}", file=sys.stderr)

    for filename, policy, sources, qx_extras, loon_extras in TEXT_TASKS:
        qx_seen: set[str] = set()
        qx_rules: list[str] = []
        loon_seen: set[str] = set()
        loon_rules: list[str] = []
        try:
            for kind, url in sources:
                lines = fetch_bytes(url).decode("utf-8", errors="ignore").splitlines()
                for line in lines:
                    if kind == "domain":
                        qr = convert_domain_qx(line, policy, is_plain=False)
                        lr = convert_domain_loon(line, is_plain=False)
                    elif kind == "plain_domain":
                        qr = convert_domain_qx(line, policy, is_plain=True)
                        lr = convert_domain_loon(line, is_plain=True)
                    elif kind == "ip":
                        qbase, lr = convert_ip(line)
                        qr = f"{qbase}, {policy}" if qbase else None
                    else:
                        qr, lr = None, None
                    if qr and qr not in qx_seen:
                        qx_seen.add(qr)
                        qx_rules.append(qr)
                    if lr and lr not in loon_seen:
                        loon_seen.add(lr)
                        loon_rules.append(lr)

            for ex in qx_extras:
                if ex not in qx_seen:
                    qx_seen.add(ex)
                    qx_rules.append(ex)
            for ex in loon_extras:
                if ex not in loon_seen:
                    loon_seen.add(ex)
                    loon_rules.append(ex)

            if not qx_rules or not loon_rules:
                raise RuntimeError(f"empty ruleset generated for {filename}")

            with open(os.path.join(QX_DIR, filename), "w", encoding="utf-8") as f:
                f.write(f"# {filename} | QX | policy: {policy} | updated: {now} | total: {len(qx_rules)}\n")
                f.write("\n".join(qx_rules) + "\n")

            with open(os.path.join(LOON_DIR, filename), "w", encoding="utf-8") as f:
                f.write(f"# {filename} | Loon | updated: {now} | total: {len(loon_rules)}\n")
                f.write("\n".join(loon_rules) + "\n")

            print(f"[OK] {filename:16s} QX={len(qx_rules):>7d}  Loon={len(loon_rules):>7d}")
        except Exception as e:
            failed += 1
            print(f"[ERR] {filename}: {e}", file=sys.stderr)

    # AdGuardHome DNS filter (||domain^) from Anti-AD
    try:
        adg_seen: set[str] = set()
        adg_rules: list[str] = []
        for line in fetch_bytes(ANTI_AD_DOMAINS).decode("utf-8", errors="ignore").splitlines():
            s = line.strip()
            if not s or s.startswith("#") or s.startswith(";") or "*" in s:
                continue
            rule = f"||{s}^"
            if rule not in adg_seen:
                adg_seen.add(rule)
                adg_rules.append(rule)
        if not adg_rules:
            raise RuntimeError("empty ruleset generated for adguard/anti-ad.txt")
        with open(os.path.join(ADGUARD_DIR, "anti-ad.txt"), "w", encoding="utf-8") as f:
            f.write(f"! Title: anti-ad (AdGuardHome)\n! Updated: {now}\n! Total: {len(adg_rules)}\n")
            f.write("\n".join(adg_rules) + "\n")
        print(f"[OK] adguard/anti-ad.txt    {len(adg_rules):>7d} rules")
    except Exception as e:
        failed += 1
        print(f"[ERR] adguard/anti-ad.txt: {e}", file=sys.stderr)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
