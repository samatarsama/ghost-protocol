#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
subdork.py - subdomene-oppslag og Google/Bing-dorking i ett verktøy.

  python3 subdork.py                     interaktiv meny
  python3 subdork.py subs example.com    list subdomener
  python3 subdork.py dork example.com    lag Google/Bing-dorker
  python3 subdork.py all  example.com    begge deler

Krever bare Python 3.8+ (ingen pip-pakker).
Bruk verktøyet kun på domener du eier eller har tillatelse til å teste.
"""

import argparse
import concurrent.futures as cf
import csv
import html
import json
import os
import random
import re
import socket
import string
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
import webbrowser

VERSION = "1.0"
UA = "Mozilla/5.0 (X11; Linux x86_64) subdork/" + VERSION
LABEL = r"[a-z0-9_](?:[a-z0-9_-]{0,61}[a-z0-9_])?"


def log(msg=""):
    """Statusmeldinger går til stderr, slik at stdout kan sendes videre i en pipe."""
    print(msg, file=sys.stderr, flush=True)


def short(err, n=70):
    text = str(err).strip().replace("\n", " ") or err.__class__.__name__
    return text if len(text) <= n else text[: n - 1] + "…"


def normalize_domain(raw):
    """'https://www.Example.com/side' -> 'example.com'. Kaster ValueError ved ugyldig domene."""
    d = raw.strip().lower()
    d = re.sub(r"^[a-z][a-z0-9+.-]*://", "", d)
    d = re.split(r"[/?#]", d, maxsplit=1)[0]
    d = d.split("@")[-1].split(":")[0].strip(".")
    if d.startswith("*."):
        d = d[2:]
    if d.startswith("www.") and d.count(".") >= 2:
        d = d[4:]
    try:
        d = d.encode("idna").decode("ascii")  # blåbær.no -> xn--blbr-roah.no
    except UnicodeError:
        pass
    if not re.match(rf"^(?:{LABEL}\.)+[a-z0-9-]{{2,63}}$", d):
        raise ValueError(raw)
    return d


# --------------------------------------------------------------------------
# Del 1: subdomener
# --------------------------------------------------------------------------

def http_get(url, timeout=30, headers=None, retries=0, backoff=3.0):
    hdrs = {"User-Agent": UA, "Accept": "*/*"}
    hdrs.update(headers or {})
    last = RuntimeError("ukjent feil")
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, headers=hdrs)
            with urllib.request.urlopen(req, timeout=timeout) as resp:
                return resp.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as e:
            last = RuntimeError(f"HTTP {e.code}")
            if e.code not in (429, 500, 502, 503, 504):
                break
        except Exception as e:  # tidsavbrudd, DNS-feil, brutt forbindelse ...
            last = RuntimeError(short(getattr(e, "reason", e)))
        if attempt < retries:
            time.sleep(backoff * (attempt + 1))
    raise last


def load_json(text):
    try:
        return json.loads(text)
    except ValueError:
        raise RuntimeError("ugyldig svar (ikke JSON) - kilden er trolig overbelastet")


def src_crtsh(d, t):
    """Certificate Transparency-logger via crt.sh (ofte treg, derfor nye forsøk)."""
    rows = load_json(http_get(f"https://crt.sh/?q=%25.{d}&output=json", timeout=max(t, 40), retries=2))
    out = set()
    for row in rows:
        for key in ("name_value", "common_name"):
            out.update(str(row.get(key) or "").split("\n"))
    return out


def src_certspotter(d, t):
    """Certificate Transparency via Cert Spotter (sidevis, begrenset uten nøkkel)."""
    out, after = set(), None
    for _ in range(8):
        url = f"https://api.certspotter.com/v1/issuances?domain={d}&include_subdomains=true&expand=dns_names"
        if after:
            url += f"&after={after}"
        try:
            rows = load_json(http_get(url, timeout=t))
        except RuntimeError:
            if out:  # kvoten tok slutt midt i - behold det vi har
                break
            raise
        if not rows:
            break
        for row in rows:
            out.update(row.get("dns_names") or [])
        after = rows[-1].get("id")
        if not after:
            break
    return out


def src_hackertarget(d, t):
    """Passiv DNS fra HackerTarget (noen få gratis oppslag per dag per IP)."""
    txt = http_get(f"https://api.hackertarget.com/hostsearch/?q={d}", timeout=t)
    out = {line.split(",")[0] for line in txt.splitlines() if "," in line}
    if not out and re.search(r"error|api count|quota", txt, re.I):
        raise RuntimeError(txt)
    return out


def src_otx(d, t):
    """Passiv DNS fra AlienVault OTX. Sett OTX_API_KEY for høyere kvote."""
    key = os.environ.get("OTX_API_KEY")
    headers = {"X-OTX-API-KEY": key} if key else None
    data = load_json(http_get(
        f"https://otx.alienvault.com/api/v1/indicators/domain/{d}/passive_dns", timeout=t, headers=headers))
    return {str(r.get("hostname") or "") for r in data.get("passive_dns") or []}


def src_urlscan(d, t):
    """Vertsnavn sett i offentlige skanninger hos urlscan.io."""
    data = load_json(http_get(f"https://urlscan.io/api/v1/search/?q=domain:{d}&size=100", timeout=t))
    out = set()
    for r in data.get("results") or []:
        for part in ("page", "task"):
            out.add(str((r.get(part) or {}).get("domain") or ""))
    return out


def src_rapiddns(d, t):
    """Passiv DNS fra RapidDNS (leser vertsnavn ut av HTML-siden)."""
    txt = html.unescape(http_get(f"https://rapiddns.io/subdomain/{d}?full=1", timeout=t))
    pattern = rf"(?<![\w.%-])((?:{LABEL}\.)+{re.escape(d)})(?![\w-])"
    return set(re.findall(pattern, txt, re.I))


def src_wayback(d, t):
    """Vertsnavn fra URL-er arkivert i Wayback Machine (treg for store domener)."""
    url = ("https://web.archive.org/cdx/search/cdx?url=" + d +
           "&matchType=domain&fl=original&collapse=urlkey&limit=20000")
    out = set()
    for line in http_get(url, timeout=max(t, 45)).splitlines():
        line = line.strip()
        if not line:
            continue
        if "://" not in line:
            line = "http://" + line
        try:
            host = urllib.parse.urlsplit(line).hostname
        except ValueError:
            continue
        if host:
            out.add(host)
    return out


SOURCES = {
    "crtsh": src_crtsh,
    "certspotter": src_certspotter,
    "hackertarget": src_hackertarget,
    "otx": src_otx,
    "urlscan": src_urlscan,
    "rapiddns": src_rapiddns,
    "wayback": src_wayback,
}

WORDLIST = """www mail webmail smtp pop pop3 imap mx mx1 mx2 ns ns1 ns2 ns3 ns4 dns dns1 dns2 ftp sftp ssh vpn
remote gateway gw proxy cdn static assets img images media files download downloads upload api api2 app apps m
mobile web portal intranet extranet admin administrator cpanel whm panel dashboard login sso auth id account
accounts my secure shop store pay payment billing blog news forum wiki docs doc help support status kb dev
development test testing stage staging qa uat beta demo sandbox preprod prod old new legacy backup db database
mysql sql redis git gitlab jenkins ci jira confluence grafana monitor monitoring kibana cloud s3 storage exchange
owa autodiscover lyncdiscover sip crm erp hr careers jobs events video tv chat meet calendar search analytics
stats tracking email newsletter mta relay server host vps node edge lb origin internal corp office partner
partners customer client clients en no se dk de fr us uk eu""".split()


def make_cleaner(domain):
    valid = re.compile(rf"^(?:{LABEL}\.)*{re.escape(domain)}$")

    def clean(name):
        n = str(name).strip().lower().rstrip(".")
        while n.startswith("*."):
            n = n[2:]
        return n if valid.match(n) else None

    return clean


def gather_passive(domain, names, timeout):
    """Spør alle valgte kilder samtidig. Returnerer {vertsnavn: {kilder}}."""
    clean = make_cleaner(domain)
    found = {}
    with cf.ThreadPoolExecutor(max_workers=max(1, len(names))) as pool:
        futures = {pool.submit(SOURCES[n], domain, timeout): n for n in names}
        for fut in cf.as_completed(futures):
            name = futures[fut]
            try:
                raw = fut.result()
            except Exception as e:
                log(f"  [!] {name:<13}feilet: {short(e)}")
                continue
            hosts = {h for h in map(clean, raw) if h and h != domain}
            for h in hosts:
                found.setdefault(h, set()).add(name)
            log(f"  [+] {name:<13}{len(hosts)}")
    return found


def resolve(host):
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except (OSError, UnicodeError):
        return []
    return sorted({info[4][0] for info in infos})


def resolve_many(hosts, threads):
    hosts = list(hosts)
    if not hosts:
        return {}
    with cf.ThreadPoolExecutor(max_workers=max(1, min(threads, len(hosts)))) as pool:
        return dict(zip(hosts, pool.map(resolve, hosts)))


def wildcard_ips(domain):
    """IP-er som et tilfeldig, ikke-eksisterende navn peker på (wildcard-DNS)."""
    ips = set()
    for _ in range(2):
        label = "".join(random.choices(string.ascii_lowercase + string.digits, k=16))
        ips.update(resolve(f"{label}.{domain}"))
    return ips


def run_subs(domain, args):
    names = list(SOURCES)
    if args.sources:
        names = [n.strip().lower() for n in args.sources.split(",") if n.strip()]
        unknown = [n for n in names if n not in SOURCES]
        if unknown:
            sys.exit(f"Ukjent kilde: {', '.join(unknown)}. Gyldige: {', '.join(SOURCES)}")

    log(f"\n== Subdomener for {domain} ==")
    log(f"Spør {len(names)} passive kilder ...")
    found = gather_passive(domain, names, args.timeout)

    if args.brute:
        words = WORDLIST
        if args.wordlist:
            with open(args.wordlist, encoding="utf-8", errors="replace") as fh:
                words = [w.strip().lower() for w in fh if w.strip() and not w.startswith("#")]
        wild = wildcard_ips(domain)
        if wild:
            log(f"  [i] wildcard-DNS oppdaget ({', '.join(sorted(wild))}) - slike treff filtreres bort")
        log(f"Tester {len(words)} vanlige navn mot DNS ...")
        hits = 0
        for host, ips in resolve_many([f"{w}.{domain}" for w in words], args.threads).items():
            if ips and not (wild and set(ips) <= wild):
                found.setdefault(host, set()).add("brute")
                hits += 1
        log(f"  [+] {'brute':<13}{hits}")

    ips = {}
    if args.resolve or args.live:
        log(f"Slår opp IP for {len(found)} navn ...")
        ips = resolve_many(sorted(found), args.threads)

    rows = []
    for host in sorted(found, key=lambda h: h.split(".")[::-1]):
        addr = ips.get(host)
        if args.live and not addr:
            continue
        rows.append({"host": host, "ips": addr or [], "sources": sorted(found[host])})

    width = max((len(r["host"]) for r in rows), default=0)
    for r in rows:
        if args.resolve or args.live:
            print(f"{r['host']:<{width}}  {', '.join(r['ips']) or '-'}")
        else:
            print(r["host"])

    what = "subdomener med DNS-svar" if args.live else "subdomener"
    log(f"\nFant {len(rows)} {what} for {domain}.")
    if not rows:
        log("Ingen treff. Kildene kan være nede eller ha brukt opp kvoten - prøv igjen litt senere.")
    if args.output:
        save_subs(args.output, domain, rows)
        log(f"Lagret til {args.output}")
    return rows


def save_subs(path, domain, rows):
    ext = os.path.splitext(path)[1].lower()
    with open(path, "w", encoding="utf-8", newline="") as fh:
        if ext == ".json":
            json.dump({"domain": domain, "count": len(rows), "subdomains": rows}, fh, indent=2)
        elif ext == ".csv":
            w = csv.writer(fh)
            w.writerow(["host", "ips", "sources"])
            for r in rows:
                w.writerow([r["host"], " ".join(r["ips"]), " ".join(r["sources"])])
        else:
            fh.write("\n".join(r["host"] for r in rows) + ("\n" if rows else ""))


# --------------------------------------------------------------------------
# Del 2: Google/Bing-dorking
# --------------------------------------------------------------------------
# Verktøyet bygger søkene og lenkene; selve søket kjører i nettleseren din.
# (Google og Bing blokkerer automatisk skraping med CAPTCHA.)
# Bing har ikke inurl:, så Bing-variantene bruker intitle:/inbody: i stedet.

ENGINES = {
    "google": ("Google", "https://www.google.com/search?q="),
    "bing": ("Bing", "https://www.bing.com/search?q="),
}

_DOCS = "(filetype:pdf OR filetype:doc OR filetype:docx OR filetype:xls OR filetype:xlsx OR filetype:ppt OR filetype:pptx OR filetype:csv)"
_CONF = "(ext:env OR ext:ini OR ext:conf OR ext:cfg OR ext:yml OR ext:bak OR ext:old OR ext:sql OR ext:log)"
_CODE = "(site:github.com OR site:gitlab.com OR site:pastebin.com OR site:trello.com)"
_CLOUD = "(site:s3.amazonaws.com OR site:blob.core.windows.net OR site:storage.googleapis.com)"

# (nøkkel, tittel, Google-søk, Bing-søk) - {d} byttes ut med domenet
DORKS = [
    ("subdomener", "Indekserte subdomener",
     "site:*.{d} -site:www.{d}",
     "site:{d} -site:www.{d}"),
    ("innlogging", "Innloggings- og adminsider",
     'site:{d} (inurl:login OR inurl:signin OR inurl:admin OR intitle:"log in" OR intitle:"logg inn")',
     'site:{d} (intitle:login OR intitle:"sign in" OR intitle:admin OR intitle:"logg inn")'),
    ("dokumenter", "Offentlige dokumenter",
     "site:{d} " + _DOCS,
     "site:{d} " + _DOCS),
    ("mapper", "Åpne mappelister",
     'site:{d} intitle:"index of"',
     'site:{d} intitle:"index of"'),
    ("konfig", "Konfig-, logg- og backupfiler",
     "site:{d} " + _CONF,
     "site:{d} " + _CONF),
    ("feil", "Feilmeldinger som lekker detaljer",
     'site:{d} (intext:"sql syntax" OR intext:"fatal error" OR intext:"stack trace" OR intext:"warning: mysql")',
     'site:{d} (inbody:"sql syntax" OR inbody:"fatal error" OR inbody:"stack trace")'),
    ("api", "API-er og API-dokumentasjon",
     'site:{d} (inurl:api OR inurl:swagger OR inurl:graphql OR intitle:"swagger ui")',
     'site:{d} (intitle:"swagger ui" OR intitle:"api documentation" OR inbody:graphql)'),
    ("kode", "Omtale i kode og notater andre steder",
     '"{d}" ' + _CODE,
     '"{d}" ' + _CODE),
    ("sky", "Skylagring som nevner domenet",
     '"{d}" ' + _CLOUD,
     '"{d}" ' + _CLOUD),
]
DORK_KEYS = [d[0] for d in DORKS]


def build_dorks(domain, engine="both", categories=None, custom=None):
    engines = list(ENGINES) if engine == "both" else [engine]
    wanted = categories or DORK_KEYS
    items = []
    for key, title, g_query, b_query in DORKS:
        if key in wanted:
            for eng in engines:
                template = g_query if eng == "google" else b_query
                items.append((eng, key, title, template.replace("{d}", domain)))
    for q in custom or []:
        query = q.replace("{d}", domain) if "{d}" in q else f"site:{domain} {q}"
        for eng in engines:
            items.append((eng, "egen", "Eget søk", query))
    return [
        {"engine": ENGINES[eng][0], "category": key, "title": title, "query": query,
         "url": ENGINES[eng][1] + urllib.parse.quote_plus(query)}
        for eng, key, title, query in items
    ]


def dorks_html(domain, dorks):
    rows = "\n".join(
        '<li><a href="{u}" target="_blank" rel="noopener noreferrer"><b>{e}</b> · {t}</a>'
        "<code>{q}</code></li>".format(
            u=html.escape(d["url"], quote=True), e=html.escape(d["engine"]),
            t=html.escape(d["title"]), q=html.escape(d["query"]))
        for d in dorks)
    return f"""<!DOCTYPE html>
<html lang="no"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Dorker for {html.escape(domain)}</title>
<style>
:root{{color-scheme:light dark}}
body{{font:16px/1.5 system-ui,sans-serif;max-width:46rem;margin:0 auto;padding:1.25rem}}
h1{{font-size:1.3rem}} ul{{list-style:none;padding:0}}
li{{padding:.8rem 0;border-bottom:1px solid #8884}}
a{{display:block;text-decoration:none}}
code{{display:block;margin-top:.3rem;font-size:.82rem;opacity:.75;word-break:break-word}}
</style></head><body>
<h1>Dorker for {html.escape(domain)}</h1>
<p>Trykk på en lenke for å kjøre søket i nettleseren.</p>
<ul>
{rows}
</ul>
</body></html>
"""


def run_dorks(domain, args):
    cats = None
    if args.category:
        cats = [c.strip().lower() for c in args.category.split(",") if c.strip()]
        unknown = [c for c in cats if c not in DORK_KEYS]
        if unknown:
            sys.exit(f"Ukjent kategori: {', '.join(unknown)}. Gyldige: {', '.join(DORK_KEYS)}")
    elif args.query:
        cats = []  # bare egne søk når -q er gitt uten -c

    dorks = build_dorks(domain, args.engine, cats, args.query)
    log(f"\n== Dorker for {domain} ==")
    for d in dorks:
        print(f"\n[{d['engine']}] {d['title']}")
        print(f"  {d['query']}")
        print(f"  {d['url']}")
    log(f"\n{len(dorks)} søk laget.")

    if args.html:
        with open(args.html, "w", encoding="utf-8") as fh:
            fh.write(dorks_html(domain, dorks))
        log(f"Klikkbar liste lagret til {args.html}")
    if args.open:
        log("Åpner søkene i nettleseren ...")
        for d in dorks:
            webbrowser.open(d["url"])
            time.sleep(1.5)
    return dorks


# --------------------------------------------------------------------------
# Kommandolinje
# --------------------------------------------------------------------------

def build_parser():
    dom = argparse.ArgumentParser(add_help=False)
    dom.add_argument("domain", help="domene, f.eks. example.com")

    so = argparse.ArgumentParser(add_help=False)
    g = so.add_argument_group("subdomener")
    g.add_argument("-s", "--sources", metavar="A,B", help="bare disse kildene: " + ",".join(SOURCES))
    g.add_argument("-r", "--resolve", action="store_true", help="vis IP-adresser (DNS-oppslag)")
    g.add_argument("--live", action="store_true", help="vis bare navn som faktisk svarer i DNS")
    g.add_argument("-b", "--brute", action="store_true", help="test også vanlige navn mot DNS (aktivt)")
    g.add_argument("-w", "--wordlist", metavar="FIL", help="egen ordliste til --brute (ett navn per linje)")
    g.add_argument("-t", "--threads", type=int, default=30, help="samtidige DNS-oppslag (30)")
    g.add_argument("--timeout", type=int, default=30, help="sekunder per kilde (30)")
    g.add_argument("-o", "--output", metavar="FIL", help="lagre resultat (.txt, .csv eller .json)")

    do = argparse.ArgumentParser(add_help=False)
    g = do.add_argument_group("dorking")
    g.add_argument("-e", "--engine", choices=["google", "bing", "both"], default="both", help="søkemotor (both)")
    g.add_argument("-c", "--category", metavar="A,B", help="bare disse kategoriene: " + ",".join(DORK_KEYS))
    g.add_argument("-q", "--query", action="append", metavar="SØK",
                   help="eget søk, kan gjentas. {d} = domenet, ellers legges site:domene foran")
    g.add_argument("--open", action="store_true", help="åpne søkene i nettleseren")
    g.add_argument("--html", metavar="FIL", help="lagre en klikkbar HTML-side med alle søkene")

    p = argparse.ArgumentParser(
        prog="subdork.py",
        description="Subdomene-oppslag og Google/Bing-dorking i ett verktøy. Kjør uten argumenter for meny.",
        epilog="Bruk kun på domener du eier eller har tillatelse til å teste.")
    p.add_argument("--version", action="version", version="subdork " + VERSION)
    sub = p.add_subparsers(dest="cmd")
    sub.add_parser("subs", parents=[dom, so], help="list subdomener for et domene")
    sub.add_parser("dork", parents=[dom, do], help="lag Google/Bing-dorker for et domene")
    sub.add_parser("all", parents=[dom, so, do], help="begge deler")
    return p


def ask(prompt, default=""):
    try:
        answer = input(prompt).strip()
    except EOFError:
        answer = ""
    return answer or default


def interactive(parser):
    print("subdork " + VERSION + " - subdomener + Google/Bing-dorking")
    print("Bruk kun på domener du eier eller har tillatelse til å teste.\n")
    domain = ask("Domene (f.eks. example.com): ")
    if not domain:
        parser.print_help()
        return None
    print("\n  1) Subdomener\n  2) Google/Bing-dorker\n  3) Begge")
    cmd = {"1": "subs", "2": "dork", "3": "all"}.get(ask("Valg [1]: ", "1"), "subs")
    argv = [cmd, domain]
    if cmd in ("subs", "all") and ask("Vis IP-adresser? [j/N]: ").lower().startswith("j"):
        argv.append("--resolve")
    if cmd in ("dork", "all"):
        if ask("Lagre klikkbar HTML-liste (dorker.html)? [J/n]: ", "j").lower().startswith("j"):
            argv += ["--html", "dorker.html"]
    return parser.parse_args(argv)


def main(argv=None):
    for stream in (sys.stdout, sys.stderr):
        try:
            stream.reconfigure(encoding="utf-8", errors="replace")
        except (AttributeError, ValueError):
            pass
    parser = build_parser()
    args = parser.parse_args(argv)
    if not args.cmd:
        args = interactive(parser)
        if args is None:
            return 1
    try:
        domain = normalize_domain(args.domain)
    except ValueError:
        sys.exit(f"Ugyldig domene: {args.domain!r}. Skriv det som example.com")
    if args.cmd in ("subs", "all"):
        run_subs(domain, args)
    if args.cmd in ("dork", "all"):
        run_dorks(domain, args)
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        log("\nAvbrutt.")
        sys.exit(130)
