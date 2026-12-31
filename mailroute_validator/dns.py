"""Windows DNS resolver, mail routing classification, and TTL cache."""
import base64
import ipaddress
import json
import re
import subprocess
import time

VERSION = 1
POSITIVE_TTL = 86400
NEGATIVE_TTL = 300
UNKNOWN_TTL = 60
BATCH_SIZE = 12
LOCAL = re.compile(r"[A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]+\Z")
LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\Z")
def email_domain(email):
    email = email.strip()
    if len(email) > 254 or email.count("@") != 1:
        return None
    local, domain = email.rsplit("@", 1)
    if not local or len(local) > 64 or not LOCAL.fullmatch(local):
        return None
    if local.startswith(".") or local.endswith(".") or ".." in local:
        return None
    try:
        domain = domain.encode("idna").decode("ascii").lower()
    except UnicodeError:
        return None
    if len(local) + 1 + len(domain) > 254 or len(domain) > 253 or "." not in domain or not all(
        LABEL.fullmatch(x) for x in domain.split(".")
    ):
        return None
    return domain


def dns_result(status, mx=(), detail="", now=None, ttl=None):
    if ttl is None:
        ttl = UNKNOWN_TTL if status == "dns_unknown" else NEGATIVE_TTL
    return {"status": status, "mx": list(mx), "detail": detail,
            "checked": time.time() if now is None else now, "ttl": ttl}


def access_denied(item):
    detail = str(item.get("detail", "")).lower()
    return item.get("status") == "dns_unknown" and (
        detail.startswith(("5,", "10013,")) or "access_denied" in detail
        or "access is denied" in detail or "permissionerror" in detail)


def normal_host(value):
    return str(value).strip().lower().rstrip(".") or "."


def classify(raw, now=None):
    if raw.get("error"):
        code = raw["error"]
        if "DNS_ERROR_RCODE_NAME_ERROR" in code:
            return dns_result("nxdomain", detail=code, now=now)
        if "DNS_INFO_NO_RECORDS" in code or "DNS_ERROR_RCODE_NO_ERROR" in code:
            pass
        else:
            return dns_result("dns_unknown", detail=code, now=now)
    mx = sorted(set(normal_host(x) for x in raw.get("mx", []) if x is not None))
    preferences = {}
    ttls = []
    for record in raw.get("mx_records") or []:
        try:
            name = normal_host(record["host"])
            priority = int(record["priority"])
            if name in mx and 0 <= priority <= 65535:
                preferences[name] = min(priority, preferences.get(name, priority))
                if record.get("ttl") is not None:
                    ttls.append(max(0, int(record["ttl"])))
        except (KeyError, TypeError, ValueError):
            continue
    for ttl in raw.get("alias_ttls") or []:
        try:
            ttls.append(max(0, int(ttl)))
        except (ValueError, TypeError):
            pass
    ttl = min([POSITIVE_TTL] + ttls) if ttls else NEGATIVE_TTL
    if preferences:
        mx.sort(key=lambda host: (preferences.get(host, 65536), host))
    if mx == ["."]:
        if preferences.get(".", 0) != 0:
            return dns_result("dns_unknown", mx, detail="Malformed null MX preference.", now=now)
        return dns_result("null_mx", mx, detail="Domain explicitly does not accept email.", now=now, ttl=min(ttl, NEGATIVE_TTL))
    if "." in mx:
        return dns_result("dns_unknown", mx, detail="Conflicting null and real MX records.", now=now)
    if mx:
        if any(not email_domain("check@" + host) for host in mx):
            return dns_result("dns_unknown", mx, "Invalid MX hostname.", now=now)
        result = dns_result("mx_present", mx, now=now, ttl=ttl)
        if len(preferences) == len(mx):
            result["mx_preferences"] = preferences
        return result
    if raw.get("fallback_error"):
        error = str(raw["fallback_error"])
        if access_denied({"status": "dns_unknown", "detail": error}):
            return dns_result("dns_unknown", detail=error, now=now)
    addresses = []
    for record in raw.get("fallback") or []:
        try:
            address = ipaddress.ip_address(record["address"])
            addresses.append((address, max(0, int(record["ttl"]))))
        except (KeyError, ValueError, TypeError):
            continue
    domain = raw.get("domain", "")
    if addresses and all(address.is_global for address, _ in addresses) and email_domain("check@" + domain):
        result = dns_result("implicit_mx", [domain], "Public A/AAAA fallback; mailbox unconfirmed.",
                            now=now, ttl=min([POSITIVE_TTL] + ttls + [ttl for _, ttl in addresses]))
        result["mx_preferences"] = {domain: 0}
        return result
    return dns_result("no_mx", detail="No explicit MX; public A/AAAA route unconfirmed.", now=now)


def lookup_batch(domains):
    """One Windows resolver process per batch, using the configured DNS.

    Stream one JSON record per domain; keep completed results if a process times
    out. Do not retry denied/failed queries via another resolver.
    """
    domains = list(dict.fromkeys(domains))
    if not domains:
        return {}
    if any(email_domain("check@" + d) != d for d in domains):
        raise ValueError("Invalid or noncanonical DNS domain")
    ps = """
$ErrorActionPreference = 'Stop'
$ProgressPreference = 'SilentlyContinue'
[Console]::OutputEncoding = New-Object System.Text.UTF8Encoding($false)
function IsDenied($e) {
  return ($e -match '^(5|10013),' -or $e -match 'ACCESS_DENIED|Access is denied')
}
foreach ($domain in @(%s)) {
  $out = @{domain=$domain;mx=@();mx_records=@();alias_ttls=@();fallback=@()}
  $name = $domain + '.'
  try {
    $rr = @(Resolve-DnsName -Name $name -Type MX -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
    $m = @($rr | Where-Object { $_.Type -eq 'MX' -and $_.Section -eq 'Answer' })
    $out.mx = @($m | ForEach-Object { if ([string]::IsNullOrEmpty($_.NameExchange)) { '.' } else { $_.NameExchange } })
    $out.mx_records = @($m | ForEach-Object { @{host= $(if ([string]::IsNullOrEmpty($_.NameExchange)) { '.' } else { $_.NameExchange });priority=$_.Preference;ttl=$_.TTL} })
    $out.alias_ttls = @($rr | Where-Object { $_.Type -eq 'CNAME' -and $_.Section -eq 'Answer'} | ForEach-Object { $_.TTL })
  } catch {
    $out.error = $_.FullyQualifiedErrorId
  }
  if ($out.mx.Count -eq 0 -and (!$out.error -or $out.error -match 'DNS_INFO_NO_RECORDS|DNS_ERROR_RCODE_NO_ERROR')) {
    foreach ($type in @('A','AAAA')) {
      try {
        $rr = @(Resolve-DnsName -Name $name -Type $type -DnsOnly -NoHostsFile -QuickTimeout -ErrorAction Stop)
        $out.fallback += @($rr | Where-Object { $_.Type -eq $type -and $_.Section -eq 'Answer' } | ForEach-Object { @{address=$_.IPAddress;ttl=$_.TTL} })
        $out.alias_ttls += @($rr | Where-Object { $_.Type -eq 'CNAME' -and $_.Section -eq 'Answer'} | ForEach-Object { $_.TTL })
      } catch {
        $out.fallback_error = $_.FullyQualifiedErrorId
        if (IsDenied $out.fallback_error) { break }
      }
    }
  }
  [pscustomobject]$out | ConvertTo-Json -Compress -Depth 5
  if ((IsDenied $out.error) -or (IsDenied $out.fallback_error)) { break }
}
""" % ",".join("'" + d + "'" for d in domains)
    command = base64.b64encode(ps.encode("utf-16le")).decode("ascii")
    started = time.time()
    raw_output = b""
    failure = "Resolver output incomplete"
    try:
        p = subprocess.run(["powershell.exe", "-NoProfile", "-NonInteractive",
                            "-EncodedCommand", command], capture_output=True,
                           timeout=20 * len(domains), check=False)
        raw_output = p.stdout
        if p.returncode:
            failure = f"Resolver exit {p.returncode}"
    except subprocess.TimeoutExpired as exc:
        raw_output = exc.stdout or b""
        failure = "Resolver batch timed out"
    except OSError as exc:
        failure = f"{type(exc).__name__}: {exc}"
    results = {}
    denied = False
    for line in raw_output.decode("utf-8-sig", "replace").splitlines():
        try:
            raw = json.loads(line)
            domain = raw.get("domain")
            if domain in domains and domain not in results:
                # Conservative: TTL is measured from the batch start, not
                # from when Python eventually parses the completed process.
                results[domain] = classify(raw, now=started)
                denied = denied or access_denied(results[domain])
        except (ValueError, AttributeError, TypeError):
            continue
    if access_denied({"status": "dns_unknown", "detail": failure}):
        denied = True
        if not results:
            results[domains[0]] = dns_result("dns_unknown", detail=failure)
    for domain in domains:
        if domain not in results:
            results[domain] = ({"status": "not_checked_access_denied", "detail": "DNS resolver denied access earlier in this run"}
                               if denied else dns_result("dns_unknown", detail=failure))
    return results


def lookup(domain):
    return lookup_batch([domain])[domain]


def load_cache(path):
    if path.exists():
        old = json.loads(path.read_text(encoding="utf-8-sig"))
        if old.get("version") == VERSION:
            return old.get("domains", {})
    return {}


def update_cache(cache, updates, path):
    # Access denials are a runtime condition, not a DNS result. Never replace
    # previously stored evidence with a skipped or denied lookup.
    safe = {d: item for d, item in updates.items()
            if item.get("status") != "not_checked_access_denied" and not access_denied(item)}
    if safe:
        cache.update(safe)
        atomic_json(path, {"version": VERSION, "domains": cache})


def fresh(item, now):
    if not isinstance(item, dict):
        return False
    if access_denied(item) or item.get("status") == "not_checked_access_denied":
        return False
    try:
        return 0 <= now - float(item["checked"]) < min(float(item["ttl"]), POSITIVE_TTL)
    except (KeyError, TypeError, ValueError):
        return False


class DomainResolver:
    """Resolve unique domains in bounded batches using a persistent TTL cache."""

    def __init__(self, domains, cache_path, *, refresh=False, batch_size=BATCH_SIZE,
                 cache_ok=None, denied=False, progress=None):
        self.domains = list(dict.fromkeys(d for d in domains if d))
        self.cache_path = cache_path
        self.cache = load_cache(cache_path)
        self.refresh = refresh
        self.batch_size = batch_size
        self.cache_ok = cache_ok or (lambda item: fresh(item, time.time()))
        self.denied = denied
        self.progress = progress or (lambda message: None)
        self.results = {}
        self.cached = 0
        self.queries = 0
        self.batches = 0

    def get(self, domain):
        if domain in self.results:
            return self.results[domain]
        if not self.refresh and self.cache_ok(self.cache.get(domain)):
            self.cached += 1
            self.results[domain] = self.cache[domain]
        elif self.denied:
            self.results[domain] = {"status": "not_checked_access_denied",
                                    "detail": "DNS resolver denied access earlier in this run"}
        else:
            batch = [domain]
            for candidate in self.domains:
                if len(batch) >= self.batch_size:
                    break
                if candidate == domain or candidate in self.results:
                    continue
                if self.refresh or not self.cache_ok(self.cache.get(candidate)):
                    batch.append(candidate)
            self.progress(f"DNS batch {self.batches + 1}: {len(batch)} unique domains")
            updates = ({domain: lookup(domain)} if len(batch) == 1 else lookup_batch(batch))
            self.batches += 1
            self.queries += sum(item.get("status") != "not_checked_access_denied" for item in updates.values())
            self.results.update(updates)
            self.denied = any(access_denied(item) or item.get("status") == "not_checked_access_denied"
                              for item in updates.values())
            update_cache(self.cache, updates, self.cache_path)
        return self.results[domain]



def atomic_json(path, obj):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = path.with_suffix(path.suffix + ".tmp")
    temp.write_text(json.dumps(obj, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    temp.replace(path)

