# Versions: version detector + CVE mapper

Finds out what a target runs, maps each versioned component to CVEs, and
grades the target A to F by its worst CVSS score.

## Files

| Path | What it is |
| --- | --- |
| `backend/modules/intel/version_scanner.py` | `scan_versions(url, *, timeout=15)` and the pure detectors behind it |
| `backend/modules/intel/fingerprints.json` | curated fingerprints (63 products) |
| `backend/modules/intel/cve_db.py` | `lookup_cves(product, vendor, version)`: NVD API 2.0, 24 h cache, offline fallback |
| `backend/modules/intel/cve_fallback.json` | bundled offline index (42 CVEs) |
| `backend/modules/intel/cvss.py` | severity buckets, letter grades, aggregate grade |
| `backend/modules/intel/tests.py` | unit tests (no network) |
| `backend/routes/versions.py` | `router = APIRouter(prefix="/api/versions")` |
| `frontend/tabs/versions.js` | `renderVersions(view)` |

## Integration (three edits outside this module)

None of these files are owned by this module, so they are not changed here.
Until they are, the routes are not mounted and findings do not reach Reports.

1. **`backend/app.py`**: add a block next to the other optional routers,
   before the static mount:

   ```python
   try:
       from routes.versions import router as versions_router  # type: ignore

       app.include_router(versions_router)
       logger.info("mounted routes.versions")
   except ImportError:
       logger.info("routes.versions not present yet; skipping")
   ```

2. **Reports source**: add `"versions"` to `Source` in
   `backend/modules/reports/models.py` and to `_VALID_SOURCES` in
   `backend/routes/reports.py`. Without it `POST /api/reports/finding`
   answers 422 for every finding from this module (they are then written to
   `reports/pending_findings.jsonl` and reported as `cached` in the job
   result), and "Mark" from the tab stores the finding under source `fuzzer`.

3. **Frontend nav and router**:

   `frontend/index.html`, inside `#nav-list` (after Scanners):

   ```html
   <li><a href="#versions" data-tab="versions"><span class="ico">&#9874;</span><span class="lbl">Versions</span></a></li>
   ```

   `frontend/app.js`:

   ```js
   import { renderVersions }  from "/tabs/versions.js";
   // in ROUTES:
   versions:  renderVersions,
   ```

   The tab injects its own small `<style id="ver-style">`; `style.css` needs no change.

## API

### `POST /api/versions/scan`

Body `{"url": "http://127.0.0.1:8765/", "timeout": 15, "push": true}` (only
`url` is required). Answers `{"job_id": ...}`; poll `GET /api/jobs/{id}`.
`403 {"error":"out_of_scope"}` when no scope is loaded or the URL is outside it,
`400` for a URL that is not http(s).

Job result:

```json
{
  "url": "http://127.0.0.1:8765/",
  "grade": {"grade": "F", "worst": 9.8, "worst_severity": "critical", "average": 7.42,
            "count": 13, "unscored": 0,
            "by_severity": {"none": 0, "low": 0, "medium": 6, "high": 4, "critical": 3}},
  "components": [
    {"source": "header", "product": "apache", "vendor": "apache", "version": "2.4.1",
     "cpe": "cpe:2.3:a:apache:http_server:2.4.1", "evidence": "Server: Apache/2.4.1 (Unix)",
     "confidence": "high", "cve_source": "fallback", "cve_total": 3, "cve_error": "NVD unreachable: ...",
     "grade": {"grade": "F", "worst": 9.8, "...": "..."},
     "cves": [{"id": "CVE-2017-7679", "description": "...",
               "cvss": {"version": "3.1", "baseScore": 9.8, "baseSeverity": "CRITICAL",
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"},
               "published": "2017-06-20", "references": ["..."], "cwe": ["CWE-126"]}]}
  ],
  "detections": ["the same rows without CVE data"],
  "cve_sources": ["fallback"], "cve_fallback_used": true,
  "findings": ["what was sent to Reports"], "finding_count": 18,
  "pushed": 18, "cached": 0, "push_error": null,
  "probed": 20, "skipped": [], "errors": [], "extras": {"favicon_hash": 81586312}
}
```

`cve_source` per component is `nvd`, `cache`, `fallback`, `skipped` (no
version, or no CPE mapping) or `error`.

Findings pushed to `POST /api/reports/finding`, all with `source: "versions"`
and target `"{url} component:{vendor}/{product}:{version}"`:

- one `info` finding per component (`Version disclosed: apache 2.4.1`),
- one finding per CVE, severity from its CVSS score, for the 10 worst CVEs of
  each component (`RECON_VERSIONS_MAX_FINDINGS`). The full CVE list stays in
  the job result.

### `POST /api/versions/lookup`

Body `{"product": "apache", "vendor": "apache", "version": "2.4.49"}`.
Synchronous, no scanning, no scope needed (it only talks to NVD). Answers
`{"source", "cpe", "cves", "count", "total", "grade", "error", ...}`.
`product` may be a scanner name (`apache`) or a CPE product (`http_server`);
scanner names are translated through the fingerprints table.
Without a version NVD is asked with `virtualMatchString` (first 200 results)
and fallback entries are flagged `version_unconfirmed`.

### `GET /api/versions/fingerprints`

`{"products": [...], "product_count": 63, "counts": {...}, "probe_paths": [...], "fallback_cves": 42, "fingerprints": {...}}`

## What a scan does

All requests are GETs to the scanned origin, at most 8 at a time, body capped
at 512 KB, redirects not followed automatically. One `asyncio.gather` covers:

- the URL itself (redirects followed by hand, at most 3, only while in scope),
- 18 well-known paths: `/readme.html`, `/wp-login.php`, `/CHANGELOG.txt`,
  `/core/CHANGELOG.txt`, `/administrator/manifests/files/joomla.xml`,
  `/magento_version`, `/server-status`, `/server-info`, `/phpinfo.php`,
  `/api/health`, `/login`, `/robots.txt`, `/package.json`, `/composer.json`,
  `/.well-known/security.txt`, `/api/version`, `/__version__`, `/version.json`,
- `/favicon.ico` (or the `<link rel="icon">` target when the page declares one).

Every URL is checked against the loaded scope first. Probe paths that fall
outside a narrow `url_prefixes` entry are listed in `skipped` and not requested.
Script and stylesheet URLs are only read as strings; third-party assets are
never fetched.

Detection sources (`source` field):

| source | from |
| --- | --- |
| `header` | `Server`, `X-Powered-By`, `X-AspNet-Version`, `X-AspNetMvc-Version`, `X-Generator`, `X-Drupal-Cache`, `Via`, `X-Jenkins`, `kbn-version` and a few more, on every response including 404s |
| `body` | `<meta name="generator">` (either attribute order), HTML comments, markup tells, default error pages |
| `path` | version files and endpoints above, `robots.txt` hints, `package.json` / `composer.json` |
| `library` | `<script src>` / `<link href>` paths: `jquery-3.6.0.min.js`, `react@18.2.0`, `bootstrap/4.5.0/` |
| `favicon` | Shodan-style hash (MurmurHash3 x86-32 of the base64 body, implemented inline) |

Rows are deduplicated by `(vendor, product, version)`, keeping the most
confident. A row without a version, or with only a prefix of another row's
version (`10` next to `10.0.1`), is dropped when a more specific row exists.

Dependency versions in manifests are kept only when pinned exactly
(`"express": "4.17.1"`). A range such as `^4.17.0` says what was requested,
not what is installed, so the product is reported without a version and no
CVE lookup is made.

### fingerprints.json

Sections: `headers`, `generator`, `body`, `paths`, `robots`, `libraries`
(lists of `{regex, product, vendor, cpe, ...}`), `favicon` (hash to product),
`packages` (npm / composer name to product), `generic_paths`. Regexes are
Python `re`, case-insensitive, matched with `search`; group 1, when present,
is the version. `{version}` in `cpe` becomes the version or `*`. Optional
`confidence` and `note` override the defaults. `product` is the display name;
the CPE product can differ (`apache` is `apache:http_server`, `iis` is
`microsoft:internet_information_services`).

## Grading

CVSS severity (`severity_from_score`): none 0.0 / missing, low 0.1 to 3.9,
medium 4.0 to 6.9, high 7.0 to 8.9, critical 9.0 to 10.0.

Letter grade (`grade_letter`):

| Grade | Score | Meaning |
| --- | --- | --- |
| A | below 4.0, or no score | none / low |
| B | 4.0 to 4.9 | medium, lower end |
| C | 5.0 to 6.9 | medium |
| D | 7.0 to 7.9 | high, lower end |
| E | 8.0 to 8.9 | high |
| F | 9.0 to 10.0 | critical |

`aggregate_grade(scores)` grades a component or a whole target by its
**worst** score, and also returns the average, the count and the count per
severity. One critical CVE is an F however many low ones sit beside it.

An A with `count: 0` means no known CVE was matched for the versions that
were visible. It is not evidence that the target is patched.

## CVE sources

1. **Cache**: `~/.cache/recon_suite/nvd/{vendor}_{product}_{version}.json`
   (`/tmp/recon_suite_nvd/` when the home cache is not writable,
   `RECON_NVD_CACHE_DIR` to override), valid for 24 hours. Delete the file or
   the directory to force a fresh query.
2. **NVD API 2.0**:
   `https://services.nvd.nist.gov/rest/json/cves/2.0?cpeName=cpe:2.3:a:{vendor}:{product}:{version}:*:*:*:*:*:*:*`,
   one page of up to 200 results. `total` in the answer is NVD's full count.
3. **Offline fallback**: `cve_fallback.json`, used when NVD does not answer
   (proxy, offline) or answers with an error. The log line is
   `NVD unreachable, using fallback index for apache:http_server:2.4.1 (3 match(es)) - <reason>`.
   Fallback answers are never cached, so NVD is tried again later.

### Rate limits

A sliding-window limiter allows 5 NVD requests per rolling 30 seconds without
a key and 50 with `NVD_API_KEY` set (sent as the `apiKey` header). These are
NVD's published limits as far as I know them; they could not be re-checked
from this environment. `NVD_RATE_LIMIT` overrides the number. Without a key,
a first scan of a target with 12 versioned components takes about a minute of
waiting; later scans within 24 hours come from the cache.

A 429 or 503 is retried once after 6 seconds. After a network-level failure
NVD is skipped for 5 minutes (each lookup goes straight to the fallback), so
an offline scan costs a few failed connections, not one timeout per component.
Restarting the server clears that cooldown. `RECON_NVD_OFFLINE=1` skips NVD
entirely.

### About the fallback index

42 well-known CVEs: Log4j, Struts 2, Apache httpd, nginx, PHP, WordPress core
and two plugins, jQuery, Bootstrap, Drupal, Joomla, Tomcat, Jenkins, Grafana,
GitLab, Kibana, lodash, Moment, IIS 6, Magento.

- It was written by hand from memory because NVD is blocked here. Each stored
  score is checked against its own vector by a unit test, but IDs, affected
  ranges, vectors and dates have **not** been compared with NVD. Treat a
  fallback hit as a lead to confirm.
- It is tiny. No match from it says nothing about the component.
- Version ranges are numeric and simplified; entries with a known
  over-match carry a `note` (Jenkins LTS lines, Grafana patch releases,
  Log4j backports, Magento `-p` suffixes).

## Other caveats

- **Banner versions are claims.** Distributions backport fixes without
  changing the version string, so an old `Server:` banner on Debian or RHEL
  can be fully patched. NVD's `cpeName` match has the same blind spot.
- **Favicon hashes** (10 products) are from memory and unverified. The
  hashing itself is tested against MurmurHash3 reference vectors. The brief's
  example table had `81586312` as Grafana; that value is the widely used
  Jenkins hash, so the table lists it under Jenkins.
- TLS certificates are verified. For lab targets with self-signed
  certificates set `RECON_VERSIONS_INSECURE=1`.
- Many NVD entries predate CVSS v3. When a CVE has no v3 score the v4.0 or
  v2 score is used and `cvss.version` says which.
- Paths such as `/server-status` and `/phpinfo.php` are requested on every
  scan and will show up in the target's access log.

## Tests

```
cd backend && python3 -m unittest modules.intel.tests -v
```

50 tests: MurmurHash3 vectors, fingerprint table shape and product coverage,
header / body / library / manifest detectors, a full scan against a canned
site through `httpx.MockTransport` (including a favicon fixture), scope
enforcement (refused URL, out-of-scope redirect, narrow prefix), CVSS buckets
and grades, NVD request shape and parsing, cache write / read / TTL / corrupt
file, fallback on network and HTTP errors with the log line, cooldown, the
rate limiter, and the three routes.
