# Firmware Collection Pipeline

## Goal

The collection layer builds a large-scale firmware metadata repository. It
records what vendors publish, where firmware artifacts can be downloaded, and
which collection source produced each claim.

The ingestion-facing record is `FirmwareRecord`:

```text
vendor
product
model
firmware_version
release_date
download_url
sha256
file_size
collected_at
source_url
plugin_name
provenance
raw_metadata
```

`release_date`, `sha256`, and `file_size` are nullable because vendor support
pages do not always expose all three fields. When `--hash-downloads` is used,
FIRMTRACE streams the firmware artifact and fills missing `sha256` and
`file_size` values.

## Architecture

```mermaid
flowchart LR
  CLI["firmtrace CLI"] --> Registry["Collector Registry"]
  Registry --> Plugin["Vendor Plugin"]
  Plugin --> HTTP["HTTP Client"]
  Plugin --> Discovery["Product Seed Discovery"]
  HTTP --> Source["CollectionSource"]
  HTTP --> Extractor["HTML/API Extractor"]
  Discovery --> Extractor
  Extractor --> Record["FirmwareRecord"]
  Record --> Repo["FirmwareRepository"]
  Source --> Repo
  Repo --> SQLite["SQLite Metadata DB"]
```

## Built-In Vendor Plugins

The current implementation registers collector plugins for:

- `tp-link`
- `netgear`
- `d-link`
- `asus`
- `zyxel`
- `linksys`
- `belkin`
- `trendnet`
- `tenda`
- `totolink`
- `gl-inet`
- `mercusys`
- `planet`
- `cudy`
- `hikvision`
- `ubiquiti`
- `mikrotik`
- `synology`
- `qnap`
- `draytek`
- `buffalo`
- `edimax`
- `avm`

Each plugin defines:

- `name`
- `vendor`
- `homepage`
- `default_seed_urls`
- `default_discovery_urls`
- `seed_url_patterns`
- `collect(...)`
- `discover_seed_urls(...)`

The plugins use the shared `GenericFirmwareCollector` where support pages expose
download links as HTML. Vendors whose product catalogs are rendered by
JavaScript override `discover_seed_urls(...)` with API-backed seed discovery
while keeping the same `ProductSeed` output contract.

The expanded vendor set includes generic seed collectors for high-value router,
NAS, and prosumer-network vendors. These collectors provide an initial crawl
surface for scale expansion; JavaScript-heavy or API-only vendors should be
promoted to vendor-specific connectors after seed smoke tests show useful
coverage gaps.

Synology uses the generic archive crawler plus a URL normalizer for official
`.pat` firmware paths. The normalizer extracts DSM product labels, model tokens,
platform tokens when present, and DSM build/update-pack versions from filenames
and path segments.

## Product Seed Discovery

Large vendor landing pages are often JavaScript-heavy and do not expose firmware
links directly. FIRMTRACE therefore separates product seed discovery from
firmware metadata extraction:

1. fetch vendor sitemap, support index, or API-like listing endpoint
2. identify product support/download pages with vendor-specific URL patterns
3. emit `ProductSeed` records with discovery method, source URL, inferred model,
   confidence, and raw link text
4. pass discovered seed URLs into normal collection

The built-in discovery connector supports sitemap, HTML, and vendor API sources.
It follows nested sitemap indexes up to a bounded source limit, filters
non-firmware support pages, preserves the source page that produced each seed,
and can be filtered by a query string such as a product family name.

Current API-backed seed connectors:

- `asus`: enumerates networking product lines through `GetPDLevel` and emits
  `supportonly/<model>/helpdesk_bios` seeds
- `netgear`: queries the Salesforce LWR Apex search endpoint and emits
  `support/product/<friendlyName>` seeds
- `zyxel`: queries Drupal `search_api_autocomplete/product_list_by_model` and
  emits `support/download?model=<model>` seeds
- `belkin`: derives `support-product/?sku=<sku>` seeds from product sitemaps
  and support-center links, and queries Belkin support search / Demandware
  `Search?type=Download` pages to emit legacy `support-article/?articleNum=<id>`
  download seeds for network, wireless, Wemo, KVM, and switch families
- `trendnet`: expands product category pages into
  `support/support-detail.asp?prod=<code>` product seeds
- `tenda`: extracts `/product/help/<model>` support seeds from product pages and
  product help links
- `totolink`: expands product category pages and product-detail tabs into
  `menu_listtpl/download/id/<id>/ids/36.html` download seeds
- `gl-inet`: enumerates products through the public firmware API and emits
  `cloud-api/model/info?model=<model>` seeds
- `mercusys`: expands sitemap download pages into product firmware seeds
- `planet`: expands support keyword result pages and pagination into firmware
  download result seeds
- `cudy`: extracts Shopify download-center product handles and emits
  per-model download pages
- `hikvision`: scans the official firmware landing page for asset-backed
  firmware URLs and extracts model/date evidence from neighboring context
- `qnap`, `mikrotik`, `ubiquiti`, `buffalo`, `edimax`: parse structured
  download pages, embedded JSON/Next.js data, support tables, and script-local
  firmware URLs; pages that yield firmware records are emitted as
  `structured-download-page` seeds
- `avm`, `draytek`: crawl public vendor directory indexes and emit
  product/model subdirectories as `directory-index` seeds

All API-derived seeds include the endpoint name, search term or product-line
identifier, raw vendor payload, and a confidence score.

## Vendor API Metadata Extractors

Some vendors render the download library client-side, so the collector layer
contains vendor-specific metadata extractors in addition to generic HTML link
parsing.

### NETGEAR

The NETGEAR collector uses two Salesforce LWR Apex methods:

- `sw_esp_BannerWithSearch.searchFunctionality` discovers product seeds from
  product-family search terms.
- `sw_nfb_downloadCenterController.getProductDetailSection` returns per-product
  download metadata.

Firmware rows are kept only when `DownloadType == "Firmware"`. The extractor
normalizes `Title` into `firmware_version`, parses `DownloadSize`, normalizes
relative or scheme-less download URLs against the NETGEAR download host, keeps
`ReleaseNotesKB` in provenance, and stores the raw API row. Since multiple
product requests share the same physical endpoint URL, each `CollectionSource`
uses a product-scoped logical source URL:

```text
https://www.netgear.com/support/webruntime/api/apex/execute?...#product=r7000
```

This preserves one source row per product API response and lets records link
back to the exact product-specific payload.

### ASUS

The ASUS collector discovers networking models through `GetPDLevel`, then fetches
`supportonly/<model>/helpdesk_bios/` pages. Firmware metadata is extracted from
embedded support data blocks containing file entries with version, title, file
size, release date, checksum, and `DownloadUrl`. Relative download paths are
resolved against `https://dlcdnets.asus.com`.

### Zyxel

The Zyxel collector discovers models through Drupal autocomplete and then parses
the public download-library table at `support/download?model=<model>`. Firmware
rows are identified by table text, preferred download URLs are direct
`/firmware/` archives, and portal firmware URLs are retained when no direct
archive is exposed. The extractor parses model, version, release date, and
SHA-256 checksums from the row text.

### D-Link

The D-Link support page exposes product shell pages at
`ProductInfo.aspx?m=<model>`. Firmware metadata is loaded by page JavaScript from
`ajax/ajax.ashx?action=productfile` after a hardware revision is selected. The
collector fetches the product page to establish the session and enumerate
hardware revisions, then calls the JSON endpoint for each revision. Firmware
rows are kept when the vendor metadata and URL identify a firmware artifact.
The extractor stores hardware revision and release-notes URL in provenance.

### Linksys

The Linksys support section exposes firmware pages as knowledge-base articles.
The collector parses article-local firmware sections instead of generic page
context so nearby release-note links do not suppress valid firmware image links.

### Belkin

Belkin support is split between `support-product/?sku=<sku>` pages and
`support-article/?articleNum=<id>` download articles. The collector discovers
product support pages, follows article links labelled as downloads, firmware, or
software, and extracts firmware assets including Belkin `.up` update files. Since
legacy firmware pages are often absent from the product sitemap, the seed
connector also queries `/support-search/?search=<term>` and the Demandware
`Search?text=<term>&type=Download` endpoint, keeping only results from
download/firmware/software sections. Belkin and Linksys article parsing first
filters links to likely firmware assets before computing surrounding context,
which keeps large vendor navigation blocks from dominating seed-limit and full
runs.

### TRENDnet

TRENDnet product category pages expose `product-detail.asp?prod=<code>` links.
The collector converts those to `support/support-detail.asp?prod=<code>` seeds,
extracts firmware cards containing version, release date, file name, and file
size, then follows the vendor download-manager warning page with
`Continue=yes`. The final `downloads.trendnet.com/.../firmware/...zip` URL is
stored as `download_url`, while the warning-page URL and file name are preserved
in provenance.

### Tenda

Tenda support pages render download tables server-side inside the Nuxt HTML.
The collector keeps rows whose title contains firmware, follows each
`/material/show/<id>?proPath=<model>` material page, and extracts the direct
`static.tenda.com.cn/document/...` firmware archive URL. Table size and date
fields are retained, and the material page is stored as the record source.

### TOTOLINK

TOTOLINK uses older table-based download pages. The collector identifies
firmware rows in `menu_listtpl/download/id/<id>/ids/36.html`, extracts the
product/model, version, release date, and direct `/data/upload/...` archive URL,
and filters out manuals and quick-start PDFs. Seed discovery supports both the
old `menu_listtpl/products/id/<id>/ids/33.html` product links and newer
`menu_newstpl/products/id/<id>.html` links by converting them to the unified
download-tab URL.

### GL.iNet, Mercusys, PLANET, Cudy, and Hikvision

The 20+ vendor expansion adds five dated firmware sources:

- GL.iNet uses `https://firmware-api.gl-inet.com/cloud-api/products` to
  enumerate router, IoT, and KVM models, then calls
  `/cloud-api/model/info?model=<model>`. Version, release time, download URL,
  SHA-256, file size, stage, and raw API rows are preserved.
- Mercusys uses the public sitemap to discover `/download/<model>/` pages.
  The generic table/link parser extracts firmware version, release date, model,
  and static firmware URLs from each product download page.
- PLANET uses support download keyword result pages such as
  `support/downloads?keyword=gs-&method=keyword&view=5`; pagination pages are
  preserved as seeds, and table rows provide product, model, version, date, and
  firmware ZIP URL.
- Cudy parses download-center product handles from the server-rendered Shopify
  page and visits `/pages/download-center/<handle>`. Firmware row dates are
  taken from page rows when present and fall back to firmware filename build
  dates, with the source recorded in provenance.
- Hikvision scans the official firmware page for `assets.hikvision.com`
  firmware ZIPs. The collector extracts version and release date from the
  firmware filename, model evidence from nearby product/context text, and keeps
  weak package-ID fallback provenance when no context model is available.

### Priority Expansion Connectors

QNAP, MikroTik, Ubiquiti, Buffalo, and Edimax now share a structured download
extractor. The extractor first runs the generic HTML table/link parser, then
walks embedded JSON payloads such as Next.js `__NEXT_DATA__`, vendor release
arrays, and JavaScript assignment blobs. It recognizes firmware-looking URL
fields (`downloadUrl`, `download_link`, `file`, `href`, `url`) and direct URLs
embedded in scripts, then creates records with:

- `provenance.extractor` set to the vendor-specific structured extractor
- raw scalar metadata from the vendor payload
- release date, file size, SHA-256, model, and version parsed when available
- URL-parser metadata for RouterOS packages, QNAP firmware archives, and AVM
  image paths

MikroTik records are normalized to product `RouterOS` and the package
architecture as the model when the `.npk` filename exposes it. The MikroTik
connector also uses the public changelog page for version discovery and only
emits generated `download.mikrotik.com/routeros/<version>/...npk` URLs after a
successful `HEAD` check.

QNAP uses the official download-center APIs:

- `/api/v1/download/models?locale_set=en-us`
- `/api/v1/download/resources?locale_set=en-us&model=<model>`

Model API rows become product seeds, and resource API `downloads.firmware`
entries become firmware records with release date, MD5 provenance, release-note
URL, category, model, version, and mirror URL.

Ubiquiti uses the official download service discovered from the current
download page JavaScript:

- `https://download.svc.ui.com/v1/downloads?page=<n>`
- `https://download.svc.ui.com/v1/products`

Only rows whose category is `Firmware` are emitted as firmware records. Product
metadata from each row is preserved as model/product context.

Buffalo Americas exposes firmware support pages through a CSRF-protected
support search form. The collector fetches the form, submits product-family
queries such as TeraStation and LinkStation, and emits
`/support/downloads/<product>` pages as seeds. Edimax exposes product download
pages through the global search endpoint; the connector posts model-family
queries such as `BR-`, `EW-`, `IC-`, and `GS-`, then emits
`/download/product/.../<model>/` pages as seeds. Both vendors still use the
structured page extractor for the final metadata rows, so direct firmware links,
tables, cards, and script-embedded URLs share one provenance path.

AVM and DrayTek use a directory-index collector for the official public
firmware mirrors (`https://download.avm.de/` and
`https://fw.draytek.com.tw/`). The crawler is bounded by depth and page count,
keeps every visited index page as a `CollectionSource`, and emits firmware
records for `.image`, `.all`, `.rst`, `.zip`, `.bin`, and other known firmware
extensions. Failed or empty directories remain visible through source
provenance; no firmware record is fabricated without a concrete downloadable
artifact.

## Provenance Model

Collection provenance is stored in two places:

1. `collection_sources`
   - one row per fetched support page or API response
   - stores source URL, retrieval timestamp, HTTP status, content type, content
     hash, and a raw excerpt

2. `firmware_records`
   - stores `source_url`, `source_id`, `plugin_name`, `provenance`, and
     `raw_metadata`
   - `provenance.extractor` identifies whether the record came from structured
     data attributes, an HTML table, or a firmware link heuristic

This lets later phases trace firmware facts back to a vendor page snapshot or
collector behavior.

Within a single collection run, repeated `CollectionSource.source_url` values
are de-duplicated during ingestion. This is important for large-scale vendor
collection because invalid product pages and regional redirects can collapse to
the same landing page even when they originated from different product seeds.

## Metadata Baseline Freeze and QA

After a successful collection run, freeze the SQLite database before moving to
firmware download or extraction. The freeze step copies the DB into the
`baselines/` directory and writes a manifest with the DB SHA-256, file size,
aggregate stats, per-vendor counts, collection-run summaries, source log path,
and optional code-version notes:

```bash
firmtrace --db data/firmtrace_metadata.sqlite baseline-freeze \
  --output-db baselines/metadata_baseline_v2_20260602.sqlite \
  --manifest baselines/metadata_baseline_v2_20260602.manifest.json \
  --name metadata_baseline_v2_20260602 \
  --source-log logs/four_vendor_full_20260602.log
```

Run metadata QA against the frozen DB, passing the collection log when seed
coverage and elapsed-time metrics should be included:

```bash
firmtrace --db baselines/metadata_baseline_v2_20260602.sqlite metadata-qa \
  --output-dir reports/metadata_baseline_v2_20260602 \
  --run-log logs/four_vendor_full_20260602.log \
  --name metadata_baseline_v2_20260602
```

The QA command writes:

- `metadata_qa.json`: machine-readable QA findings and examples
- `metadata_qa.md`: human-readable missing-field and anomaly report
- `collection_summary.md`: collection summary suitable for the dataset section
- `vendor_summary.csv`: per-vendor counts, seed yield, dates, and missingness
- `collection_runs.csv`: run status, inserted records, duplicates, and elapsed
  time
- `qa_findings.csv`: flat QA metric table for spreadsheets and paper tables

## Duplicate Detection

FIRMTRACE detects duplicates during ingestion:

- exact repeated `download_url` updates the existing record
- repeated `sha256` across different URLs creates a new record and marks it as
  a duplicate of the first observed canonical record
- duplicate evidence is stored in `firmware_duplicates`

The URL remains the primary collection identity because mirrors and vendor
repackages can legitimately share a content hash while still being distinct
publication events.

## CLI

Initialize a database:

```bash
firmtrace --db data/firmtrace.sqlite init-db
```

List built-in collectors:

```bash
firmtrace vendors
```

Collect metadata for one vendor from its default seed URL:

```bash
firmtrace --db data/firmtrace.sqlite collect --vendor tp-link --limit 100
```

Collect from a specific support page:

```bash
firmtrace --db data/firmtrace.sqlite collect \
  --vendor tp-link \
  --seed-url https://www.tp-link.com/us/support/download/tl-wr841n/v13/
```

Discover product/support seed pages:

```bash
firmtrace discover-seeds --vendor tp-link --limit 100
```

Collect by first discovering product pages:

```bash
firmtrace --db data/firmtrace.sqlite collect \
  --vendor tp-link \
  --discover-seeds \
  --seed-limit 100
```

Use a query to steer API-backed discovery toward a product family:

```bash
firmtrace discover-seeds \
  --vendor netgear \
  --query R7000
```

Run a small API metadata pilot for ASUS, Zyxel, and NETGEAR:

```bash
firmtrace --db data/vendor_api_metadata_pilot.sqlite init-db
firmtrace --db data/vendor_api_metadata_pilot.sqlite collect \
  --vendor netgear \
  --discover-seeds \
  --seed-limit 3 \
  --limit 20
firmtrace --db data/vendor_api_metadata_pilot.sqlite collect \
  --vendor asus \
  --discover-seeds \
  --seed-limit 3 \
  --limit 20
firmtrace --db data/vendor_api_metadata_pilot.sqlite collect \
  --vendor zyxel \
  --discover-seeds \
  --seed-limit 3 \
  --limit 20
firmtrace --db data/vendor_api_metadata_pilot.sqlite stats
```

For long-running full metadata jobs on remote machines, run the CLI under a
session manager or `nohup` and use a shorter request timeout such as
`--timeout 10`. The remote seed-limit-500 validation completed without rate
limit errors, and the full ASUS/Zyxel/NETGEAR metadata run completed with this
configuration while skipping pathological slow pages instead of blocking the
whole collection run.

Stream downloads to compute hashes and file sizes:

```bash
firmtrace --db data/firmtrace.sqlite collect \
  --vendor netgear \
  --seed-url https://www.netgear.com/support/download/ \
  --hash-downloads
```

Import records from JSON or JSONL:

```bash
firmtrace --db data/firmtrace.sqlite import-json records.jsonl
```

List records:

```bash
firmtrace --db data/firmtrace.sqlite list --limit 20
```

Show aggregate stats:

```bash
firmtrace --db data/firmtrace.sqlite stats
```

Print SQL schema:

```bash
firmtrace --db sqlite:///:memory: schema-sql
```

Hash one firmware URL:

```bash
firmtrace hash https://example.test/firmware.bin
```

## Extending Collectors

Add a new collector by subclassing `FirmwareCollectorPlugin` or
`GenericFirmwareCollector`, then registering it with `register_collector`.

```python
from firmtrace.collectors.generic import GenericFirmwareCollector
from firmtrace.collectors.registry import register_collector


class ExampleCollector(GenericFirmwareCollector):
    name = "example"
    vendor = "Example"
    homepage = "https://example.test/support"
    default_seed_urls = ["https://example.test/support/downloads"]


register_collector(ExampleCollector)
```

For vendors with JavaScript-heavy pages or private APIs, implement `collect`
directly and emit `CollectionBatch(records=[...], sources=[...])`. For vendors
whose APIs expose product pages but not firmware files directly, override
`discover_seed_urls(...)` and keep using the generic `collect(...)` extractor
for the discovered pages.
