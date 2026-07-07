import json

from firmtrace.collection.http import HttpResponse
from firmtrace.collectors.generic import (
    GenericFirmwareCollector,
    extract_firmware_records_from_html,
    is_firmware_download_url,
)
from firmtrace.collectors.registry import available_collectors
from firmtrace.collectors.vendors import (
    AvmCollector,
    AsusCollector,
    BelkinCollector,
    BuffaloCollector,
    CudyCollector,
    DLinkCollector,
    DraytekCollector,
    EdimaxCollector,
    GlinetCollector,
    HikvisionCollector,
    LinksysCollector,
    MercusysCollector,
    MikrotikCollector,
    NetgearCollector,
    PlanetCollector,
    QnapCollector,
    SynologyCollector,
    TendaCollector,
    TotolinkCollector,
    TrendnetCollector,
    UbiquitiCollector,
    ZyxelCollector,
)


class FixtureHttpClient:
    def __init__(self, pages):
        self.pages = pages

    def get(self, url):
        html = self.pages[url]
        return HttpResponse(
            url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            text=html,
            content=html.encode("utf-8"),
        )

    def post_json(self, url, payload, headers=None):
        del payload, headers
        text = self.pages[url]
        return HttpResponse(
            url=url,
            status_code=200,
            headers={"content-type": "application/json"},
            text=text,
            content=text.encode("utf-8"),
        )


def test_extracts_data_record_and_table_record():
    html = """
    <html>
      <head><title>Archer C7 Downloads</title></head>
      <body>
        <div data-firmware-record
             data-product="Archer C7"
             data-model="Archer C7 v2"
             data-version="1.2.3"
             data-release-date="2024-01-02"
             data-file-size="10 MB"
             data-sha256="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa">
          <a href="/firmware/archer_c7_v2_1.2.3.zip">Download</a>
        </div>
        <table>
          <tr>
            <th>Product</th><th>Model</th><th>Firmware Version</th>
            <th>Release Date</th><th>Size</th><th>Download</th>
          </tr>
          <tr>
            <td>Archer A7</td><td>Archer A7 v5</td><td>2.0.0</td>
            <td>02/03/2024</td><td>2048 bytes</td>
            <td><a href="https://static.example.test/a7.bin">Firmware</a></td>
          </tr>
        </table>
      </body>
    </html>
    """

    records = extract_firmware_records_from_html(
        vendor="TP-Link",
        plugin_name="tp-link",
        source_url="https://www.tp-link.com/us/support/download/archer-c7/",
        html=html,
        collected_at="2026-06-01T12:00:00+00:00",
    )

    assert len(records) == 2
    first = records[0]
    assert first.vendor == "TP-Link"
    assert first.product == "Archer C7"
    assert first.model == "Archer C7 v2"
    assert first.firmware_version == "1.2.3"
    assert first.release_date == "2024-01-02"
    assert first.file_size == 10_000_000
    assert first.sha256 == "a" * 64

    second = records[1]
    assert second.product == "Archer A7"
    assert second.model == "Archer A7 v5"
    assert second.release_date == "2024-02-03"
    assert second.file_size == 2048


def test_generic_collector_preserves_source_provenance():
    html = """
    <a href="https://downloads.example.test/router_v1.2.0.bin">
      Router X Firmware Version 1.2.0 Release Date 2024-05-01 Size 1 MiB
    </a>
    """
    collector = GenericFirmwareCollector()
    collector.vendor = "Example"
    collector.name = "example"

    batch = collector.collect(
        FixtureHttpClient({"https://example.test/support": html}),
        seed_urls=["https://example.test/support"],
    )

    assert len(batch.sources) == 1
    assert batch.sources[0].source_url == "https://example.test/support"
    assert batch.sources[0].content_sha256
    assert len(batch.records) == 1
    assert batch.records[0].source_url == "https://example.test/support"


def test_firmware_url_filter_uses_archive_context():
    assert is_firmware_download_url(
        "https://static.example.test/support/Archer_C7_V5_200428.zip",
        "Firmware Version 1.2.3 Download",
    )
    assert is_firmware_download_url(
        "https://downloads.example.test/router_v1.2.0.bin",
        "Download",
    )
    assert is_firmware_download_url(
        "https://download.mikrotik.com/routeros/7.14.3/routeros-arm-7.14.3.npk",
        "RouterOS firmware package",
    )
    assert is_firmware_download_url(
        "https://global.synologydownload.com/download/DSM/release/7.2/DSM_DS220+_64570.pat",
        "DSM firmware",
    )
    assert is_firmware_download_url(
        "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/fritz.os/FRITZ.Box_7590-08.00.image",
        "Firmware image",
    )
    assert not is_firmware_download_url(
        "https://static.example.test/upload/corporate-iconography_US.zip",
        "Download iconography assets",
    )
    assert not is_firmware_download_url(
        "https://static.example.test/support/router_manual.zip",
        "User Guide",
    )


def test_extracts_archive_firmware_when_parent_context_identifies_it():
    html = """
    <html>
      <body>
        <section>
          <h2>Firmware</h2>
          <p>Archer C7 Firmware Version 1.2.3 Release Date 2024-05-01</p>
          <a href="https://static.example.test/Archer_C7_V5_200428.zip">Download</a>
        </section>
        <section>
          <h2>Brand assets</h2>
          <a href="https://static.example.test/corporate-iconography_US.zip">Download</a>
        </section>
      </body>
    </html>
    """

    records = extract_firmware_records_from_html(
        vendor="TP-Link",
        plugin_name="tp-link",
        source_url="https://www.tp-link.com/us/support/download/archer-c7/",
        html=html,
        collected_at="2026-06-01T12:00:00+00:00",
    )

    assert len(records) == 1
    assert records[0].download_url == "https://static.example.test/Archer_C7_V5_200428.zip"
    assert records[0].firmware_version == "1.2.3"


def test_builtin_registry_supports_required_vendors():
    assert set(available_collectors()) >= {
        "tp-link",
        "netgear",
        "d-link",
        "asus",
        "zyxel",
        "linksys",
        "belkin",
        "trendnet",
        "tenda",
        "totolink",
        "gl-inet",
        "mercusys",
        "planet",
        "cudy",
        "hikvision",
        "ubiquiti",
        "mikrotik",
        "synology",
        "qnap",
        "draytek",
        "buffalo",
        "edimax",
        "avm",
    }


def test_expanded_generic_vendor_collectors_have_seed_sources():
    collectors = [
        UbiquitiCollector(),
        MikrotikCollector(),
        SynologyCollector(),
        QnapCollector(),
        DraytekCollector(),
        BuffaloCollector(),
        EdimaxCollector(),
        AvmCollector(),
        GlinetCollector(),
        MercusysCollector(),
        PlanetCollector(),
        CudyCollector(),
        HikvisionCollector(),
    ]

    for collector in collectors:
        assert collector.default_seed_urls
        assert collector.default_discovery_urls
        assert collector.seed_url_patterns


def test_synology_collector_normalizes_pat_url_metadata():
    html = """
    <a href="https://global.synologydownload.com/download/DSM/criticalupdate/update_pack/25556-7/synology_v1000_1621%2B.pat">
      DSM firmware update pack Apr 2023 11 79.8 MB
    </a>
    <a href="https://global.synologydownload.com/download/DSM/release/7.2/DSM_DS220%2B_64570.pat">
      DSM firmware 7.2
    </a>
    """

    batch = SynologyCollector().collect(
        FixtureHttpClient({"https://archive.synology.example.test/download": html}),
        seed_urls=["https://archive.synology.example.test/download"],
    )

    assert len(batch.records) == 2
    first = batch.records[0]
    assert first.product == "DSM"
    assert first.model == "1621+"
    assert first.firmware_version == "25556-7"
    assert first.provenance["synology_url_parser"]["platform"] == "v1000"
    second = batch.records[1]
    assert second.model == "DS220+"
    assert second.firmware_version == "64570"


def test_mikrotik_collector_extracts_routeros_packages_from_download_page():
    seed_url = "https://mikrotik.com/download"
    html = """
    <script type="application/json" id="download-data">
    {
      "packages": [
        {
          "channel": "stable",
          "product": "RouterOS",
          "arch": "arm",
          "version": "7.19.1",
          "releaseDate": "2026-06-10",
          "downloadUrl": "https://download.mikrotik.com/routeros/7.19.1/routeros-arm-7.19.1.npk",
          "size": "12.4 MB"
        },
        {
          "channel": "stable",
          "name": "RouterOS x86",
          "version": "7.19.1",
          "url": "https://download.mikrotik.com/routeros/7.19.1/routeros-7.19.1-x86.npk"
        }
      ]
    }
    </script>
    """

    batch = MikrotikCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 2
    first = batch.records[0]
    assert first.product == "RouterOS"
    assert first.model == "arm"
    assert first.firmware_version == "7.19.1"
    assert first.release_date == "2026-06-10"
    assert first.file_size == 12_400_000
    assert first.provenance["extractor"] == "mikrotik-download-json"


def test_mikrotik_collector_generates_head_verified_routeros_package_urls():
    changelog_url = "https://mikrotik.com/download/changelogs"
    package_url = "https://download.mikrotik.com/routeros/7.19.1/routeros-7.19.1-arm.npk"

    class MikrotikApiClient(FixtureHttpClient):
        def head(self, url):
            status = 200 if url == package_url else 404
            return HttpResponse(url=url, status_code=status, headers={}, text="", content=b"")

    html = "<h2>RouterOS 7.19.1</h2><p>What's new in 7.19.1</p>"
    batch = MikrotikCollector().collect(MikrotikApiClient({changelog_url: html}), seed_urls=[])

    assert len(batch.records) == 1
    assert batch.records[0].download_url == package_url
    assert batch.records[0].model == "arm"
    assert batch.records[0].firmware_version == "7.19.1"
    assert batch.records[0].provenance["extractor"] == "mikrotik-changelog-url-generator"


def test_ubiquiti_collector_extracts_next_data_firmware_records():
    seed_url = "https://ui.com/download/releases/firmware"
    html = """
    <script id="__NEXT_DATA__" type="application/json">
    {
      "props": {
        "pageProps": {
          "releases": [
            {
              "product": "UniFi Network",
              "model": "UDM-Pro",
              "version": "4.1.9",
              "date": "2026-05-22",
              "downloadUrl": "https://dl.ui.com/unifi/firmware/UDMPRO/4.1.9/UDM-Pro-4.1.9.bin",
              "fileSize": "238 MB"
            }
          ]
        }
      }
    }
    </script>
    """

    batch = UbiquitiCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "UniFi Network"
    assert record.model == "UDM-Pro"
    assert record.firmware_version == "4.1.9"
    assert record.release_date == "2026-05-22"
    assert record.file_size == 238_000_000
    assert record.download_url.endswith("UDM-Pro-4.1.9.bin")


def test_ubiquiti_collector_extracts_firmware_from_download_service_api():
    endpoint = "https://download.svc.ui.com/v1/downloads?page=1"
    payload = {
        "downloads": [
            {
                "id": 4657,
                "name": "UniFi firmware 1.0.9 for EAV-Bridge",
                "version": "1.0.9",
                "date_published": "2026-06-18",
                "file_path": "https://fw-download.ubnt.com/data/unifi-firmware/EAV-Bridge-1.0.9.bin",
                "release_notes_url": "https://community.ui.com/releases/r/eav/1.0.9",
                "category": {"name": "Firmware"},
                "products": [
                    {
                        "name": "EAV-Bridge",
                        "title": "EAV Bridge",
                        "product_line": "unifi",
                        "productFamily": {"name": "UniFi Switching"},
                    }
                ],
            }
        ],
        "pagination": {"page": 1, "totalPages": 1},
    }

    batch = UbiquitiCollector().collect(FixtureHttpClient({endpoint: json.dumps(payload)}), limit=5)

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "UniFi Switching"
    assert record.model == "EAV-Bridge"
    assert record.firmware_version == "1.0.9"
    assert record.provenance["extractor"] == "ubiquiti-download-service-api"


def test_qnap_collector_extracts_firmware_from_json_download_records():
    seed_url = "https://www.qnap.com/en-us/download"
    html = """
    <script type="application/json">
    [
      {
        "product": "QTS",
        "model": "TS-464",
        "firmwareVersion": "5.2.4.3079",
        "releaseDate": "2026-04-29",
        "download_link": "https://download.qnap.com/Storage/TS-464/TS-464_20260429-5.2.4.3079.zip",
        "fileSize": "650 MB"
      }
    ]
    </script>
    """

    batch = QnapCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "QTS"
    assert record.model == "TS-464"
    assert record.firmware_version == "5.2.4.3079"
    assert record.file_size == 650_000_000
    assert record.download_url.startswith("https://download.qnap.com/")


def test_qnap_collector_extracts_firmware_from_download_resources_api():
    seed_url = "https://www.qnap.com/en-us/download?model=TS-464"
    endpoint = "https://www.qnap.com/api/v1/download/resources?locale_set=en-us&model=TS-464"
    payload = {
        "success": True,
        "model_name": "TS-464",
        "model_id": 636,
        "downloads": {
            "firmware": [
                {
                    "category": "QTS",
                    "name": "QuTS hero",
                    "version": "h6.0.0.3500 Build 20260520",
                    "published_at": "2026-05-29",
                    "links": {"global": "//download.qnap.com/Storage/QuTShero/TS-X64/TS-X64_20260520-h6.0.0.3500.zip"},
                    "md5": "e1cd08b646534a8c7622c702836108b6",
                    "release_notes_url": "https://www.qnap.com/release-note",
                }
            ]
        },
    }

    batch = QnapCollector().collect(FixtureHttpClient({endpoint: json.dumps(payload)}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "QTS"
    assert record.model == "TS-464"
    assert record.firmware_version == "h6.0.0.3500 Build 20260520"
    assert record.download_url == "https://download.qnap.com/Storage/QuTShero/TS-X64/TS-X64_20260520-h6.0.0.3500.zip"
    assert record.provenance["extractor"] == "qnap-download-resources-api"


def test_avm_collector_recurses_directory_index_and_extracts_image():
    root = "https://download.avm.de/"
    fritzbox = "https://download.avm.de/fritzbox/"
    model = "https://download.avm.de/fritzbox/fritzbox-7590/"
    region = "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/"
    firmware_dir = "https://download.avm.de/fritzbox/fritzbox-7590/deutschland/fritz.os/"
    pages = {
        root: '<html><body><a href="fritzbox/">fritzbox/</a></body></html>',
        fritzbox: '<html><body><a href="fritzbox-7590/">fritzbox-7590/</a></body></html>',
        model: '<html><body><a href="deutschland/">deutschland/</a></body></html>',
        region: '<html><body><a href="fritz.os/">fritz.os/</a></body></html>',
        firmware_dir: """
        <table>
          <tr><td><a href="FRITZ.Box_7590-08.00.image">FRITZ.Box_7590-08.00.image</a></td><td>2026-04-01 12:00</td><td>42M</td></tr>
        </table>
        """,
    }

    batch = AvmCollector().collect(FixtureHttpClient(pages), seed_urls=[root], limit=10)

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "FRITZ!Box"
    assert record.model == "FRITZ!Box 7590"
    assert record.firmware_version == "08.00"
    assert record.release_date == "2026-04-01"
    assert record.file_size == 42_000_000
    assert record.provenance["extractor"] == "avm-directory-index"


def test_draytek_collector_recurses_directory_index_and_extracts_all_image():
    root = "https://fw.draytek.com.tw/"
    model = "https://fw.draytek.com.tw/Vigor2865/"
    firmware_dir = "https://fw.draytek.com.tw/Vigor2865/Firmware/"
    pages = {
        root: '<a href="Vigor2865/">Vigor2865/</a>',
        model: '<a href="Firmware/">Firmware/</a>',
        firmware_dir: """
        <table>
          <tr><td><a href="Vigor2865_v4.4.5_STD.all">Vigor2865_v4.4.5_STD.all</a></td><td>2026-01-18 08:00</td><td>18M</td></tr>
        </table>
        """,
    }

    batch = DraytekCollector().collect(FixtureHttpClient(pages), seed_urls=[root], limit=10)

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "Vigor2865"
    assert record.model == "Vigor2865"
    assert record.firmware_version == "4.4.5"
    assert record.release_date == "2026-01-18"
    assert record.file_size == 18_000_000


def test_buffalo_and_edimax_collectors_extract_structured_support_links():
    buffalo_url = "https://www.buffalotech.com/support/download"
    edimax_url = "https://www.edimax.com/edimax/download/"
    buffalo_html = """
    <div>
      <h3>WXR-6000AX12S Firmware</h3>
      <a href="https://downloads.buffalotech.com/firmware/WXR-6000AX12S-1.10.zip">Firmware Version 1.10</a>
      <span>Release Date 2026-02-10 Size 35 MB</span>
    </div>
    """
    edimax_html = """
    <table>
      <tr><th>Model</th><th>Firmware Version</th><th>Date</th><th>Download</th></tr>
      <tr>
        <td>BR-6478AC</td><td>1.21</td><td>2026-03-11</td>
        <td><a href="https://www.edimax.com/download/firmware/BR-6478AC_v1.21.bin">Firmware</a></td>
      </tr>
    </table>
    """

    buffalo_batch = BuffaloCollector().collect(FixtureHttpClient({buffalo_url: buffalo_html}), seed_urls=[buffalo_url])
    edimax_batch = EdimaxCollector().collect(FixtureHttpClient({edimax_url: edimax_html}), seed_urls=[edimax_url])

    assert len(buffalo_batch.records) == 1
    assert buffalo_batch.records[0].model == "WXR-6000AX12S"
    assert buffalo_batch.records[0].firmware_version == "1.10"
    assert buffalo_batch.records[0].file_size == 35_000_000
    assert len(edimax_batch.records) == 1
    assert edimax_batch.records[0].model == "BR-6478AC"
    assert edimax_batch.records[0].firmware_version == "1.21"


def test_buffalo_collector_normalizes_download_slug_and_filename_metadata():
    seed_url = "https://buffaloamericas.com/support/downloads/terastation-1000-series"
    html = """
    <html>
      <head><title>Download 2022</title></head>
      <body>
        <section>
          <h2>Firmware</h2>
          <a href="https://files.buffaloamerica.com/ts1000-v168.zip">Download</a>
          <a href="https://files.buffaloamerica.com/ts1000_series-168_fwmac.dmg.zip">Download for macOS</a>
        </section>
      </body>
    </html>
    """

    batch = BuffaloCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 2
    record = batch.records[0]
    assert record.product == "TeraStation 1000 Series"
    assert record.model == "TS1000"
    assert record.firmware_version == "168"
    assert record.provenance["buffalo_normalizer"]["seed_product"] == "TeraStation 1000 Series"
    assert batch.records[1].model == "TS1000"


def test_edimax_collector_follows_product_page_ajax_download_list():
    seed_url = "https://www.edimax.com/edimax/download/download/data/edimax/global/download/product/wireless_routers/wireless_routers_ac1200/br-6478ac_v2/"
    ajax_url = "https://www.edimax.com/edimax/download/ajax_download/get_download_list/2/global/download/br-6478ac_v2/br-6478ac_v2/3/"
    product_html = """
    <script>
      var action_download_list_url = '%2Fedimax%2Fdownload%2Fajax_download%2Fget_download_list%2F2%2Fglobal%2Fdownload%2F';
      var level1 = 'product';
      var level2 = 'wireless_routers';
      var level3 = 'wireless_routers_ac1200';
      var level4 = 'br-6478ac_v2';
    </script>
    """
    ajax_html = """
    <div class="view_pd_title"><h3>BR-6478AC V2</h3></div>
    <div id="d_firmware"></div><h3>Firmware</h3>
    <table>
      <tr><th>Title</th><th>File Type</th><th>File Size</th><th></th></tr>
      <tr>
        <td>BR-6478AC V2 Firmware V1.21</td><td>ZIP</td><td>8.5 MB</td>
        <td><a href="https://download.edimax.com/mw/cufiles/files/download/Firmware/BR-6478AC_v2/BR-6478AC_V2_v1.21.zip">Download</a></td>
      </tr>
      <tr>
        <td>BR-6478AC V2 Datasheet</td><td>PDF</td><td>1 MB</td>
        <td><a href="https://download.edimax.com/mw/cufiles/files/download/datasheet/BR-6478AC_V2.pdf">Download</a></td>
      </tr>
    </table>
    """

    batch = EdimaxCollector().collect(
        FixtureHttpClient({seed_url: product_html, ajax_url: ajax_html}),
        seed_urls=[seed_url],
    )

    assert len(batch.records) == 1
    assert batch.records[0].product == "BR-6478AC-V2"
    assert batch.records[0].model == "BR-6478AC-V2"
    assert batch.records[0].firmware_version == "1.21"
    assert batch.records[0].file_size == 8_500_000
    assert batch.records[0].provenance["extractor"] == "html-table"


def test_edimax_collector_normalizes_underscore_versions_from_firmware_url():
    seed_url = "https://www.edimax.com/edimax/download/download/data/edimax/global/download/product/wireless_routers/ax3000/br-6473ax/"
    ajax_url = "https://www.edimax.com/edimax/download/ajax_download/get_download_list/2/global/download/br-6473ax/br-6473ax/3/"
    product_html = """
    <script>
      var action_download_list_url = '%2Fedimax%2Fdownload%2Fajax_download%2Fget_download_list%2F2%2Fglobal%2Fdownload%2F';
      var level4 = 'br-6473ax';
    </script>
    """
    ajax_html = """
    <table>
      <tr><th>Title</th><th>File Type</th><th>File Size</th><th></th></tr>
      <tr>
        <td>BR-6473AX Firmware Version 1.0.28) 2024-12-09 ZIP 12.70 MB</td><td>ZIP</td><td>12.70 MB</td>
        <td><a href="https://download.edimax.com/mw/cufiles/files/download/Firmware/BR-6473AX_v1_0_28.zip">Download</a></td>
      </tr>
    </table>
    """

    batch = EdimaxCollector().collect(
        FixtureHttpClient({seed_url: product_html, ajax_url: ajax_html}),
        seed_urls=[seed_url],
    )

    assert len(batch.records) == 1
    assert batch.records[0].product == "BR-6473AX"
    assert batch.records[0].firmware_version == "1.0.28"


def test_netgear_collector_extracts_firmware_from_product_detail_api():
    import json

    endpoint = (
        "https://www.netgear.com/support/webruntime/api/apex/execute"
        "?language=en-US&asGuest=true&htmlEncode=false"
    )
    payload = {
        "productAsset": {
            "product": "R7000",
            "productDescription": "Nighthawk AC1900 Smart WiFi Dual Band Gigabit Router",
        },
        "Downloads": [
            {
                "Title": "Firmware Version 1.0.12.216",
                "DownloadType": "Firmware",
                "DownloadURL": "/files/GDC/R7000/R7000-V1.0.12.216.zip",
                "DownloadSize": "29.9 MB",
                "LatestVersion": True,
                "ReleaseNotesKB": "https://kb.netgear.com/000066363",
            },
            {
                "Title": "NETGEAR Genie App",
                "DownloadType": "Software",
                "DownloadURL": "https://updates.example.test/app.dmg",
            },
        ],
    }

    batch = NetgearCollector().collect(
        FixtureHttpClient({endpoint: json.dumps({"returnValue": json.dumps(payload)})}),
        seed_urls=["https://www.netgear.com/support/product/r7000"],
    )

    assert len(batch.sources) == 1
    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.model == "R7000"
    assert record.firmware_version == "1.0.12.216"
    assert record.download_url == "https://www.downloads.netgear.com/files/GDC/R7000/R7000-V1.0.12.216.zip"
    assert record.file_size == 29_900_000
    assert batch.sources[0].source_url.endswith("#product=r7000")
    assert record.source_url == batch.sources[0].source_url
    assert record.provenance["extractor"] == "netgear-product-detail-api"


def test_netgear_product_api_sources_are_product_scoped():
    import json

    endpoint = (
        "https://www.netgear.com/support/webruntime/api/apex/execute"
        "?language=en-US&asGuest=true&htmlEncode=false"
    )

    class ProductApiClient:
        def post_json(self, url, payload, headers=None):
            del headers
            product = payload["params"]["productName"]
            api_payload = {
                "productAsset": {
                    "product": product.upper(),
                    "productDescription": f"{product.upper()} Router",
                },
                "Downloads": [
                    {
                        "Title": "Firmware Version 1.0.0.1",
                        "DownloadType": "Firmware",
                        "DownloadURL": f"https://downloads.example.test/{product}.zip",
                    }
                ],
            }
            text = json.dumps({"returnValue": json.dumps(api_payload)})
            return HttpResponse(
                url=url,
                status_code=200,
                headers={"content-type": "application/json"},
                text=text,
                content=text.encode("utf-8"),
            )

    batch = NetgearCollector().collect(
        ProductApiClient(),
        seed_urls=[
            "https://www.netgear.com/support/product/r7000",
            "https://www.netgear.com/support/product/r8000",
        ],
    )

    source_urls = {source.source_url for source in batch.sources}
    assert len(batch.sources) == 2
    assert source_urls == {f"{endpoint}#product=r7000", f"{endpoint}#product=r8000"}
    assert {record.source_url for record in batch.records} == source_urls


def test_asus_collector_extracts_firmware_from_embedded_support_data():
    html = r'''
    <html><head><title>RT-AX88U - Support</title></head><body>
    productSupportBIOS:{Count:1,Model:"RT-AX88U",Obj:[{Name:"Firmware",Files:[
      {Id:"11@2@FW_RT-AX88U_300438824385.zip",Version:"3.0.0.4.388_24385",
       Title:"ASUS RT-AX88U Firmware version 3.0.0.4.388_24385",
       FileSize:"67.9 MB",ReleaseDate:"2026\u002F04\u002F17",
       DownloadUrl:{Global:"\u002Fpub\u002FASUS\u002Fwireless\u002FRT-AX88U\u002FFW_RT-AX88U.zip",China:null},
       sha256:"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"}]}]}
    </body></html>
    '''

    seed_url = "https://www.asus.com/supportonly/RT-AX88U/helpdesk_bios/"
    batch = AsusCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.model == "RT-AX88U"
    assert record.firmware_version == "3.0.0.4.388_24385"
    assert record.release_date == "2026-04-17"
    assert record.file_size == 67_900_000
    assert record.sha256 == "a" * 64
    assert record.download_url == "https://dlcdnets.asus.com/pub/ASUS/wireless/RT-AX88U/FW_RT-AX88U.zip"


def test_zyxel_collector_extracts_firmware_rows_from_download_library():
    html = """
    <table>
      <tr>
        <td>NWA50AX</td><td>Firmware</td><td>7.10(ABYW.4)C0</td>
        <td>English</td><td>01/21/2026</td>
        <td>
          <a href="https://download.zyxel.com/NWA50AX/firmware/NWA50AX_7.10(ABYW.4)C0.zip">Download File</a>
          <a href="https://download.zyxel.com/NWA50AX/firmware/NWA50AX_7.10(ABYW.4)C0_2.pdf">Download File 2</a>
          Checksum SHA-256: BBBB8760631689369F9A6C1218752C886EF8B7A34563DA8DAFC3825FF976ECAC
        </td>
      </tr>
      <tr>
        <td>USG FLEX 100</td><td>Firmware</td><td>5.42(ABUH.1)C0</td>
        <td>English</td><td>02/11/2026</td>
        <td>
          <a href="https://portal.myzyxel.com/my/firmwares?fw_version=5.42(ABUH.1)C0&model=USG FLEX 100">Download File</a>
          SHA-256: 4E980483D448EC406555C5ACBF4A260AD4D1C91BA7D407F61905AEB5D76FEDAB
        </td>
      </tr>
    </table>
    """
    seed_url = "https://www.zyxel.com/us/en-us/support/download?model=nwa50ax"

    batch = ZyxelCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 2
    assert batch.records[0].model == "NWA50AX"
    assert batch.records[0].firmware_version == "7.10(ABYW.4)C0"
    assert batch.records[0].release_date == "2026-01-21"
    assert batch.records[0].sha256 == "bbbb8760631689369f9a6c1218752c886ef8b7a34563da8dafc3825ff976ecac"
    assert batch.records[1].download_url.startswith("https://portal.myzyxel.com/my/firmwares")


def test_dlink_collector_extracts_firmware_from_productfile_api():
    import json

    seed_url = "https://support.dlink.com/ProductInfo.aspx?m=E15"
    ajax_url = "https://support.dlink.com/ajax/ajax.ashx?action=productfile&lang=en-US&ver=2044&ac_id=1"
    html = """
    <select id="ddlHardWare"><option value="">--Please select--</option><option value="2044">A</option></select>
    """
    payload = {
        "flag": "1",
        "item": [
            {
                "file": [
                    {
                        "name": "Firmware (1.20B01 HOTFIX)",
                        "filetypename": "Firmware",
                        "id": 19213,
                        "date": "06/13/24",
                        "url": "https://support.dlink.com/resource/PRODUCTS/E15/REVA/E15_REVA1_FIRMWARE_v120B01_HOTFIX.zip",
                        "Note": "https://support.dlink.com/resource/PRODUCTS/E15/REVA/release-notes.pdf",
                    },
                    {
                        "name": "User Manual (1.10 WW)",
                        "filetypename": "User Manual",
                        "url": "https://support.dlink.com/resource/PRODUCTS/E15/REVA/manual.pdf",
                    },
                ]
            }
        ],
    }

    batch = DLinkCollector().collect(
        FixtureHttpClient({seed_url: html, ajax_url: json.dumps(payload)}),
        seed_urls=[seed_url],
    )

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.model == "E15"
    assert record.firmware_version == "1.20B01"
    assert record.release_date == "2024-06-13"
    assert record.provenance["hardware_version"] == "A"
    assert record.provenance["extractor"] == "dlink-productfile-api"


def test_linksys_collector_extracts_firmware_article_links():
    seed_url = "https://support.linksys.com/kb/article/559-en/?section_id=57"
    html = """
    <title>EA7500 Downloads and Documents - Linksys Support</title>
    <div id="support-article-downloads">
      <h2>Version 3.0</h2>
      <div><h3>Firmware</h3>
        <p>Ver. 3.0.1.207964<br>Latest Date: 9/13/2021
          <a href="https://downloads.linksys.com/support/assets/firmware/FW_EA7500v3_3.0.1.207964_prod.img">Download</a>
          <a href="https://downloads.linksys.com/support/assets/releasenotes/EA7500.txt">Release Notes</a>
        </p>
      </div>
    </div>
    """

    batch = LinksysCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "EA7500"
    assert record.firmware_version == "3.0.1.207964"
    assert record.release_date == "2021-09-13"
    assert record.provenance["extractor"] == "linksys-firmware-article"


def test_belkin_collector_follows_download_article_and_extracts_up_firmware():
    product_url = "https://www.belkin.com/support-product/?sku=F1DP101M"
    article_url = "https://www.belkin.com/support-article/?articleNum=4997"
    product_html = '<a href="https://www.belkin.com/support-article/?articleNum=4997" title="DOWNLOADS / FIRMWARE">DOWNLOADS / FIRMWARE</a>'
    article_html = """
    <h1>F1DP101M Downloads</h1>
    <div id="support-article-downloads">
      <h2>Version 3.0</h2>
      <div><h3>Firmware</h3>
        <span>Ver. 3.05.191<br>
          <a href="https://s3.belkin.com/support/dl/f1dp101m_build_3_0_5_191.up">Download</a>
          4.2 MB
        </span>
      </div>
    </div>
    """

    batch = BelkinCollector().collect(
        FixtureHttpClient({product_url: product_html, article_url: article_html}),
        seed_urls=[product_url],
    )

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "F1DP101M"
    assert record.firmware_version == "3.05.191"
    assert record.file_size == 4_200_000
    assert record.download_url.endswith(".up")
    assert record.provenance["extractor"] == "belkin-firmware-article"


def test_trendnet_collector_resolves_download_manager_to_direct_firmware():
    seed_url = "https://www.trendnet.com/support/support-detail.asp?prod=110_TEG-3102WS"
    manager_url = "https://www.trendnet.com/asp/download_manager/inc_downloading.asp?iFile=45994&Continue=yes"
    html = """
    <h1>TEG-3102WS</h1>
    <div class="card">
      <h2>Firmware</h2>
      <p><strong>Firmware Version: </strong>1.00.16<br>
         <strong>Release Date: </strong>4/2026</p>
      <div>Filename: TEG-3102WS_fw_v1.00.16.zip</div>
      <div>Date: 4/21/2026</div>
      <div>File Size: 19.90 MB</div>
      <a data-src="/asp/download_manager/inc_downloading.asp?iFile=45994">Download</a>
    </div>
    """
    manager_html = """
    <meta http-equiv="Refresh" content=".01;URL=https://downloads.trendnet.com/teg-3102ws/firmware/teg-3102ws_fw_v1.00.16.zip">
    <a href="https://downloads.trendnet.com/teg-3102ws/firmware/teg-3102ws_fw_v1.00.16.zip">here</a>
    """

    batch = TrendnetCollector().collect(
        FixtureHttpClient({seed_url: html, manager_url: manager_html}),
        seed_urls=[seed_url],
    )

    assert len(batch.records) == 1
    assert len(batch.sources) == 2
    record = batch.records[0]
    assert record.model == "TEG-3102WS"
    assert record.firmware_version == "1.00.16"
    assert record.release_date == "2026-04-21"
    assert record.file_size == 19_900_000
    assert record.download_url == "https://downloads.trendnet.com/teg-3102ws/firmware/teg-3102ws_fw_v1.00.16.zip"
    assert record.provenance["download_manager_url"].endswith("iFile=45994")


def test_tenda_collector_follows_material_page_and_extracts_static_firmware():
    seed_url = "https://www.tendacn.com/product/help/BE12Pro"
    material_url = "https://www.tendacn.com/material/show/810284475428933?proPath=BE12Pro"
    html = """
    <table>
      <tr>
        <th>Title</th><th>Size</th><th>Date</th><th>#</th>
      </tr>
      <tr>
        <td><a href="/material/show/810284475428933?proPath=BE12Pro">BE12 ProV1.0 Firmware V16.03.66.23</a></td>
        <td>33.15 M</td><td>2026-05-28</td><td><a href="/material/show/810284475428933?proPath=BE12Pro">Download</a></td>
      </tr>
      <tr>
        <td><a href="/material/show/785462726967365?proPath=BE12Pro">BE12 Pro CE</a></td>
        <td>3.75 M</td><td>2026-04-20</td><td>PDF</td>
      </tr>
    </table>
    """
    material_html = """
    <title>BE12 ProV1.0 Firmware - Tenda Global(English)</title>
    <a href="https://static.tenda.com.cn/document/2026/05/28/6f27d9633136432eb763f4996ddedbc7/US_BE12ProV1.0mt_V16.03.66.23_TD01.zip">Download</a>
    """

    batch = TendaCollector().collect(
        FixtureHttpClient({seed_url: html, material_url: material_html}),
        seed_urls=[seed_url],
    )

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.model == "BE12Pro"
    assert record.product == "BE12 ProV1.0"
    assert record.firmware_version == "16.03.66.23"
    assert record.release_date == "2026-05-28"
    assert record.file_size == 33_150_000
    assert record.download_url.endswith("US_BE12ProV1.0mt_V16.03.66.23_TD01.zip")
    assert record.provenance["extractor"] == "tenda-product-help-material"


def test_totolink_collector_extracts_firmware_from_download_table():
    seed_url = "https://www.totolink.net/home/menu/detail/menu_listtpl/download/id/204/ids/36.html"
    html = """
    <html><head><title>N200RE_V5</title></head><body>
    <h3>N200RE_V5</h3>
    <table>
      <tr>
        <td>3</td><td class="name">N200RE V5_Firmware</td>
        <td>V5_V9.3.5u.5812_B20200414</td><td>2020-07-28</td>
        <td><a href="/data/upload/20200728/11ac0ac0834a0f77554f595eb0a6b710.zip" download="N200RE V5_V9.3.5u.5812_B20200414.zip">Download</a></td>
      </tr>
      <tr>
        <td>1</td><td>N200RE V5_QIG</td><td>Ver1.0</td><td>2020-05-07</td>
        <td><a href="/data/upload/manual.pdf">Download</a></td>
      </tr>
    </table>
    </body></html>
    """

    batch = TotolinkCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "N200RE V5"
    assert record.firmware_version == "V5_V9.3.5u.5812_B20200414"
    assert record.release_date == "2020-07-28"
    assert record.download_url == "https://www.totolink.net/data/upload/20200728/11ac0ac0834a0f77554f595eb0a6b710.zip"
    assert record.provenance["extractor"] == "totolink-download-table"


def test_glinet_collector_extracts_api_downloads_with_hash_size_and_dates():
    router_products = "https://firmware-api.gl-inet.com/cloud-api/products?modelType=router"
    iot_products = "https://firmware-api.gl-inet.com/cloud-api/products?modelType=IOT"
    kvm_products = "https://firmware-api.gl-inet.com/cloud-api/products?modelType=KVM"
    model_url = "https://firmware-api.gl-inet.com/cloud-api/model/info?model=ar300m"
    sha256 = "30d565360cedebd12bfde99bfc259b230c87768bc3da632c2793ac7bae3b0eb4"
    pages = {
        router_products: json.dumps({"code": 0, "info": [{"code": "ar300m", "name": "GL-AR300M Shadow"}]}),
        iot_products: json.dumps({"code": 0, "info": []}),
        kvm_products: json.dumps({"code": 0, "info": []}),
        model_url: json.dumps(
            {
                "code": 0,
                "info": [
                    {
                        "model": "ar300m",
                        "version": "4.3.25",
                        "stage": "RELEASE",
                        "release_time": "2025-03-31 20:23:09",
                        "download": [
                            {
                                "link": "https://fw.gl-inet.com/firmware/ar300m/nand/release4/openwrt-ar300m-4.3.25.tar",
                                "name": "openwrt-ar300m-4.3.25.tar",
                                "sha256": sha256,
                                "size": 15422355,
                            }
                        ],
                    }
                ],
            }
        ),
    }

    batch = GlinetCollector().collect(FixtureHttpClient(pages), seed_urls=[model_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.vendor == "GL.iNet"
    assert record.product == "GL-AR300M Shadow"
    assert record.model == "ar300m"
    assert record.firmware_version == "4.3.25"
    assert record.release_date == "2025-03-31"
    assert record.sha256 == sha256
    assert record.file_size == 15422355
    assert record.source_type == "vendor_api"


def test_mercusys_discovers_download_pages_from_sitemap():
    sitemap = """
    <urlset>
      <url><loc>https://www.mercusys.com/en/download/mr70x/</loc></url>
      <url><loc>https://www.mercusys.com/en/faq-123/</loc></url>
    </urlset>
    """

    seeds = MercusysCollector().discover_seed_urls(
        FixtureHttpClient({"https://www.mercusys.com/en/sitemap.xml": sitemap}),
        discovery_urls=["https://www.mercusys.com/en/sitemap.xml"],
        limit=10,
    )

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.mercusys.com/en/download/mr70x/"
    assert seeds[0].model == "MR70X"


def test_planet_collector_extracts_dated_firmware_rows_from_support_query_page():
    seed_url = "https://www.planet.com.tw/en/support/downloads?keyword=gs-&method=keyword&view=5"
    html = """
    <table>
      <tr><th>Product</th><th>Model</th><th>Firmware Version</th><th>Date</th><th>Download</th></tr>
      <tr>
        <td>GS-5220</td><td>GS-5220-8P2T2S</td><td>3.2412b251216</td><td>2026-01-02</td>
        <td><a href="/storage/products/49501/FW-GS-5220-8P2T2S_v3.2412b251216.zip">Firmware</a></td>
      </tr>
    </table>
    """

    batch = PlanetCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.vendor == "PLANET"
    assert record.product == "GS-5220"
    assert record.model == "GS-5220-8P2T2S"
    assert record.release_date == "2026-01-02"
    assert record.download_url == "https://www.planet.com.tw/storage/products/49501/FW-GS-5220-8P2T2S_v3.2412b251216.zip"


def test_cudy_collector_extracts_download_rows_and_page_dates():
    seed_url = "https://www.cudy.com/en-us/pages/download-center/wr3000-1-0"
    html = """
    <title>Downloads for WR3000 1.0 &ndash; Cudy</title>
    <h2>Downloads for: <span id="current-model-version-name">WR3000 1.0</span></h2>
    <div id="firmware-files">
      <div class="dl-row-wrapper">
        <div class="dl-row left"><div class="main">2.4.19</div><div class="secondary">08-Sep-2025</div></div>
        <div class="dl-row middle"><div class="main">WR3000-R31-2.4.19-20250828-192837-sysupgrade.zip</div><div class="secondary">13.6 MB</div></div>
        <div class="dl-row right"><a href="//www.cudy.com/cdn/shop/files/WR3000-R31-2.4.19-20250828-192837-sysupgrade.zip?v=1">Download</a></div>
      </div>
    </div>
    """

    batch = CudyCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.product == "WR3000 1.0"
    assert record.firmware_version == "2.4.19"
    assert record.release_date == "2025-09-08"
    assert record.file_size == 13_600_000
    assert record.download_url.startswith("https://www.cudy.com/cdn/shop/files/WR3000-R31-2.4.19")


def test_cudy_discovers_download_handles_from_download_center_html():
    html = """
    <script>
      window.__products = [{"handle":"wr3000-1-0"},{"handle":"m3000-1-0"}];
    </script>
    """

    seeds = CudyCollector().discover_seed_urls(
        FixtureHttpClient({"https://www.cudy.com/en-us/pages/download-center/search": html}),
        limit=10,
    )

    assert [seed.seed_url for seed in seeds] == [
        "https://www.cudy.com/en-us/pages/download-center/m3000-1-0",
        "https://www.cudy.com/en-us/pages/download-center/wr3000-1-0",
    ]


def test_hikvision_collector_scans_firmware_urls_with_context_model_and_date():
    seed_url = "https://www.hikvision.com/en/support/download/firmware/"
    html = """
    <a href="/en/products/Thermal-Products/PT-series/-ds-2td5537t-7-w/">DS-2TD5537T-7/W</a>
    DS-2TD5537T-7/W Firmware Firmware_V5.5.49_220822
    <a href="https://assets.hikvision.com/prd/public/all/files/202211/Firmware__V5.5.49_220822_S3000450133.zip">Firmware</a>
    """

    batch = HikvisionCollector().collect(FixtureHttpClient({seed_url: html}), seed_urls=[seed_url])

    assert len(batch.records) == 1
    record = batch.records[0]
    assert record.model == "DS-2TD5537T-7/W"
    assert record.firmware_version == "5.5.49"
    assert record.release_date == "2022-08-22"
    assert record.provenance["model_inference"] == "context"
