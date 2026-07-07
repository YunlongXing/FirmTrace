import json

from firmtrace.collection.http import HttpResponse
from firmtrace.collection.records import CollectionBatch, FirmwareRecord
from firmtrace.collectors.discovery import discover_product_seeds, SeedDiscoveryConfig
from firmtrace.collectors.vendors import (
    AvmCollector,
    AsusCollector,
    BelkinCollector,
    BuffaloCollector,
    DraytekCollector,
    EdimaxCollector,
    MikrotikCollector,
    NetgearCollector,
    QnapCollector,
    TendaCollector,
    TPLinkCollector,
    TotolinkCollector,
    TrendnetCollector,
    UbiquitiCollector,
    ZyxelCollector,
)
from firmtrace.cli import main


class FixtureHttpClient:
    def __init__(self, pages=None):
        self.pages = pages or {}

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


def test_discovers_product_seed_urls_from_nested_sitemap():
    pages = {
        "https://example.test/sitemap.xml": """
          <sitemapindex xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
            <sitemap><loc>https://example.test/products.xml</loc></sitemap>
          </sitemapindex>
        """,
        "https://example.test/products.xml": """
          <urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">
            <url><loc>https://www.tp-link.com/us/support/download/archer-c7/</loc></url>
            <url><loc>https://www.tp-link.com/us/support/download/</loc></url>
            <url><loc>https://www.tp-link.com/us/support/faq/1234/</loc></url>
          </urlset>
        """,
    }

    seeds = discover_product_seeds(
        vendor="TP-Link",
        plugin_name="tp-link",
        http_client=FixtureHttpClient(pages),
        config=SeedDiscoveryConfig(
            discovery_urls=["https://example.test/sitemap.xml"],
            seed_url_patterns=[r"tp-link\.com/.*/support/download/[^/?#]+/?(?:\?|$)"],
        ),
    )

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.tp-link.com/us/support/download/archer-c7/"
    assert seeds[0].product == "archer c7"
    assert seeds[0].discovery_method == "sitemap"


def test_vendor_collector_discovers_seed_urls_from_html():
    collector = TPLinkCollector()
    pages = {
        "https://www.tp-link.com/us/support/download/": """
        <a href="/us/support/download/archer-c7/">Archer C7 Firmware Download</a>
        <a href="/us/support/download/">All downloads</a>
        <a href="/us/support/faq/1234/">Manual guide</a>
        """,
    }

    seeds = collector.discover_seed_urls(
        FixtureHttpClient(pages),
        discovery_urls=["https://www.tp-link.com/us/support/download/"],
        limit=10,
    )

    assert [seed.seed_url for seed in seeds] == [
        "https://www.tp-link.com/us/support/download/archer-c7/"
    ]
    assert seeds[0].model.casefold() == "archer-c7"


def test_discovery_uses_link_text_when_article_slug_is_not_product():
    seeds = discover_product_seeds(
        vendor="Linksys",
        plugin_name="linksys",
        http_client=FixtureHttpClient(
            {
                "https://support.linksys.com/kb/section/57/": """
                <a href="/kb/article/559-en/?section_id=57">EA7500 Downloads and Documents</a>
                """
            }
        ),
        config=SeedDiscoveryConfig(
            discovery_urls=["https://support.linksys.com/kb/section/57/"],
            seed_url_patterns=[r"support\.linksys\.com/kb/article/[^/?#]+"],
        ),
    )

    assert seeds[0].product == "EA7500 Downloads and Documents"
    assert seeds[0].model == "EA7500"


def test_discovery_prefers_query_model_for_dlink_product_info():
    seeds = discover_product_seeds(
        vendor="D-Link",
        plugin_name="d-link",
        http_client=FixtureHttpClient(
            {
                "https://support.dlink.com/": """
                <a href="/ProductInfo.aspx?m=E15">E15</a>
                """
            }
        ),
        config=SeedDiscoveryConfig(
            discovery_urls=["https://support.dlink.com/"],
            seed_url_patterns=[r"support\.dlink\.com/ProductInfo\.aspx\?m=[^&#]+"],
        ),
    )

    assert seeds[0].model == "E15"


def test_belkin_discovers_support_product_seeds_from_product_sitemap():
    sitemap_url = "https://www.belkin.com/sitemap-variant_products_us_001.xml"
    pages = {
        "https://www.belkin.com/support-center/": "",
        sitemap_url: """
        <urlset>
          <url><loc>https://www.belkin.com/p/universal-secure-kvm-switch/F1DN108KVM-UN-4.html</loc></url>
          <url><loc>https://www.belkin.com/p/usb-c-wall-charger/WCA009dqWH.html</loc></url>
        </urlset>
        """,
    }

    seeds = BelkinCollector().discover_seed_urls(FixtureHttpClient(pages), limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.belkin.com/support-product/?sku=F1DN108KVM-UN-4"
    assert seeds[0].model == "F1DN108KVM-UN-4"
    assert seeds[0].discovery_method == "sitemap-product"


def test_belkin_discovers_download_article_seeds_from_support_search():
    support_search_url = "https://www.belkin.com/support-search/?search=router"
    download_search_url = (
        "https://www.belkin.com/on/demandware.store/"
        "Sites-BELKUS-Site/en_US/Search?text=router&type=Download"
    )
    pages = {
        "https://www.belkin.com/support-center/": "",
        "https://www.belkin.com/sitemap_index.xml": "",
        "https://www.belkin.com/sitemap-variant_products_us_001.xml": "",
        support_search_url: """
        <div class="support-search-product-results">
          <a href="https://www.belkin.com/support-product/?sku=RT3200">RT3200</a>
        </div>
        <div class="support-articles__block">
          <div class="support-articles__block-heading">DOWNLOADS</div>
          <a href="https://www.belkin.com/support-article/?articleNum=4997">F1DP101M Downloads</a>
        </div>
        """,
        download_search_url: """
        <div class="container search-result-block mb-5">
          <h3 class="support-articles__block-subheading">DOWNLOADS</h3>
          <a href="https://www.belkin.com/support-article/?articleNum=5063">F5D7634-4A Downloads</a>
        </div>
        """,
    }

    seeds = BelkinCollector().discover_seed_urls(FixtureHttpClient(pages), query="router", limit=10)
    by_url = {seed.seed_url: seed for seed in seeds}

    assert "https://www.belkin.com/support-article/?articleNum=4997" in by_url
    assert by_url["https://www.belkin.com/support-article/?articleNum=4997"].model == "F1DP101M"
    assert by_url["https://www.belkin.com/support-article/?articleNum=4997"].discovery_method == "support-search-download"
    assert "https://www.belkin.com/support-article/?articleNum=5063" in by_url
    assert by_url["https://www.belkin.com/support-article/?articleNum=5063"].model == "F5D7634-4A"
    assert "https://www.belkin.com/support-product/?sku=RT3200" in by_url
    assert by_url["https://www.belkin.com/support-product/?sku=RT3200"].discovery_method == "support-search-product"


def test_netgear_collector_discovers_seed_urls_from_salesforce_api():
    endpoint = "https://www.netgear.com/support/webruntime/api/apex/execute?language=en-US&asGuest=true&htmlEncode=false"
    pages = {
        endpoint: json.dumps(
            {
                "returnValue": json.dumps(
                    [
                        {
                            "friendlyName": "r7000",
                            "description": "Nighthawk AC1900 Smart WiFi Router",
                            "model": "R7000",
                        }
                    ]
                ),
                "cacheable": False,
            }
        )
    }

    seeds = NetgearCollector().discover_seed_urls(FixtureHttpClient(pages), query="r7000", limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.netgear.com/support/product/r7000"
    assert seeds[0].model == "R7000"
    assert seeds[0].discovery_method == "api"


def test_asus_collector_discovers_seed_urls_from_product_api():
    base = "https://www.asus.com/support/api/product.asmx/GetPDLevel?website=global"
    pages = {
        f"{base}&type=1&typeid=1849&productflag=0": json.dumps(
            {
                "Result": {
                    "ProductLevel": {
                        "Products": {"Items": [{"Id": "2542", "Name": "Wireless Routers"}]}
                    }
                },
                "Status": "SUCCESS",
            }
        ),
        f"{base}&type=2&typeid=2542&productflag=1": json.dumps(
            {
                "Result": {
                    "Product": [
                        {
                            "PDId": "123",
                            "PDHashedId": "hash",
                            "PDName": "RT-AX88U",
                        }
                    ]
                },
                "Status": "SUCCESS",
            }
        ),
    }

    seeds = AsusCollector().discover_seed_urls(FixtureHttpClient(pages), limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.asus.com/supportonly/RT-AX88U/helpdesk_bios/"
    assert seeds[0].model == "RT-AX88U"
    assert seeds[0].provenance["api"] == "GetPDLevel"


def test_zyxel_collector_discovers_seed_urls_from_autocomplete_api():
    pages = {
        "https://www.zyxel.com/us/en-us/search_api_autocomplete/product_list_by_model?display=block_1&&field=model_machine_name&filter=model&q=usg": json.dumps(
            [
                {
                    "value": "usg-flex-50ax",
                    "label": '<div><span class="autocomplete-suggestion-label">USG FLEX 50AX</span></div>',
                }
            ]
        )
    }

    seeds = ZyxelCollector().discover_seed_urls(FixtureHttpClient(pages), limit=1)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.zyxel.com/us/en-us/support/download?model=usg-flex-50ax"
    assert seeds[0].product == "USG FLEX 50AX"
    assert seeds[0].discovery_method == "api"


def test_priority_structured_collectors_discover_download_pages_as_seeds():
    fixtures = [
        (
            MikrotikCollector(),
            "https://mikrotik.com/download",
            """
            <script type="application/json">
              {"version":"7.19.1","downloadUrl":"https://download.mikrotik.com/routeros/7.19.1/routeros-arm-7.19.1.npk"}
            </script>
            """,
        ),
        (
            UbiquitiCollector(),
            "https://ui.com/download/releases/firmware",
            """
            <script id="__NEXT_DATA__" type="application/json">
              {"props":{"pageProps":{"releases":[{"model":"UDM-Pro","version":"4.1.9","downloadUrl":"https://dl.ui.com/unifi/firmware/UDMPRO/4.1.9/UDM-Pro-4.1.9.bin"}]}}}
            </script>
            """,
        ),
        (
            QnapCollector(),
            "https://www.qnap.com/en-us/download",
            """
            <script type="application/json">
              [{"model":"TS-464","firmwareVersion":"5.2.4.3079","downloadUrl":"https://download.qnap.com/Storage/TS-464/TS-464_20260429-5.2.4.3079.zip"}]
            </script>
            """,
        ),
        (
            BuffaloCollector(),
            "https://www.buffalotech.com/support/download",
            '<a href="https://downloads.buffalotech.com/firmware/WXR-6000AX12S-1.10.zip">Firmware Version 1.10</a>',
        ),
        (
            EdimaxCollector(),
            "https://www.edimax.com/edimax/download/",
            '<a href="https://www.edimax.com/download/firmware/BR-6478AC_v1.21.bin">BR-6478AC Firmware</a>',
        ),
    ]

    for collector, url, html in fixtures:
        seeds = collector.discover_seed_urls(FixtureHttpClient({url: html}), discovery_urls=[url], limit=10)
        by_url = {seed.seed_url: seed for seed in seeds}
        assert url in by_url
        assert by_url[url].discovery_method in {"structured-download-page", "api"}


def test_buffalo_discovers_download_product_seeds_from_support_search_form():
    support_url = "https://buffaloamericas.com/support/download"
    result_url = "https://buffaloamericas.com/support/downloads-results/token"
    support_html = """
    <form id="prod_vars_search" method="post" action="https://buffaloamericas.com/">
      <input type="hidden" name="params" value="eyJyZXN1bHRfcGFnZSI6InN1cHBvcnRcL2Rvd25sb2Fkcy1yZXN1bHRzIn0">
      <input type="hidden" name="ACT" value="140">
      <input type="hidden" name="site_id" value="1">
      <input type="hidden" name="csrf_token" value="token">
      <input type="text" name="keywords">
    </form>
    """
    result_html = """
    <a href="/support/downloads/terastation-5000n-series">TeraStation 5000N Series</a>
    <a href="/support/download">Download landing</a>
    """

    class SearchSession:
        def post(self, url, data=None, timeout=None, allow_redirects=True):
            assert url == "https://buffaloamericas.com/"
            assert data["keywords"] == "TeraStation"
            assert allow_redirects
            del timeout
            return type(
                "Response",
                (),
                {"url": result_url, "status_code": 200, "headers": {}, "text": result_html, "content": result_html.encode()},
            )()

    class SearchClient(FixtureHttpClient):
        timeout = 30.0
        session = SearchSession()

    seeds = BuffaloCollector().discover_seed_urls(SearchClient({support_url: support_html}), query="TeraStation", limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://buffaloamericas.com/support/downloads/terastation-5000n-series"
    assert seeds[0].discovery_method == "support-search-download"


def test_edimax_discovers_product_download_seeds_from_search_results():
    result_url = "https://www.edimax.com/edimax/web/search_result/data/edimax/global/search_result/"
    result_html = """
    <a href="/edimax/download/download/data/edimax/global/download/product/wireless_routers/wireless_routers_ac1200/br-6478ac_v2/">BR-6478AC V2</a>
    <a href="/edimax/post/post/data/edimax/global/security_notice_br-6208ac_v2/">Security notice</a>
    """

    class SearchSession:
        def post(self, url, data=None, timeout=None, allow_redirects=True):
            assert url.endswith("/search_result/")
            assert data["dw_sn_key"] == "BR-6478AC"
            assert allow_redirects
            del timeout
            return type(
                "Response",
                (),
                {"url": result_url, "status_code": 200, "headers": {}, "text": result_html, "content": result_html.encode()},
            )()

    class SearchClient(FixtureHttpClient):
        timeout = 30.0
        session = SearchSession()

    seeds = EdimaxCollector().discover_seed_urls(SearchClient(), query="BR-6478AC", limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url.endswith("/br-6478ac_v2/")
    assert seeds[0].discovery_method == "support-search-product"


def test_directory_index_collectors_discover_product_directory_seeds():
    avm_root = "https://download.avm.de/"
    draytek_root = "https://fw.draytek.com.tw/"
    pages = {
        avm_root: '<a href="fritzbox/">fritzbox/</a>',
        "https://download.avm.de/fritzbox/": '<a href="fritzbox-7590/">fritzbox-7590/</a>',
        draytek_root: '<a href="Vigor2865/">Vigor2865/</a>',
        "https://fw.draytek.com.tw/Vigor2865/": '<a href="Firmware/">Firmware/</a>',
    }

    avm_seeds = AvmCollector().discover_seed_urls(FixtureHttpClient(pages), discovery_urls=[avm_root], limit=10)
    draytek_seeds = DraytekCollector().discover_seed_urls(
        FixtureHttpClient(pages),
        discovery_urls=[draytek_root],
        limit=10,
    )

    assert "https://download.avm.de/fritzbox/fritzbox-7590/" in {seed.seed_url for seed in avm_seeds}
    assert "https://fw.draytek.com.tw/Vigor2865/" in {seed.seed_url for seed in draytek_seeds}
    assert {seed.discovery_method for seed in draytek_seeds} == {"directory-index"}


def test_trendnet_discovers_support_seeds_from_product_category_page():
    pages = {
        "https://www.trendnet.com/products": """
        <a href="https://www.trendnet.com/products/category?cat=117">Switches</a>
        """,
        "https://www.trendnet.com/products/category?cat=117": """
        <a href="https://www.trendnet.com/products/product-detail.asp?prod=110_TEG-3102WS">TEG-3102WS</a>
        """,
    }

    seeds = TrendnetCollector().discover_seed_urls(FixtureHttpClient(pages), limit=10)

    assert len(seeds) == 1
    assert seeds[0].seed_url == "https://www.trendnet.com/support/support-detail.asp?prod=110_TEG-3102WS"
    assert seeds[0].model == "TEG-3102WS"
    assert seeds[0].discovery_method == "product-category"


def test_tenda_discovers_product_help_seeds_from_products_page():
    pages = {
        "https://www.tendacn.com/products": """
        <a href="/product/F3">F3</a>
        <a href="/product/help/BE12Pro">BE12 Pro</a>
        """,
    }

    seeds = TendaCollector().discover_seed_urls(FixtureHttpClient(pages), limit=10)
    by_url = {seed.seed_url: seed for seed in seeds}

    assert "https://www.tendacn.com/product/help/F3" in by_url
    assert "https://www.tendacn.com/product/help/BE12Pro" in by_url
    assert by_url["https://www.tendacn.com/product/help/BE12Pro"].model == "BE12Pro"


def test_totolink_discovers_download_tab_seeds_from_product_pages():
    pages = {
        "https://www.totolink.net/home/index/menu_listtpl/listtpl/prod/id/26.html": """
        <a href="/home/menu/menu/menu_listtpl/prod/id/82.html">300Mbps</a>
        """,
        "https://www.totolink.net/home/menu/menu/menu_listtpl/prod/id/82.html": """
        <a href="/home/menu/detail/menu_listtpl/products/id/204/ids/33.html">N200RE_V5</a>
        <a href="/home/menu/newstpl/menu_newstpl/products/id/259.html">X2000R_V2</a>
        """,
    }

    seeds = TotolinkCollector().discover_seed_urls(FixtureHttpClient(pages), limit=10)
    by_url = {seed.seed_url: seed for seed in seeds}

    assert "https://www.totolink.net/home/menu/detail/menu_listtpl/download/id/204/ids/36.html" in by_url
    assert "https://www.totolink.net/home/menu/detail/menu_listtpl/download/id/259/ids/36.html" in by_url
    assert by_url["https://www.totolink.net/home/menu/detail/menu_listtpl/download/id/204/ids/36.html"].product == "N200RE_V5"


def test_cli_collect_can_use_discovered_seeds(tmp_path, monkeypatch, capsys):
    class FakeCollector:
        name = "tp-link"
        vendor = "TP-Link"

        def discover_seed_urls(self, http_client, discovery_urls=None, query=None, limit=None):
            del http_client, discovery_urls, query, limit
            return [
                type(
                    "Seed",
                    (),
                    {"seed_url": "https://www.tp-link.com/us/support/download/archer-c7/"},
                )()
            ]

        def collect(self, http_client, seed_urls=None, limit=None):
            del http_client, limit
            assert seed_urls == ["https://www.tp-link.com/us/support/download/archer-c7/"]
            return CollectionBatch(
                records=[
                    FirmwareRecord(
                        vendor="TP-Link",
                        product="Archer C7",
                        model="Archer C7",
                        firmware_version="1.0.0",
                        download_url="https://static.tp-link.com/fw.bin",
                        collected_at="2026-06-01T12:00:00+00:00",
                    )
                ]
            )

    monkeypatch.setattr("firmtrace.cli.get_collector", lambda name: FakeCollector())
    monkeypatch.setattr("firmtrace.cli.HttpClient", lambda timeout=30.0: FixtureHttpClient())

    assert (
        main(
            [
                "--db",
                str(tmp_path / "firmtrace.sqlite"),
                "collect",
                "--vendor",
                "tp-link",
                "--discover-seeds",
            ]
        )
        == 0
    )
    output = capsys.readouterr().out
    assert json.loads(output.splitlines()[-1])["records_inserted"] == 1
