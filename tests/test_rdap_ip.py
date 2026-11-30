import json
from ipaddress import ip_network

import pyarrow as pa
import pyarrow.parquet as pq
import pytest
import tldextract

from extractor.compat import Bootstrap
from extractor.transformations.rdap_ip import get_rdap_ip_features
from thor_extract import cli, mapping


@pytest.mark.parametrize(("args", "mode", "expected"), [
    ([], "upstream", (0, 2, 0, 0, 24, 32)),
    (["--rdap-ip-version", "fixed"], "fixed", (1, 1, 24, 24, 32, 32)),
])
def test_features_cli(tmp_path, monkeypatch, args, mode, expected):
    # Disable bootstrap and suffix-list downloads. whoisit parses both RDAP networks.
    monkeypatch.setattr(Bootstrap, "bootstrap", lambda self, *args: None)
    monkeypatch.setattr(Bootstrap, "is_bootstrapped", lambda self: True)
    monkeypatch.setattr(tldextract, "extract", tldextract.TLDExtract(
        cache_dir=None, suffix_list_urls=()))
    ips = []
    rdap = {}
    for cidr, rr_type in [("192.0.2.0/24", "A"), ("2001:db8::/32", "AAAA")]:
        network = ip_network(cidr)
        ip = str(network.network_address)
        version = f"v{network.version}"
        ips.append({"ip": ip, "rrType": rr_type})
        rdap[ip] = {"statusCode": 0, "data": {
            "objectClassName": "ip network", "ipVersion": version,
            "cidr0_cidrs": [{version + "prefix": ip, "length": network.prefixlen}],
        }}
    row = dict.fromkeys(mapping.REQUIRED_COLUMNS)
    row.update(domain="example.com", dns_json=json.dumps({"ips": ips}),
               rdap_ip_json=json.dumps(rdap))
    source = tmp_path / "source.parquet"
    output = tmp_path / "features.parquet"
    pq.write_table(pa.Table.from_pylist([row]), source)
    assert cli.main(["features", str(source), "-o", str(output), *args]) == 0
    result, = pq.read_table(output).to_pylist()
    fields = ("v4_count", "v6_count", "shortest_v4_prefix_len", "longest_v4_prefix_len",
              "shortest_v6_prefix_len", "longest_v6_prefix_len")
    assert tuple(result["rdap_ip_" + f] for f in fields) == expected
    manifest = json.loads(output.with_suffix(".parquet.manifest.json").read_text())
    assert manifest["extractor"]["rdapIpVersion"] == mode


def test_fixed_mapped_versions_and_prefix_extrema():
    data = [{"rdap": {"ip_version": version, "network": ip_network(network), "entities": None}}
            for version, network in [(4, "0.0.0.0/0"), ("4", "192.0.2.0/24"),
                                     (6, "2001:db8::/48"), ("6", "2001:db8::/32"),
                                     ("unknown", "::/128"), (None, "::/128")]]
    assert get_rdap_ip_features(data, fixed=True)[:6] == (2, 2, 0, 24, 32, 48)


def test_unknown_version_contributes_to_admin_averages():
    data = [
        {"rdap": {"ip_version": "4", "network": None, "entities": None}},
        {"rdap": {"ip_version": "unknown", "network": None, "entities": {
            "administrative": [{"name": "Jane", "email": "a@b.co"}],
        }}},
    ]
    fixed = get_rdap_ip_features(data, fixed=True)
    assert fixed[:6] == (1, 0, 0, 0, 0, 0)
    assert fixed[6:] == get_rdap_ip_features(data)[6:]
    assert (fixed[6], fixed[8]) == (2, 3)
