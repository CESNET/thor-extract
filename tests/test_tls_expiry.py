import base64
import json
from datetime import UTC, datetime, timedelta

import pytest
import pyarrow as pa
import pyarrow.parquet as pq
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from extractor.compat import Bootstrap
from extractor.transformations._helpers import hash_md5
from thor_extract import cli, mapping


def _chain(intermediate_days=20, root_end=None):
    start = datetime(2020, 1, 1, 12, tzinfo=UTC)
    certs = []
    for index, (name, days) in enumerate([("root", 30), ("intermediate", intermediate_days), ("leaf", 10)]):
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, name),
                             x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert = (x509.CertificateBuilder().subject_name(subject)
                .issuer_name(issuer if index else subject).public_key(key.public_key())
                .serial_number(index + 1).not_valid_before(start)
                .not_valid_after(root_end if index == 0 and root_end else start + timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=index < 2, path_length=None), critical=True)
                .sign(signer if index else key, None))
        issuer, signer = subject, key
        certs.append({"derData": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()})
    return list(reversed(certs))


@pytest.fixture
def run(monkeypatch, tmp_path):
    # Only RDAP needs the public bootstrap.
    monkeypatch.setattr(Bootstrap, "bootstrap", lambda *args: None)
    monkeypatch.setattr(Bootstrap, "is_bootstrapped", lambda self: True)
    default_chain = _chain()

    def features(times, date="2030-01-01", collection=True, chain=None, no_tls=False):
        count = len(times) if times is not None else 1
        payload = json.dumps({"tlsData": {"cipher": "TLS_AES_128_GCM_SHA256", "protocol": "TLSv1.3",
                                          "certificates": default_chain if chain is None else chain}})
        cols = {key: [None] * count for key in mapping.REQUIRED_COLUMNS}
        cols.update(domain=[f"{i}.example" for i in range(count)], tls_json=[payload] * count,
                    dns_collectedAt=["2030-01-01T00:00:00Z"] * count)
        if no_tls:
            cols["tls_json"][-1] = None
        if times is not None:
            cols["tls_collectedAt"] = times
        source = tmp_path / "source.parquet"
        out = tmp_path / "features.parquet"
        pq.write_table(pa.table(cols), source)
        args = ["features", str(source), "-o", str(out), "--overwrite", "--batch-size", "2",
                "--transformations", "tls,drop", "--extraction-date", date]
        if collection:
            args.extend(["--tls-expiry", "collection"])
        assert cli.main(args) == 0
        manifest = json.loads(out.with_suffix(".parquet.manifest.json").read_text())
        assert manifest["rows"]["written"] == count
        assert manifest["rows"]["rowErrors"] == 0
        assert manifest["extractor"]["tlsExpiry"] == ("collection" if collection else "upstream")
        return pq.read_table(out), manifest["extractor"].get("tlsCollectionCoverage")

    return features


def test_exact_boundary_and_extraction_date(run):
    times = ["2020-01-11T11:59:59Z", "2020-01-11T13:00:00+01:00", "2020-01-11T12:00:00.000000001Z"]
    table, _ = run(times)
    assert table.equals(run(times, date="2019-01-01")[0])
    assert table["tls_expired_chain"].to_pylist() == [0, 0, 1]


def test_unusable_times_and_coverage(run, caplog):
    times = ["2020-01-11T12:00:00Z", "bad", None, "2020-01-11T12:00:00", None]
    table, coverage = run(times, no_tls=True)
    assert table["tls_expired_chain"].to_pylist() == [0, None, None, None, None]
    assert coverage == dict(columnPresent=True, chainRows=4, usableTimestampRows=1,
                            missingOrUnusableTimestampRows=3)
    assert "tls_collectedAt" not in caplog.text


@pytest.mark.parametrize("times, warning", [(None, "Input lacks"), ([None] * 3, "No output TLS chain")])
def test_missing_time_warns_once(run, caplog, times, warning):
    table, coverage = run(times)
    assert caplog.text.count(warning) == 1
    assert coverage["columnPresent"] == (times is not None)
    assert coverage["missingOrUnusableTimestampRows"] == table.num_rows
    assert table["tls_expired_chain"].null_count == table.num_rows
    assert table["tls_root_cert_validity_len"].to_pylist() == [30] * table.num_rows


@pytest.mark.parametrize("zone, expected", [("UTC", 1), (None, None)])
def test_native_parquet_timestamp(run, zone, expected):
    times = pa.array([datetime(2020, 1, 12, tzinfo=UTC if zone else None)], type=pa.timestamp("us", tz=zone))
    table, _ = run(times)
    assert table["tls_expired_chain"].to_pylist() == [expected]


def test_only_intermediate_expired(run):
    table, _ = run(["2020-01-07T00:00:00Z"], chain=_chain(intermediate_days=5))
    for name, expected in {"tls_expired_chain": 1, "tls_root_cert_validity_len": 30,
                           "tls_leaf_cert_validity_len": 10, "tls_common_name_count": 3,
                           "tls_total_extension_count": 2, "tls_leaf_authority_hash": hash_md5("intermediate"),
                           "tls_root_authority_hash": hash_md5("root")}.items():
        assert table[name].to_pylist() == [expected]


def test_far_future_certificate(run):
    chain = _chain(root_end=datetime(9999, 12, 31, tzinfo=UTC))
    table, _ = run(["2020-01-02T00:00:00Z"], chain=chain)
    assert table["tls_expired_chain"].to_pylist() == [0]
    assert table["tls_root_cert_validity_len"][0].as_py() > 2_000_000


def test_upstream_default_and_schema(run):
    times = ["2020-01-11T12:00:01Z"]
    upstream, coverage = run(times, collection=False)
    assert coverage is None
    fixed, _ = run(times)
    assert fixed.schema == upstream.schema
    assert "tls_collectedAt" not in fixed.column_names
    assert fixed.schema.field("tls_expired_chain") == pa.field("tls_expired_chain", pa.int64(), nullable=True)
    assert upstream["tls_expired_chain"].to_pylist() == [1]
    assert upstream["tls_leaf_cert_validity_len"].to_pylist() == [-1]
    rounded, _ = run(times, date="2020-01-12", collection=False)
    assert rounded["tls_expired_chain"].to_pylist() == [0]


@pytest.mark.parametrize("unreadable", [None, {}, {"derData": None}, {"derData": "broken DER"}])
def test_unreadable_leaf_preserves_root_and_coverage(run, unreadable):
    chain = _chain()
    chain[0] = unreadable
    times = ["2020-01-02T00:00:00Z", "2020-01-25T00:00:00Z", None]
    table, coverage = run(times, chain=chain)
    assert table["tls_expired_chain"].to_pylist() == [None, 1, None]
    assert table["tls_chain_len"].to_pylist() == [3] * 3
    assert table["tls_leaf_cert_validity_len"].to_pylist() == [-1] * 3
    assert table["tls_leaf_authority_hash"].to_pylist() == [hash_md5("")] * 3
    assert table["tls_root_cert_validity_len"].to_pylist() == [30] * 3
    assert table["tls_common_name_count"].to_pylist() == [2] * 3
    assert coverage["usableTimestampRows"] == 2


def test_unreadable_root_after_expired_leaf(run):
    chain = _chain()
    chain[-1] = {"dn": "unparsed root"}
    table, _ = run(["2020-01-12T00:00:00Z"], chain=chain)
    assert table["tls_expired_chain"].to_pylist() == [1]
    assert table["tls_root_cert_validity_len"].to_pylist() == [-1]
    assert table["tls_leaf_cert_validity_len"].to_pylist() == [10]
