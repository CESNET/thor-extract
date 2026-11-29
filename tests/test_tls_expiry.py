import base64
import json
from datetime import UTC, datetime, timedelta

import pyarrow as pa
import pyarrow.parquet as pq
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from cryptography.x509.oid import NameOID
from extractor.compat import Bootstrap
from extractor.transformations._helpers import hash_md5
from thor_extract import cli, mapping


def _chain():
    start = datetime(2020, 1, 1, 12, tzinfo=UTC)
    certs = []
    for index, (name, days) in enumerate([("root", 30), ("intermediate", 20), ("leaf", 10)]):
        key = Ed25519PrivateKey.generate()
        subject = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, name),
                             x509.NameAttribute(NameOID.COMMON_NAME, name)])
        cert = (x509.CertificateBuilder().subject_name(subject)
                .issuer_name(issuer if index else subject).public_key(key.public_key())
                .serial_number(index + 1).not_valid_before(start)
                .not_valid_after(start + timedelta(days=days))
                .add_extension(x509.BasicConstraints(ca=index < 2, path_length=None), critical=True)
                .sign(signer if index else key, None))
        issuer, signer = subject, key
        certs.append({"derData": base64.b64encode(cert.public_bytes(serialization.Encoding.DER)).decode()})
    return list(reversed(certs))


def test_cli_tls_expiry(monkeypatch, tmp_path):
    # Only RDAP needs bootstrap data. Keep this TLS test entirely offline.
    monkeypatch.setattr(Bootstrap, "bootstrap", lambda *args: None)
    monkeypatch.setattr(Bootstrap, "is_bootstrapped", lambda self: True)
    times = ["2020-01-11T11:59:59Z", "2020-01-11T13:00:00+01:00",
             "2020-01-11T12:00:00.000000001Z", None, "bad", "2020-01-11T12:00:00"]
    payload = json.dumps({"tlsData": {"cipher": "TLS_AES_128_GCM_SHA256",
                                      "protocol": "TLSv1.3", "certificates": _chain()}})
    cols = {key: [None] * len(times) for key in mapping.REQUIRED_COLUMNS}
    cols.update(domain=[f"{i}.example" for i in range(len(times))], tls_json=[payload] * len(times),
                dns_collectedAt=["2030-01-01T00:00:00Z"] * len(times))
    source = tmp_path / "source.parquet"
    pq.write_table(pa.table(dict(cols, tls_collectedAt=times)), source)

    def run(label, date, *options):
        out = tmp_path / f"{label}.parquet"
        assert cli.main(["features", str(source), "-o", str(out), "--transformations", "tls,drop",
                         "--extraction-date", date, *options]) == 0
        manifest = json.loads(out.with_suffix(".parquet.manifest.json").read_text())
        assert manifest["extractor"]["tlsExpiry"] == ("collection" if options else "upstream")
        assert manifest["rows"]["written"] == len(times)
        assert manifest["rows"]["rowErrors"] == 0
        return pq.read_table(out)

    fixed = ("--tls-expiry", "collection")
    table = run("fixed", "2019-01-01", *fixed)
    assert table.equals(run("fixed-again", "2030-01-01", *fixed))
    assert "tls_collectedAt" not in table.column_names
    field = table.schema.field("tls_expired_chain")
    assert field.nullable and field.type == pa.int64()
    assert table[field.name].to_pylist() == [0, 0, 1, None, None, None]
    for column, value in {"tls_root_cert_validity_len": 30, "tls_leaf_cert_validity_len": 10,
                          "tls_common_name_count": 3, "tls_total_extension_count": 2,
                          "tls_leaf_authority_hash": hash_md5("intermediate"),
                          "tls_root_authority_hash": hash_md5("root")}.items():
        assert table[column].to_pylist() == [value] * len(times)

    upstream = run("default", "2030-01-01")
    assert upstream.schema == table.schema
    assert upstream[field.name].to_pylist() == [1] * len(times)
    assert upstream["tls_leaf_cert_validity_len"].to_pylist() == [-1] * len(times)
    assert run("rounded", "2020-01-12")[field.name].to_pylist() == [0] * len(times)

    source = tmp_path / "without-time.parquet"
    pq.write_table(pa.table(cols), source)
    absent = run("missing", "2030-01-01", *fixed)
    assert absent[field.name].null_count == len(times)
    assert absent["tls_root_cert_validity_len"].equals(table["tls_root_cert_validity_len"])
