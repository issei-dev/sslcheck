from __future__ import annotations

import ipaddress
import math
import socket
import ssl
import time
from datetime import datetime, timezone
from typing import Any

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import dsa, ec, ed25519, ed448, rsa
from cryptography.x509.oid import ExtensionOID, NameOID

from .security import Target


def _name_text(name: x509.Name) -> str:
    return ", ".join(f"{item.oid._name or item.oid.dotted_string}={item.value}" for rdn in name.rdns for item in rdn)


def _attribute(name: x509.Name, oid: x509.ObjectIdentifier) -> str | None:
    values = name.get_attributes_for_oid(oid)
    return values[0].value if values else None


def _names(cert: x509.Certificate) -> tuple[list[str], list[str]]:
    try:
        san = cert.extensions.get_extension_for_oid(ExtensionOID.SUBJECT_ALTERNATIVE_NAME).value
        return list(san.get_values_for_type(x509.DNSName)), [str(value) for value in san.get_values_for_type(x509.IPAddress)]
    except x509.ExtensionNotFound:
        common_name = _attribute(cert.subject, NameOID.COMMON_NAME)
        return ([common_name] if common_name else []), []


def _dns_match(pattern: str, hostname: str) -> bool:
    labels, host_labels = pattern.rstrip(".").lower().split("."), hostname.rstrip(".").lower().split(".")
    if "*" not in pattern:
        return labels == host_labels
    return len(labels) == len(host_labels) and labels[0] == "*" and labels[1:] == host_labels[1:]


def _hostname_match(host: str, dns_names: list[str], ip_names: list[str]) -> bool:
    try:
        target_ip = ipaddress.ip_address(host)
    except ValueError:
        return any(_dns_match(name, host) for name in dns_names)
    return any(target_ip == ipaddress.ip_address(value) for value in ip_names)


def _key(cert: x509.Certificate) -> tuple[str, str]:
    key = cert.public_key()
    if isinstance(key, rsa.RSAPublicKey): return "RSA", f"{key.key_size} bit"
    if isinstance(key, ec.EllipticCurvePublicKey): return "EC", f"{key.curve.name} / {key.key_size} bit"
    if isinstance(key, dsa.DSAPublicKey): return "DSA", f"{key.key_size} bit"
    if isinstance(key, ed25519.Ed25519PublicKey): return "Ed25519", "256 bit"
    if isinstance(key, ed448.Ed448PublicKey): return "Ed448", "456 bit"
    return type(key).__name__, "不明"


def _ca(cert: x509.Certificate) -> str:
    text = _name_text(cert.issuer).upper()
    mappings = ((("GLOBALSIGN",), "GlobalSign"), (("DIGICERT", "GEOTRUST", "THAWTE", "RAPIDSSL"), "DigiCert"), (("SECTIGO", "COMODO"), "Sectigo"), (("LET'S ENCRYPT", "ISRG"), "Let's Encrypt"), (("AMAZON", "AWS"), "Amazon Trust Services"), (("GOOGLE TRUST", "GTS CA"), "Google Trust Services"), (("ENTRUST",), "Entrust"), (("GODADDY", "STARFIELD"), "GoDaddy"), (("MICROSOFT",), "Microsoft"), (("SSL.COM",), "SSL.com"))
    for needles, label in mappings:
        if any(needle in text for needle in needles): return label
    return _attribute(cert.issuer, NameOID.ORGANIZATION_NAME) or "未判定"


def _error(exc: Exception) -> str:
    if isinstance(exc, socket.gaierror): return "DNSでホスト名を解決できません"
    if isinstance(exc, (TimeoutError, socket.timeout)): return "接続がタイムアウトしました"
    if isinstance(exc, ConnectionRefusedError): return "接続を拒否されました"
    if isinstance(exc, ssl.SSLError): return f"TLSハンドシェイクに失敗しました: {exc.reason or 'SSL error'}"
    if isinstance(exc, OSError): return f"接続できません: {exc.strerror or type(exc).__name__}"
    return str(exc) or type(exc).__name__


def check_target(target: Target, timeout: float) -> dict[str, Any]:
    started = time.perf_counter()
    base: dict[str, Any] = {"input_url": target.input_url, "host": target.host, "port": target.port, "connected": False, "status": "TLS接続失敗", "status_level": "error"}
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        last_error: Exception | None = None
        for address in target.addresses:
            try:
                with socket.create_connection((address, target.port), timeout=timeout) as tcp:
                    with context.wrap_socket(tcp, server_hostname=target.host) as tls:
                        der = tls.getpeercert(binary_form=True)
                        tls_version, cipher = tls.version(), tls.cipher()
                break
            except Exception as exc:
                last_error = exc
        else:
            raise last_error or ConnectionError("接続できません")

        chain_trusted = True
        try:
            verified_context = ssl.create_default_context()
            with socket.create_connection((address, target.port), timeout=timeout) as verify_tcp:
                with verified_context.wrap_socket(verify_tcp, server_hostname=target.host):
                    pass
        except (ssl.SSLError, OSError):
            chain_trusted = False

        cert = x509.load_der_x509_certificate(der)
        now, not_before, not_after = datetime.now(timezone.utc), cert.not_valid_before_utc, cert.not_valid_after_utc
        days = math.ceil((not_after - now).total_seconds() / 86400)
        dns_names, ip_names = _names(cert)
        hostname_match = _hostname_match(target.host, dns_names, ip_names)
        if now < not_before: status_text, level = "有効期間開始前", "error"
        elif now > not_after: status_text, level = "有効期限切れ", "error"
        elif not hostname_match: status_text, level = "ホスト名不一致", "error"
        elif not chain_trusted: status_text, level = "証明書チェーン警告", "warning"
        elif days <= 30: status_text, level = "期限注意（30日以内）", "warning"
        elif days <= 90: status_text, level = "期限注意（90日以内）", "warning"
        else: status_text, level = "正常", "ok"
        key_type, key_detail = _key(cert)
        base.update({"connected": True, "status": status_text, "status_level": level, "ca_estimate": _ca(cert), "issuer": _name_text(cert.issuer), "subject": _name_text(cert.subject), "san": dns_names + ip_names, "not_before": not_before.isoformat(), "not_after": not_after.isoformat(), "days_remaining": days, "hostname_match": hostname_match, "chain_trusted": chain_trusted, "serial_number": format(cert.serial_number, "X"), "signature_algorithm": cert.signature_algorithm_oid._name or cert.signature_algorithm_oid.dotted_string, "signature_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "該当なし", "public_key_algorithm": key_type, "key_detail": key_detail, "tls_version": tls_version, "cipher": cipher[0] if cipher else None})
    except Exception as exc:
        base["error"] = _error(exc)
    base["elapsed_ms"] = round((time.perf_counter() - started) * 1000)
    return base