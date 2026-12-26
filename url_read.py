"""Operator allowlisted public URLs. Revalidate exact URL and IP at every redirect."""

import http.client
import ipaddress
import json
import socket
import ssl
import time
from urllib.parse import urljoin, urlsplit

from hostfiles import require
from vmcommon import clean


def fetch(config, key, url):
    policy = config / "urls.json"
    require(policy.is_file(), "url_not_authorized")
    allow = json.loads(policy.read_text()).get(key, [])
    deadline = time.monotonic() + 8
    for _ in range(4):
        require(
            isinstance(allow, list) and url in allow and len(url) < 2048,
            "url_not_authorized",
        )
        u = urlsplit(url)
        require(
            u.scheme in ("http", "https")
            and u.hostname
            and not u.username
            and not u.password
            and not u.fragment
            and not u.query,
            "url_policy",
        )
        port = 443 if u.scheme == "https" else 80
        require(u.port in (None, port), "port")
        addresses = socket.getaddrinfo(
            u.hostname, port, socket.AF_INET, socket.SOCK_STREAM
        )
        require(
            addresses
            and all(
                ipaddress.ip_address(x[4][0]).is_global
                and not ipaddress.ip_address(x[4][0]).is_multicast
                for x in addresses
            ),
            "network_denied",
        )
        raw = socket.create_connection(addresses[0][4], timeout=3)
        h = http.client.HTTPConnection(u.hostname, port, timeout=3)
        try:
            h.sock = (
                ssl.create_default_context().wrap_socket(
                    raw, server_hostname=u.hostname
                )
                if port == 443
                else raw
            )
            h.request(
                "GET",
                u.path or "/",
                headers={"Connection": "close", "Accept-Encoding": "identity"},
            )
            response = h.getresponse()
            if response.status in (301, 302, 303, 307, 308):
                url = urljoin(url, response.getheader("Location", ""))
                continue
            require(response.status == 200, "http_error")
            content = bytearray()
            while True:
                require(
                    time.monotonic() < deadline and len(content) <= 1048576, "url_limit"
                )
                chunk = response.read1(16384)
                if not chunk:
                    break
                content.extend(chunk)
            text = clean(content.decode("utf-8"))
            return {"content": text[:32768], "truncated": len(text) > 32768}
        finally:
            h.close()
            raw.close()
    return {"error": "redirect_limit"}
