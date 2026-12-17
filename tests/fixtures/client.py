"""A tiny HTTP client that honours HTTP_PROXY, for the end-to-end tests.
Usage: python client.py <url> [more urls...]   (CLIENT_EXIT sets the exit code)"""
import http.client
import os
import sys
import time
from urllib.parse import urlsplit


def get(url: str) -> None:
    proxy = urlsplit(os.environ["HTTP_PROXY"])
    method = os.environ.get("CLIENT_METHOD", "GET")
    body = os.environ.get("CLIENT_BODY")
    headers = {"host": urlsplit(url).netloc, "user-agent": os.environ.get("CLIENT_UA", "test-client/1")}
    if body:
        headers["content-type"] = "application/json"
    try:
        conn = http.client.HTTPConnection(proxy.hostname, proxy.port, timeout=10)
        conn.request(method, url, body=body.encode() if body else None, headers=headers)
        res = conn.getresponse()
        text = res.read().decode("utf-8", "replace").strip()[:300]
        print(f"{res.status} {text}", flush=True)
        conn.close()
    except OSError as err:
        print(f"ERR {type(err).__name__}", flush=True)


for url in sys.argv[1:]:
    get(url)
if os.environ.get("CLIENT_SLEEP"):
    time.sleep(int(os.environ["CLIENT_SLEEP"]) / 1000)
sys.exit(int(os.environ.get("CLIENT_EXIT", "0")))
