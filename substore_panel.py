#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""节点工具箱：多个后端服务切换、条目检测和筛选回传。

只使用 Python 标准库。页面服务只监听本机回环地址，配置文件为
substore_panel.json。节点解析和 TCP/TLS 双轮测量逻辑参考 EntryCheck v2.4.1，
这里保留为单文件实现，便于直接放进 a-Shell mini。
"""
from __future__ import annotations

import argparse
import base64
import ctypes
import ipaddress
import json
import os
import re
import secrets
import socket
import ssl
import sys
import tempfile
import threading
import time
import uuid
from concurrent.futures import ThreadPoolExecutor, as_completed
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import parse_qs, quote, unquote, urlsplit
from urllib.request import Request, build_opener, HTTPRedirectHandler, ProxyHandler

VERSION = "1.0.0"
MAX_BYTES = 8 * 1024 * 1024
DEFAULT_TIMEOUT = 4.0
DEFAULT_JITTER = 150.0
DEFAULT_WORKERS = 20
CONFIG_PATH = Path(__file__).resolve().with_name("substore_panel.json")

PROXIES = {"http", "https", "socks5"}
UNMEASURED = {"hysteria", "hy2", "tuic", "anytls"}
ALIASES = {"socks": "socks5", "socks5h": "socks5", "hysteria2": "hy2"}
PROTOCOLS = {"vless", "vmess", "trojan", "ss"} | PROXIES | UNMEASURED
LOGIN_KEYS = {"username", "user", "password", "pass", "auth", "auth-str", "auth_str"}
TLS_KEYS = {"security", "tls", "sni", "servername", "server-name", "tls-host", "peer",
            "allowinsecure", "insecure", "skip-cert-verify", "allow_insecure", "alpn", "fp"}
NAME_KEYS = {"remarks", "remark", "name", "ps"}
NODE_QUERY_KEYS = {
    "type", "net", "network", "path", "host", "authority", "service", "servicename",
    "service-name", "flow", "encryption", "method", "plugin", "header", "headertype",
    "aid", "scy", "alterid", "mode", "obfs", "obfsparam", "pbk", "sid", "ech", "pqv",
    "udp", "tfo", "fp",
}


# --------------------------- 通用文件与网络 ---------------------------
def atomic_write(path: Path, text: str) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with tempfile.NamedTemporaryFile("w", encoding="utf-8", dir=path.parent,
                                         delete=False) as handle:
            temp = Path(handle.name)
            handle.write(text)
        os.replace(temp, path)
    finally:
        if temp:
            temp.unlink(missing_ok=True)


def load_config() -> dict:
    if not CONFIG_PATH.exists():
        data = {"backends": []}
        atomic_write(CONFIG_PATH, json.dumps(data, ensure_ascii=False, indent=2) + "\n")
        return data
    try:
        value = json.loads(CONFIG_PATH.read_text(encoding="utf-8"))
        return value if isinstance(value, dict) else {"backends": []}
    except (OSError, ValueError, RecursionError):
        return {"backends": []}


def clean_backend(value: str) -> str:
    if not isinstance(value, str):
        raise ValueError("后端地址必须是文字")
    value = value.strip().rstrip("/")
    parts = urlsplit(value)
    if parts.scheme not in {"http", "https"} or not parts.hostname:
        raise ValueError("后端地址需要以 http:// 或 https:// 开头")
    if parts.username or parts.password or parts.fragment:
        raise ValueError("后端地址不能包含登录信息或片段")
    if parts.query:
        raise ValueError("后端地址不能包含查询参数")
    return value


def backend_list(data) -> list[str]:
    values = data.get("backends", []) if isinstance(data, dict) else []
    if isinstance(values, str):
        values = values.splitlines()
    out = []
    for value in values if isinstance(values, list) else []:
        try:
            url = clean_backend(value)
        except ValueError:
            continue
        if url not in out:
            out.append(url)
    return out


def opener():
    # 不读取系统代理，保证本机假后端和面板的行为可重复。
    return build_opener(ProxyHandler({}), HTTPRedirectHandler())


def request_bytes(url: str, method: str = "GET", body: bytes | None = None,
                  headers: dict | None = None, timeout: float = 10.0) -> tuple[int, dict, bytes]:
    req = Request(url, data=body, method=method, headers=headers or {})
    with opener().open(req, timeout=timeout) as response:
        return response.status, dict(response.headers.items()), response.read(MAX_BYTES + 1)


def request_json(url: str, method: str = "GET", payload=None, timeout: float = 10.0):
    body = None
    headers = {"Accept": "application/json", "User-Agent": "NodeToolbox/" + VERSION}
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    status, response_headers, raw = request_bytes(url, method, body, headers, timeout)
    if len(raw) > MAX_BYTES:
        raise ValueError("后端响应超过 8 MiB")
    try:
        value = json.loads(raw.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("后端返回格式不是 JSON") from exc
    return status, response_headers, value


def download_url(backend: str, name: str, target: str = "Loon") -> str:
    return backend.rstrip("/") + "/download/" + quote(str(name), safe="") + "?target=" + quote(target)


def read_subscription(url: str, timeout: float) -> str:
    status, _headers, raw = request_bytes(url, timeout=timeout)
    if len(raw) > MAX_BYTES:
        raise ValueError("条目内容超过 8 MiB")
    if status >= 400:
        raise ValueError(f"HTTP {status}")
    return raw.decode("utf-8-sig")


# --------------------------- EntryCheck 解析逻辑 ---------------------------
def _normalize_scheme(line: str) -> str:
    return re.sub(r"^([a-zA-Z][a-zA-Z0-9+.-]*)\\://", r"\1://", line.strip(), count=1)


def _base64_text(value: str) -> str:
    data = "".join(value.split()).encode("ascii")
    return base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8-sig")


def _node_query(query: str) -> str:
    if "=" not in query and "%3d" in query.lower():
        query = unquote(query)
    return query.replace("&amp;", "&")


def is_subscription(line: str) -> bool:
    """判断一行是否像订阅地址，带节点参数的地址不会误入下载队列。"""
    if not isinstance(line, str):
        return False
    line = _normalize_scheme(line)
    if not line.lower().startswith(("http://", "https://")) or "#" in line:
        return False
    try:
        parts = urlsplit(line)
        port = parts.port
        query = _node_query(parts.query)
    except ValueError:
        return False
    if not parts.hostname or parts.username or parts.fragment or any(c.isspace() for c in line):
        return False
    if "@" in parts.path.rstrip("/").rpartition("/")[2]:
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    keys = {unquote(item.partition("=")[0]).strip().lower() for item in query.split("&") if item}
    if keys & (LOGIN_KEYS | TLS_KEYS | NAME_KEYS | NODE_QUERY_KEYS):
        return False
    return not (port is not None and not query and parts.path in ("", "/"))


def subscription_lines(text: str) -> list[str]:
    def split_lines(value: str) -> list[str]:
        return [s for line in value.lstrip("\ufeff").splitlines()
                if (s := line.strip()) and not s.startswith(("#", ";", "//"))]

    result = split_lines(text)
    if result and not any("://" in line for line in result):
        try:
            result = split_lines(_base64_text("".join(result)))
        except (ValueError, UnicodeError):
            pass
    return result


def _node_host(value: str) -> str:
    value = value.strip().removesuffix(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    try:
        return str(ipaddress.ip_address(value))
    except ValueError:
        pass
    value = value.encode("idna").decode("ascii").lower()
    if not value or len(value) > 253 or re.fullmatch(r"[0-9.]+", value) or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label)
        for label in value.split(".")
    ):
        raise ValueError("主机名无效")
    return value


def _proxy_login(userinfo: str, params: dict) -> tuple[str, str]:
    if not userinfo:
        if "username" in params or "user" in params:
            return params.get("username") or params.get("user", ""), params.get("password", params.get("pass", ""))
        userinfo = params.get("auth") or params.get("auth-str") or params.get("auth_str", "")
        if not userinfo:
            return "", ""
    if ":" in userinfo:
        left, right = userinfo.split(":", 1)
        return unquote(left), unquote(right)
    userinfo = unquote(userinfo)
    if ":" not in userinfo:
        try:
            decoded = _base64_text(userinfo)
        except (ValueError, UnicodeError):
            decoded = ""
        if ":" in decoded:
            userinfo = decoded
    return tuple(userinfo.partition(":"))[::2]  # type: ignore[return-value]


def _uri_fields(proto: str, body: str):
    authority, _, query = body.partition("?")
    query = _node_query(query)
    params = {}
    for part in query.split("&"):
        if part:
            key, _, value = part.partition("=")
            key = unquote(key)
            if proto in PROXIES | UNMEASURED:
                key = key.lower()
            params[key] = unquote(value)
    legacy = proto == "ss" and "@" not in authority
    if legacy:
        authority = _base64_text(unquote(authority.rstrip("/")))
    user, marker, address = authority.rpartition("@")
    if not marker:
        user, address = "", authority
    if proto == "ss" and ":" not in user:
        try:
            user = _base64_text(user)
        except (ValueError, UnicodeError):
            pass
    endpoint = urlsplit("//" + address)
    port = endpoint.port
    if port is None and not endpoint.netloc.endswith(":"):
        secure = (params.get("security") or params.get("tls", "")).lower() in {"tls", "true", "1"}
        port = {"http": 443 if secure else 80, "https": 443, "hy2": 443,
                "hysteria": 443, "anytls": 443}.get(proto)
    if not endpoint.hostname or not port or endpoint.path not in ("", "/"):
        raise ValueError("缺少地址或端口")
    return params, user, endpoint.hostname, port


def parse_node(raw: str) -> dict:
    raw = _normalize_scheme(raw)
    proto, sep, data = raw.partition("://")
    proto = ALIASES.get(proto.lower(), proto.lower())
    if not sep or proto not in PROTOCOLS:
        raise ValueError("未知条目格式")
    body, _, label = data.partition("#")
    name = unquote(label)
    vmess_json = proto == "vmess" and "@" not in body
    if vmess_json:
        params = json.loads(_base64_text(unquote(body)))
        if not isinstance(params, dict):
            raise ValueError("VMess 数据无效")
        user, host, port = params.get("id"), params.get("add"), params.get("port")
        name = name or str(params.get("ps") or "")
    else:
        params, user, host, port = _uri_fields(proto, body)
    if not isinstance(host, str) or not isinstance(user, str):
        raise ValueError("缺少地址信息")
    if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError("端口无效")
    host = _node_host(host)

    def option(*keys, default=""):
        for key in keys:
            if params.get(key) not in (None, ""):
                return str(params[key])
        return default

    username = password = method = uid = ""
    if proto in PROXIES:
        username, password = _proxy_login(user, params)
    elif proto in {"vmess", "vless"}:
        uid = user
        if proto == "vmess":
            method = option("scy" if vmess_json else "encryption", default="auto")
    elif proto == "ss":
        ident, _, password = user.partition(":")
        method = ident.lower()
    else:
        password = user
    if proto in {"ss", "trojan", "hy2", "tuic"} and not password:
        raise ValueError("缺少条目参数")
    if proto in {"vmess", "vless", "tuic"}:
        try:
            uid = str(uuid.UUID(uid))
        except (ValueError, AttributeError):
            raise ValueError("UUID 无效") from None
    aid = option("aid", default="0") if vmess_json else "0"
    if not re.fullmatch(r"[0-9]{1,5}", aid) or int(aid) > 65535:
        raise ValueError("VMess 参数无效")
    network = option("net" if vmess_json else "type", default="tcp").lower()
    security = option("tls", default="none") if vmess_json else option(
        "security", "tls", default="tls" if proto in {"trojan", "https", "anytls", "hy2", "hysteria"} else "none")
    security = {"1": "tls", "true": "tls", "0": "none", "false": "none"}.get(security.lower(), security.lower())
    if proto in {"https", "anytls", "hy2", "hysteria"}:
        security = "tls"
    if proto == "http" and security == "tls":
        proto = "https"
    if security not in {"none", "tls", "reality"}:
        raise ValueError("安全类型无效")
    sni = option("sni", "serverName", "servername", "peer", "server-name", "tls-host")
    if proto in PROXIES | UNMEASURED:
        name = name or option("remarks", "remark", "name", "ps")
    alpn = [item.strip() for item in option("alpn").split(",") if item.strip()]
    if sni:
        sni = _node_host(sni)
    return {
        "proto": proto, "proxy": proto in PROXIES, "host": host, "port": int(port),
        "name": name or host, "uuid": uid, "username": username, "password": password,
        "method": method, "aid": int(aid), "tls": security != "none", "sni": sni,
        "network": network or "tcp", "alpn": alpn, "security": security, "raw": raw,
        "params": params, "vmess_json": vmess_json,
    }


def node_key(node: dict) -> str:
    canonical = {key: value for key, value in node.items() if key not in {"raw", "name", "params", "vmess_json"}}
    canonical["params"] = node.get("params", {})
    return json.dumps(canonical, ensure_ascii=False, sort_keys=True, separators=(",", ":"))


def split_sources(text: str) -> tuple[list[str], list[str]]:
    links, raw = [], []
    for line in text.splitlines():
        line = _normalize_scheme(line.strip())
        if not line:
            continue
        if is_subscription(line):
            links.append(line)
        else:
            raw.append(line)
    return list(dict.fromkeys(links)), raw


def collect_nodes(texts: list[str]) -> tuple[list[dict], dict]:
    nodes, seen = [], set()
    stats = {"recognized": 0, "invalid": 0, "duplicated": 0}
    for text in texts:
        for line in subscription_lines(text):
            try:
                node = parse_node(line)
            except (ValueError, OverflowError, UnicodeError, json.JSONDecodeError):
                stats["invalid"] += 1
                continue
            stats["recognized"] += 1
            key = node_key(node)
            if key in seen:
                stats["duplicated"] += 1
                continue
            seen.add(key)
            nodes.append(node)
    return nodes, stats


# --------------------------- TCP/TLS 双轮测量 ---------------------------
def _failure(exc: BaseException, stage: str) -> str:
    if isinstance(exc, TimeoutError):
        return stage + " 超时"
    if isinstance(exc, ssl.SSLCertVerificationError):
        return "TLS 证书校验失败"
    if isinstance(exc, ssl.SSLError):
        return "TLS 握手失败"
    text = str(exc).strip()
    return stage + " 失败" if not text else stage + " 失败（" + text[:80] + "）"


def _connect_once(node: dict, address: str, timeout: float) -> float:
    family = socket.AF_INET6 if ":" in address else socket.AF_INET
    started = time.perf_counter()
    sock = socket.socket(family, socket.SOCK_STREAM)
    try:
        sock.settimeout(timeout)
        sock.connect((address, node["port"]))
        if node.get("tls"):
            left = timeout - (time.perf_counter() - started)
            if left <= 0:
                raise TimeoutError
            context = ssl.create_default_context()
            if node.get("alpn"):
                context.set_alpn_protocols(node["alpn"])
            wrapped = context.wrap_socket(sock, server_hostname=node.get("sni") or node["host"])
            wrapped.close()
        elapsed = (time.perf_counter() - started) * 1000
        if elapsed > timeout * 1000:
            raise TimeoutError
        return round(elapsed, 2)
    finally:
        try:
            sock.close()
        except OSError:
            pass


def measure_node(node: dict, timeout: float, jitter: float) -> dict:
    if node["proto"] in UNMEASURED or node.get("network") in {"quic", "udp", "kcp", "mkcp"}:
        return {"status": "skip", "reason": "该类型暂不做 TCP/TLS 测量", "name": node["name"], "raw": node["raw"]}
    try:
        infos = socket.getaddrinfo(node["host"], node["port"], type=socket.SOCK_STREAM)
        addresses = list(dict.fromkeys(info[4][0] for info in infos))
    except (OSError, ValueError) as exc:
        return {"status": "fail", "reason": _failure(exc, "DNS"), "name": node["name"], "raw": node["raw"]}
    if not addresses:
        return {"status": "fail", "reason": "DNS 无地址", "name": node["name"], "raw": node["raw"]}
    first = []
    errors = []
    for address in addresses:
        try:
            first.append((address, _connect_once(node, address, timeout)))
        except (OSError, ValueError, TimeoutError) as exc:
            errors.append(_failure(exc, "连接"))
    if not first:
        return {"status": "fail", "reason": errors[-1] if errors else "连接失败", "name": node["name"], "raw": node["raw"]}
    stable = []
    for address, first_ms in first:
        try:
            second_ms = _connect_once(node, address, timeout)
        except (OSError, ValueError, TimeoutError) as exc:
            errors.append(_failure(exc, "复测"))
            continue
        delta = round(abs(second_ms - first_ms), 2)
        if delta <= jitter:
            stable.append((round((first_ms + second_ms) / 2, 2), delta, address, first_ms, second_ms))
        else:
            errors.append("抖动超过阈值")
    if not stable:
        return {"status": "fail", "reason": errors[-1] if errors else "复测失败", "name": node["name"], "raw": node["raw"]}
    ms, delta, address, first_ms, second_ms = min(stable)
    return {"status": "ok", "reason": "", "name": node["name"], "raw": node["raw"],
            "ip": address, "ms": ms, "delta": delta, "samples": [first_ms, second_ms]}


def measure_nodes(nodes: list[dict], timeout: float, jitter: float, workers: int) -> list[dict]:
    if not nodes:
        return []
    results = [None] * len(nodes)
    with ThreadPoolExecutor(max_workers=max(1, min(int(workers), 60))) as pool:
        jobs = {pool.submit(measure_node, node, timeout, jitter): index for index, node in enumerate(nodes)}
        for future in as_completed(jobs):
            index = jobs[future]
            try:
                results[index] = future.result()
            except Exception as exc:  # 线程边界兜底，页面仍可显示其余条目。
                results[index] = {"status": "fail", "reason": "测量异常（" + str(exc)[:80] + "）",
                                  "name": nodes[index]["name"], "raw": nodes[index]["raw"]}
    return results  # type: ignore[return-value]


def check_text(text: str, timeout: float, jitter: float, workers: int) -> dict:
    links, raw = split_sources(text)
    texts = list(raw)
    warnings = []
    for link in links:
        try:
            texts.append(read_subscription(link, timeout=max(timeout, 10)))
        except (OSError, ValueError, HTTPError, URLError) as exc:
            warnings.append(link + " · " + str(exc)[:120])
    nodes, stats = collect_nodes(texts)
    results = measure_nodes(nodes, timeout, jitter, workers)
    ordered = sorted(results, key=lambda item: (item["status"] != "ok", item.get("ms", 10**9), item["name"]))
    return {"stats": stats, "warnings": warnings, "results": ordered,
            "usable": [item for item in ordered if item["status"] == "ok"]}


# --------------------------- 后端目录与筛选回传 ---------------------------
def _items(payload, keys: tuple[str, ...]) -> list:
    value = payload
    if isinstance(payload, dict):
        for key in keys:
            if key in payload:
                value = payload[key]
                break
        else:
            value = [payload] if any(k in payload for k in ("name", "url", "content", "nodes")) else []
    if isinstance(value, dict):
        value = value.get("items", value.get("data", []))
    return value if isinstance(value, list) else []


def normalize_item(item, index: int, kind: str) -> dict:
    if isinstance(item, str):
        return {"name": f"{kind}-{index}", "content": item, "kind": kind}
    if not isinstance(item, dict):
        return {"name": f"{kind}-{index}", "content": "", "kind": kind}
    content = item.get("content")
    if content is None:
        content = item.get("nodes", item.get("text", ""))
    if isinstance(content, list):
        content = "\n".join(str(value) for value in content)
    return {
        "name": str(item.get("name") or item.get("title") or item.get("id") or f"{kind}-{index}"),
        "content": content if isinstance(content, str) else "",
        "url": item.get("url") or item.get("download") or item.get("link"),
        "count": item.get("count", item.get("nodeCount", item.get("nodes_count"))),
        "kind": kind,
        "raw_item": item,
    }


def fetch_catalog(backend: str, timeout: float = 10.0) -> dict:
    backend = clean_backend(backend)
    warnings = []
    catalog = {"backend": backend, "subscriptions": [], "collections": [], "warnings": warnings}
    for kind, endpoint, keys in (("subscriptions", "/api/subs", ("subs", "subscriptions", "items", "data")),
                                 ("collections", "/api/collections", ("collections", "items", "data"))):
        try:
            _status, _headers, payload = request_json(backend + endpoint, timeout=timeout)
            catalog[kind] = [normalize_item(item, i + 1, kind[:-1])
                             for i, item in enumerate(_items(payload, keys))]
        except (OSError, ValueError, HTTPError, URLError) as exc:
            warnings.append(endpoint + " · " + str(exc)[:160])
    for group in (catalog["subscriptions"], catalog["collections"]):
        for item in group:
            if item.get("count") is None and item.get("content"):
                item["count"] = len(collect_nodes([item["content"]])[0])
    return catalog


def probe_backend(backend: str, timeout: float = 6.0) -> dict:
    backend = clean_backend(backend)
    started = time.perf_counter()
    try:
        status, _headers, _raw = request_bytes(backend, timeout=timeout)
        return {"backend": backend, "online": 200 <= status < 400, "status": status,
                "ms": round((time.perf_counter() - started) * 1000, 2)}
    except (OSError, ValueError, HTTPError, URLError) as exc:
        return {"backend": backend, "online": False, "status": 0,
                "ms": round((time.perf_counter() - started) * 1000, 2), "error": str(exc)[:160]}


def item_content(backend: str, item: dict, timeout: float) -> str:
    if item.get("content"):
        return item["content"]
    url = item.get("url") or download_url(backend, item["name"], "Loon")
    if not str(url).startswith(("http://", "https://")):
        url = backend.rstrip("/") + "/" + str(url).lstrip("/")
    return read_subscription(url, timeout=max(timeout, 10))


def upload_filtered(backend: str, source_name: str, content: str, kind: str, timeout: float) -> dict:
    """按后端约定的一次写入接口覆盖同名筛选条目，不碰原条目。"""
    output_name = source_name if source_name.endswith("-筛选版") else source_name + "-筛选版"
    payload = {"name": output_name, "content": content, "source_name": source_name,
               "kind": kind, "replace": True}
    status, _headers, response = request_json(backend.rstrip("/") + "/api/subs", "POST", payload, timeout)
    if status >= 400:
        raise ValueError(f"HTTP {status}")
    return {"source": source_name, "name": output_name, "count": len([x for x in content.splitlines() if x]),
            "response": response}


def run_pipeline(backend: str, timeout: float, jitter: float, workers: int) -> dict:
    catalog = fetch_catalog(backend, timeout=max(timeout, 10))
    results, uploads, warnings = [], [], list(catalog.get("warnings", []))
    for group_name in ("subscriptions", "collections"):
        for item in catalog[group_name]:
            try:
                content = item_content(backend, item, timeout)
                nodes, stats = collect_nodes([content])
                checked = measure_nodes(nodes, timeout, jitter, workers)
                usable = sorted((row for row in checked if row["status"] == "ok"),
                                key=lambda row: (row.get("ms", 10**9), row["name"]))
                filtered = "".join(row["raw"] + "\n" for row in usable)
                uploaded = upload_filtered(backend, item["name"], filtered, item["kind"], max(timeout, 10))
                uploads.append(uploaded)
                results.append({"name": item["name"], "kind": item["kind"], "total": len(nodes),
                                "usable": len(usable), "invalid": stats["invalid"],
                                "filtered_name": uploaded["name"]})
            except (OSError, ValueError, HTTPError, URLError) as exc:
                warnings.append(item["name"] + " · " + str(exc)[:160])
    return {"backend": backend, "results": results, "uploads": uploads, "warnings": warnings}


# --------------------------- 页面 ---------------------------
PAGE = r'''<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1,viewport-fit=cover">
<title>节点工具箱</title><style>
:root{color-scheme:dark;--bg:#101437;--panel:rgba(27,34,79,.76);--line:#3a4489;--main:#6454ff;--cyan:#53f6e1;--text:#f4f6ff;--muted:#aab3de;--ok:#53f6e1;--bad:#ff6d91;--warn:#ffc857}
*{box-sizing:border-box}body{margin:0;background:radial-gradient(circle at 85% -10%,#25246b 0,transparent 42%),var(--bg);color:var(--text);font-family:-apple-system,BlinkMacSystemFont,"PingFang SC","Noto Sans CJK SC",sans-serif;min-height:100vh}main{width:min(920px,100%);margin:auto;padding:18px 14px 46px}.top{display:flex;justify-content:space-between;align-items:center;gap:12px;margin:3px 0 18px}.brand{font-weight:800;letter-spacing:.08em;font-size:22px}.sub{font-size:12px;color:var(--muted);margin-top:3px}.card{background:linear-gradient(145deg,rgba(42,51,111,.82),rgba(19,25,62,.8));border:1px solid rgba(115,127,230,.34);box-shadow:0 12px 36px rgba(0,0,0,.25),inset 0 0 20px rgba(83,246,225,.025);border-radius:18px;padding:16px;margin:12px 0;backdrop-filter:blur(16px)}.card h2{font-size:16px;margin:0 0 12px}.card h3{font-size:14px;margin:0 0 7px}.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:10px}.backend{cursor:pointer;transition:transform .18s,border-color .18s}.backend:active{transform:scale(.985)}.backend:hover{border-color:var(--cyan)}.row{display:flex;align-items:center;justify-content:space-between;gap:10px}.muted{color:var(--muted);font-size:13px}.status{display:inline-flex;align-items:center;gap:6px;color:var(--muted);font-size:12px}.dot{width:9px;height:9px;border-radius:50%;background:#69729f;box-shadow:0 0 9px currentColor}.online{color:var(--ok)}.offline{color:var(--bad)}.actions{display:flex;flex-wrap:wrap;gap:8px;margin-top:12px}button{border:0;border-radius:12px;padding:11px 14px;background:#252e72;color:var(--text);font-size:14px;font-weight:700;min-height:42px}button.primary{background:linear-gradient(135deg,var(--main),#8276ff);box-shadow:0 5px 18px rgba(100,84,255,.35)}button.accent{background:linear-gradient(135deg,#1e9f9a,var(--cyan));color:#081525}button.ghost{background:transparent;border:1px solid var(--line)}button.danger{color:#ffd9e3;border:1px solid #7d3853;background:#3b203d}button:disabled{opacity:.45}textarea,input{width:100%;background:#0c102b;border:1px solid #3f4a91;border-radius:12px;color:var(--text);padding:12px;font:14px/1.5 ui-monospace,SFMono-Regular,Menlo,monospace}textarea{min-height:110px;resize:vertical}.backend-title{font-size:17px;font-weight:800}.pill{font:12px ui-monospace,SFMono-Regular,Menlo,monospace;border:1px solid #4955a0;border-radius:99px;padding:4px 8px;color:var(--cyan)}.subcard{border:1px solid rgba(110,124,221,.3);border-radius:14px;padding:12px;background:rgba(12,16,43,.42)}.subcard+.subcard{margin-top:9px}.metric{font:22px ui-monospace,SFMono-Regular,Menlo,monospace;font-weight:800}.table{overflow:auto;border:1px solid rgba(110,124,221,.3);border-radius:12px}.result{display:grid;grid-template-columns:minmax(110px,1fr) 70px 80px;gap:8px;padding:9px 11px;border-bottom:1px solid rgba(110,124,221,.2);align-items:center;font-size:13px}.result:last-child{border-bottom:0}.ok{color:var(--ok)}.fail{color:var(--bad)}.skip{color:var(--warn)}.empty{color:var(--muted);text-align:center;padding:18px}.hidden{display:none}.note{color:var(--muted);font-size:12px;line-height:1.6}.toast{position:fixed;left:50%;bottom:20px;transform:translateX(-50%);background:#202963;border:1px solid #6270cd;border-radius:99px;padding:10px 16px;display:none;z-index:8}.footer{text-align:center;color:#7f8ac3;font-size:11px;margin-top:20px}@media(max-width:560px){main{padding:14px 10px 36px}.top{align-items:flex-start}.brand{font-size:19px}.card{padding:14px;border-radius:16px}.grid{grid-template-columns:1fr}button{flex:1 1 auto}.result{grid-template-columns:minmax(100px,1fr) 60px 66px;font-size:12px}}
</style></head><body><main>
<div class="top"><div><div class="brand">节点工具箱</div><div class="sub">后端服务 · 条目筛选 · 入口检测</div></div><span class="pill">v1</span></div>
<section id="home"><div class="card"><div class="row"><h2>后端服务</h2><button class="ghost" onclick="showConfig()">编辑地址</button></div><div id="backends" class="grid"></div><div id="no-backend" class="empty hidden">还没有后端地址，请先编辑并保存。</div></div><div class="card"><h2>粘贴检测</h2><div class="note">可粘贴节点原文、整份编码内容或订阅链接。检测完成后按延迟排序，可导出可用条目。</div><textarea id="input" placeholder="每行一条节点或订阅链接"></textarea><div class="actions"><button class="primary" onclick="checkPaste()">开始测活</button><button class="ghost" onclick="clearPaste()">清空</button></div><div id="paste-result" class="hidden"></div></div><div id="config" class="card hidden"><h2>后端地址列表</h2><textarea id="config-text" placeholder="每行一个 http:// 或 https:// 地址"></textarea><div class="actions"><button class="primary" onclick="saveConfig()">保存</button><button class="ghost" onclick="hideConfig()">返回</button></div><div class="note">地址只保存在本机 substore_panel.json。</div></div></section>
<section id="detail" class="hidden"><div class="card"><div class="row"><div><div class="backend-title" id="detail-title"></div><div id="detail-status" class="status"></div></div><button class="ghost" onclick="goHome()">返回</button></div><div class="actions"><button class="primary" onclick="loadCatalog()">刷新条目</button><button class="accent" onclick="runPipeline()">筛选并回传</button></div><div id="pipeline-result" class="note"></div></div><div class="card"><h2>条目列表</h2><div id="catalog"></div></div></section>
<div class="footer">本页只连接本机面板和你填写的后端服务</div></main><div id="toast" class="toast"></div>
<script>
const API=location.pathname+'/api';let state={backends:[],current:''};
const $=id=>document.getElementById(id);function toast(t){$('toast').textContent=t;$('toast').style.display='block';setTimeout(()=>{$('toast').style.display='none'},2400)}
async function api(path,opts={}){const r=await fetch(API+path,{headers:{'Content-Type':'application/json'},...opts});const j=await r.json();if(!r.ok)throw Error(j.error||'请求失败');return j}
function showConfig(){$('config').classList.remove('hidden');$('config-text').value=state.backends.map(x=>x.backend||x.url||x).join('\n')}
function hideConfig(){$('config').classList.add('hidden')}
async function saveConfig(){try{const rows=$('config-text').value.split(/\n+/).map(x=>x.trim()).filter(Boolean);await api('/config',{method:'POST',body:JSON.stringify({backends:rows})});const j=await api('/config');state.backends=j.statuses||[];hideConfig();renderBackends();toast('已保存')}catch(e){toast(e.message)}}
function renderBackends(){const box=$('backends');box.innerHTML='';$('no-backend').classList.toggle('hidden',state.backends.length>0);for(const b of state.backends){const c=document.createElement('div');c.className='card backend';c.innerHTML=`<div class="row"><div class="backend-title">${esc(b.backend||b.url)}</div><span class="status ${b.online?'online':'offline'}"><i class="dot"></i>${b.online?'在线':'离线'}</span></div><div class="muted">${b.online?b.status+' · '+b.ms+' ms':(b.error||'未连接')}</div>`;c.onclick=()=>openBackend(b.backend||b.url);box.appendChild(c)}}
function esc(v){return String(v).replace(/[&<>"']/g,c=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[c]))}
async function openBackend(url){state.current=url;$('home').classList.add('hidden');$('detail').classList.remove('hidden');$('detail-title').textContent=url;$('detail-status').innerHTML='<i class="dot"></i>正在连接';await loadCatalog();}
function goHome(){$('detail').classList.add('hidden');$('home').classList.remove('hidden');}
async function loadCatalog(){const box=$('catalog');box.innerHTML='<div class="empty">正在读取条目…</div>';try{const j=await api('/catalog?url='+encodeURIComponent(state.current));$('detail-status').innerHTML='<i class="dot online"></i>目录已更新';renderCatalog(j)}catch(e){box.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}}
function renderCatalog(j){const groups=[['subscriptions','订阅'],['collections','组合']];$('catalog').innerHTML='';for(const [key,label] of groups){const title=document.createElement('h3');title.textContent=label;$('catalog').appendChild(title);const arr=j[key]||[];if(!arr.length){const e=document.createElement('div');e.className='empty';e.textContent='暂无条目';$('catalog').appendChild(e);continue}for(const x of arr){const c=document.createElement('div');c.className='subcard';const url=location.origin+ '/download-placeholder';const link=j.backend+'/download/'+encodeURIComponent(x.name)+'?target=Loon';c.innerHTML=`<div class="row"><strong>${esc(x.name)}</strong><span class="pill">${x.count==null?'—':x.count+' 条'}</span></div><div class="muted">${esc(x.kind)}</div><div class="actions"><button class="ghost" data-copy="${esc(link)}">复制下载链接</button><button class="ghost" data-probe="${esc(j.backend)}">测活后端</button></div>`;c.querySelector('[data-copy]').onclick=()=>navigator.clipboard?.writeText(link).then(()=>toast('已复制')).catch(()=>toast(link));c.querySelector('[data-probe]').onclick=()=>probe(j.backend);$('catalog').appendChild(c)}}}
async function probe(url){try{const j=await api('/probe?url='+encodeURIComponent(url));toast(j.online?'在线 · '+j.ms+' ms':'离线')}catch(e){toast(e.message)}}
async function runPipeline(){const box=$('pipeline-result');box.textContent='正在检测并回传，请保持页面打开…';try{const j=await api('/pipeline',{method:'POST',body:JSON.stringify({backend:state.current})});box.innerHTML=`完成 ${j.results.length} 条，回传 ${j.uploads.length} 条${j.warnings.length?' · '+esc(j.warnings.join('；')):''}`;await loadCatalog()}catch(e){box.textContent=e.message}}
async function checkPaste(){const text=$('input').value.trim();if(!text){toast('请先粘贴内容');return}const box=$('paste-result');box.classList.remove('hidden');box.innerHTML='<div class="empty">正在测量…</div>';try{const j=await api('/check',{method:'POST',body:JSON.stringify({text})});renderResults(box,j)}catch(e){box.innerHTML='<div class="empty">'+esc(e.message)+'</div>'}}
function renderResults(box,j){const s=j.stats||{};box.innerHTML=`<div class="row" style="margin:14px 0"><div><div class="metric">${j.usable.length}</div><div class="muted">可用</div></div><div><div class="metric">${s.recognized||0}</div><div class="muted">已识别</div></div><div><div class="metric">${s.invalid||0}</div><div class="muted">未识别</div></div></div>`;if(j.warnings?.length){const w=document.createElement('div');w.className='note';w.textContent=j.warnings.join('；');box.appendChild(w)}const actions=document.createElement('div');actions.className='actions';const out=j.usable.map(x=>x.raw).join('\n');actions.innerHTML='<button class="accent">复制可用列表</button><button class="ghost">导出文本</button>';actions.children[0].onclick=()=>navigator.clipboard?.writeText(out).then(()=>toast('已复制')).catch(()=>toast('剪贴板不可用'));actions.children[1].onclick=()=>downloadText(out);box.appendChild(actions);const table=document.createElement('div');table.className='table';for(const x of j.results){const row=document.createElement('div');row.className='result';row.innerHTML=`<span>${esc(x.name)}</span><span class="${x.status}">${x.status==='ok'?(x.ms+' ms'):x.status==='skip'?'跳过':'失败'}</span><span class="muted">${esc(x.reason||'')}</span>`;table.appendChild(row)}if(!j.results.length)table.innerHTML='<div class="empty">没有识别到可测条目</div>';box.appendChild(table)}
function downloadText(text){const a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/plain;charset=utf-8'}));a.download='usable-nodes.txt';a.click();setTimeout(()=>URL.revokeObjectURL(a.href),500)}
async function clearPaste(){$('input').value='';$('paste-result').classList.add('hidden')}
(async()=>{try{const j=await api('/config');state.backends=j.statuses||[];renderBackends()}catch(e){toast(e.message)}})();
</script></body></html>'''


# --------------------------- a-Shell 显示与本机服务 ---------------------------
class _MainUI:
    def __init__(self):
        import ctypes as c
        self.c = c
        P = self.P = c.c_void_p
        lib = c.CDLL(None)
        if c.sizeof(P) != 8:
            raise RuntimeError("只支持 64 位")
        def bind(name, *types):
            return c.CFUNCTYPE(P, *types)((name, lib))
        self.cls = bind("objc_getClass", c.c_char_p)
        self.sel = bind("sel_registerName", c.c_char_p)
        self.meta = bind("object_getClass", P)
        self.method = bind("class_getInstanceMethod", P, P)
        self.encoding = bind("method_getTypeEncoding", P)
        self.msg = c.cast(lib.objc_msgSend, P).value
        self.cache = {}
        self.web = self.box = self.hold = None
        self.attached = None
        self.browser_page = None
        self.restore_bar = self.restore_swipe = False
        self.pool = self.send(self.k("NSAutoreleasePool"), "new", P)
        self.calls = self.send(self.k("NSMutableArray"), "new", P)

    def k(self, name):
        ptr = self.cls(name.encode())
        if not ptr:
            raise RuntimeError(name)
        return ptr

    def send(self, obj, name, result, *args):
        if not obj:
            raise RuntimeError(name)
        types = (result, self.P, self.P, *map(type, args))
        if types not in self.cache:
            self.cache[types] = self.c.CFUNCTYPE(*types)(self.msg)
        return self.cache[types](obj, self.sel(name.encode()), *args)

    def string(self, value):
        return self.send(self.k("NSString"), "stringWithUTF8String:", self.P, self.c.c_char_p(value.encode()))

    def call(self, obj, name, *args, result="object", repeat=False):
        c, P = self.c, self.P
        if isinstance(obj, str):
            obj = self.k(obj)
        sel = self.sel(name.encode())
        method = self.method(self.meta(obj), sel) if obj else None
        if not method:
            raise RuntimeError(name)
        sig = self.send(self.k("NSMethodSignature"), "signatureWithObjCTypes:", P, P(self.encoding(method)))
        out = P if result == "object" else result
        if (self.send(sig, "numberOfArguments", c.c_size_t) != len(args)+2 or
                self.send(sig, "methodReturnLength", c.c_size_t) != (c.sizeof(out) if out else 0)):
            raise RuntimeError(name)
        # NSInvocation 从传入的地址复制参数。类型或长度不符时不交给 UIKit。
        def kind(index):
            if index < 0:
                return self.send(sig, "methodReturnType", c.c_char_p)[:1]
            return self.send(sig, "getArgumentTypeAtIndex:", c.c_char_p, c.c_ulong(index))[:1]
        codes = {P: (b"@", b"#", b":"), c.c_long: (b"q",), c.c_ulong: (b"Q",),
                 c.c_bool: (b"B", b"c"), c.c_double: (b"d",), None: (b"v",)}
        if kind(-1) not in codes[out]:
            raise RuntimeError(name)
        invocation = self.send(self.k("NSInvocation"), "invocationWithMethodSignature:", P, P(sig))
        send = self.send
        send(invocation, "setSelector:", None, P(sel))
        send(invocation, "setTarget:", None, P(obj))
        for i, arg in enumerate(args, 2):
            value = P(arg) if isinstance(arg, int) or arg is None else arg
            if kind(i) not in codes[type(value)]:
                raise RuntimeError(name)
            send(invocation, "setArgument:atIndex:", None, P(c.addressof(value)), c.c_long(i))
        # 让临时返回对象跨过主线程的自动释放池，最后仍在主线程放掉 UIKit 引用。
        send(invocation, "retainArguments", None)
        send(self.calls, "addObject:", None, P(invocation))
        def invoke():
            send(invocation, "performSelectorOnMainThread:withObject:waitUntilDone:", None,
                 P(self.sel(b"invoke")), P(), c.c_bool(True))
            if out:
                value = out()
                send(invocation, "getReturnValue:", None, P(c.addressof(value)))
                return value.value

        return invoke if repeat else invoke()

    def do(self, obj, name, *args):
        self.call(obj, name, *args, result=None)

    def drain(self):
        if self.pool:
            self.send(self.pool, "drain", None)
            self.pool = None
            self.send(self.calls, "performSelectorOnMainThread:withObject:waitUntilDone:", None,
                      self.P(self.sel(b"release")), self.P(), self.c.c_bool(True))

    def window(self):
        get, c = self.call, self.c
        if not get("NSThread", "isMainThread", result=c.c_bool):
            raise RuntimeError("主线程不可用")
        app = get("UIApplication", "sharedApplication")
        window = get(app, "keyWindow")
        if not window or not get(window, "rootViewController") or not get(window, "isKeyWindow", result=c.c_bool):
            raise RuntimeError("没有前台窗口")
        scene = get(window, "windowScene")
        if not scene or get(scene, "activationState", result=c.c_long) != 0:
            raise RuntimeError("窗口未激活")
        return window

    def show(self, url):
        c, get, do = self.c, self.call, self.do
        window = self.window()
        get(window, "endEditing:", c.c_bool(True), result=c.c_bool)
        self.web = get("WKWebView", "new")
        web = self.web
        do(web, "setAllowsBackForwardNavigationGestures:", c.c_bool(False))
        do(web, "setTranslatesAutoresizingMaskIntoConstraints:", c.c_bool(False))
        do(get(web, "scrollView"), "setContentInsetAdjustmentBehavior:", c.c_long(2))
        self.box = get("UIView", "new")
        box = self.box
        do(box, "setTranslatesAutoresizingMaskIntoConstraints:", c.c_bool(False))
        do(box, "setBackgroundColor:", get("UIColor", "whiteColor"))
        # 只约束自己创建的父视图。键盘出现、收起和转屏均由 UIKit 重算。
        guide = get(box, "keyboardLayoutGuide")
        if not guide:
            raise RuntimeError("键盘布局不可用")
        if self.method(self.meta(guide), self.sel(b"setUsesBottomSafeArea:")):
            do(guide, "setUsesBottomSafeArea:", c.c_bool(False))
        do(box, "addSubview:", web)
        # 网页断线或 WebKit 无响应时，双指长按仍可退出。单指横滑继续留给页面。
        self.hold = get("UILongPressGestureRecognizer", "new")
        do(self.hold, "setNumberOfTouchesRequired:", c.c_ulong(2))
        do(self.hold, "setMinimumPressDuration:", c.c_double(1.5))
        do(self.hold, "addTarget:action:", box, self.P(self.sel(b"removeFromSuperview")))
        if not self.hold:
            raise RuntimeError("退出手势不可用")
        do(box, "addGestureRecognizer:", self.hold)

        def pin(view, parent, keyboard=None):
            for name in ("topAnchor", "bottomAnchor", "leadingAnchor", "trailingAnchor"):
                anchor = get(keyboard, "topAnchor") if keyboard and name == "bottomAnchor" else get(parent, name)
                constraint = get(get(view, name), "constraintEqualToAnchor:", anchor)
                do(constraint, "setActive:", c.c_bool(True))
        pin(web, box, guide)
        # 片段只标识自建视图，不发送给本机 HTTP 服务。回退浏览器仍打开原网址。
        address = get("NSURL", "URLWithString:", self.string(url + "#fullscreen"))
        if not address:
            raise RuntimeError("网址")
        request = get("NSURLRequest", "requestWithURL:", address)
        if not request:
            raise RuntimeError("网址")
        do(window, "addSubview:", box)
        pin(box, window)
        do(window, "layoutIfNeeded")
        if get(web, "window") != window or not get(web, "loadRequest:", request):
            raise RuntimeError("未加载")

        # 复用同一条主线程查询，不在服务循环中不断累积临时对象。
        self.attached = get(box, "superview", repeat=True)

    def _matches_url(self, view, address):
        current = self.call(view, "URL")
        return bool(current and self.call(current, "isEqual:", address, result=self.c.c_bool))

    def _browser_owner(self, view, window, address):
        """核对完整网址、可见性和导航栈归属。旧页面在切换时可能仍挂在窗口上。"""
        get, c = self.call, self.c
        if get(view, "window") != window or get(get(window, "rootViewController"), "presentedViewController"):
            return None
        node = view
        for _ in range(64):
            if not node or get(node, "isHidden", result=c.c_bool) or get(node, "alpha", result=c.c_double) <= .01:
                return None
            if node == window:
                break
            node = get(node, "superview")
        else:
            return None
        nav_class = self.k("UINavigationController")
        node = view
        for _ in range(64):
            node = get(node, "nextResponder")
            if not node:
                break
            if get(node, "isKindOfClass:", nav_class, result=c.c_bool):
                top = get(node, "topViewController")
                if not top or top != get(node, "visibleViewController") or get(top, "presentedViewController"):
                    return None
                content = get(top, "viewIfLoaded")
                if not content or not get(view, "isDescendantOfView:", content, result=c.c_bool):
                    return None
                # 遍历视图期间页面也可能发生跳转，最后再核对一次网址。
                if self._matches_url(view, address):
                    return node, top
                break
        return None

    def _same_browser_page(self):
        window, view, address, nav, top = self.browser_page
        return self.window() == window and self._browser_owner(view, window, address) == (nav, top)

    def hide_browser_bar(self, url):
        """只隐藏当前 EntryCheck 页面的导航栏。"""
        get, do, c = self.call, self.do, self.c
        address = get("NSURL", "URLWithString:", self.string(url))
        web_class = self.k("WKWebView")
        window = self.window()
        stack = [window]
        # SwiftUI 的视图层次会随系统版本变化，不依赖私有类名或固定下标。
        for _ in range(384):
            if not stack:
                break
            view = stack.pop()
            if get(view, "isKindOfClass:", web_class, result=c.c_bool):
                if not self._matches_url(view, address):
                    continue
                owner = self._browser_owner(view, window, address)
                if not owner:
                    continue
                nav, top = owner
                hidden = get(nav, "isNavigationBarHidden", result=c.c_bool)
                swipe = get(view, "allowsBackForwardNavigationGestures", result=c.c_bool)
                self.browser_page = window, view, address, nav, top
                if swipe:
                    if not self._same_browser_page():
                        return False
                    self.restore_swipe = True
                    do(view, "setAllowsBackForwardNavigationGestures:", c.c_bool(False))
                if not hidden:
                    if not self._same_browser_page():
                        return False
                    self.restore_bar = True
                    do(nav, "setNavigationBarHidden:animated:", c.c_bool(True), c.c_bool(False))
                return get(nav, "isNavigationBarHidden", result=c.c_bool)
            children = get(view, "subviews")
            count = get(children, "count", result=c.c_ulong)
            for i in range(min(count, 128)):
                child = get(children, "objectAtIndex:", c.c_ulong(i))
                if child:
                    stack.append(child)
        return False

    def close(self):
        # 某一步中途失败也要撤下已装入的视图。清理出错不能阻断服务关闭或回退。
        if not self.pool:
            return
        def attempt(fn, *args):
            try:
                fn(*args)
            except Exception:
                pass
        if self.box:
            attempt(self.do, self.box, "removeFromSuperview")
        if self.web:
            attempt(self.do, self.web, "stopLoading")
        # a-Shell 的 hideWebView 通知会广播给所有窗口。这里只还原自己改过的设置。
        if self.browser_page:
            _, view, _, nav, _ = self.browser_page
            def restore(obj, name, *args):
                if self._same_browser_page():
                    self.do(obj, name, *args)
            if self.restore_bar:
                attempt(restore, nav, "setNavigationBarHidden:animated:", self.c.c_bool(False), self.c.c_bool(False))
            if self.restore_swipe:
                attempt(restore, view, "setAllowsBackForwardNavigationGestures:", self.c.c_bool(True))
            self.browser_page = None
        for obj in (self.hold, self.web, self.box):
            if obj:
                attempt(self.send, obj, "performSelectorOnMainThread:withObject:waitUntilDone:", None,
                        self.P(self.sel(b"release")), self.P(), self.c.c_bool(True))
        self.attached = None
        self.drain()


def _release_ui(ui):
    if ui is not None:
        try:
            ui.close()
        except Exception:
            print("全屏视图清理未完成，请回到 a-Shell 终端。", flush=True)


def _open_internalbrowser(url: str) -> bool:
    try:
        import subprocess
        return subprocess.run(["internalbrowser", url], stdout=subprocess.DEVNULL,
                              stderr=subprocess.DEVNULL).returncode == 0
    except (OSError, ImportError, AttributeError):
        return False


def _open_fullscreen_wkwebview(url: str):
    """用 ctypes 调 Objective-C runtime 创建覆盖窗口的 WKWebView。失败由调用方回退。"""
    if not (sys.platform == "ios" or os.environ.get("TERM_PROGRAM") == "a-Shell" or os.environ.get("ASHELL")):
        return None
    ui = None
    try:
        ui = _MainUI()
        ui.show(url)
        return ui
    except (OSError, AttributeError, TypeError, ValueError, RuntimeError):
        _release_ui(ui)
        return None


class PanelServer:
    def __init__(self, timeout: float, jitter: float, workers: int):
        self.timeout, self.jitter, self.workers = timeout, jitter, workers
        self.path = "/panel/" + secrets.token_urlsafe(18)
        self.closed = threading.Event()

    def serve(self, ashell: bool, no_open: bool) -> None:
        panel = self
        class Server(ThreadingHTTPServer):
            allow_reuse_address = True

        class Handler(BaseHTTPRequestHandler):
            def log_message(self, *_args):
                return

            def send_json(self, data, status=200):
                raw = json.dumps(data, ensure_ascii=False, allow_nan=False).encode("utf-8")
                self.send_response(status)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Cache-Control", "no-store")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)

            def allowed(self):
                return self.path == panel.path or self.path.startswith(panel.path + "/api/")

            def read_json(self):
                length = int(self.headers.get("Content-Length", "0"))
                if length <= 0 or length > 2 * MAX_BYTES:
                    raise ValueError("请求过大")
                value = json.loads(self.rfile.read(length).decode("utf-8"))
                return value if isinstance(value, dict) else {}

            def do_GET(self):
                if self.path == panel.path:
                    raw = PAGE.encode("utf-8")
                    self.send_response(200)
                    self.send_header("Content-Type", "text/html; charset=utf-8")
                    self.send_header("Content-Length", str(len(raw)))
                    self.send_header("Cache-Control", "no-store")
                    self.end_headers()
                    self.wfile.write(raw)
                    return
                if not self.allowed():
                    self.send_json({"error": "页面地址无效"}, 404)
                    return
                parts = urlsplit(self.path)
                query = parse_qs(parts.query)
                try:
                    if parts.path == panel.path + "/api/config":
                        backends = backend_list(load_config())
                        statuses = []
                        for backend in backends:
                            statuses.append(probe_backend(backend))
                        self.send_json({"backends": backends, "statuses": statuses})
                    elif parts.path == panel.path + "/api/catalog":
                        self.send_json(fetch_catalog(query.get("url", [""])[0]))
                    elif parts.path == panel.path + "/api/probe":
                        self.send_json(probe_backend(query.get("url", [""])[0]))
                    else:
                        self.send_json({"error": "接口不存在"}, 404)
                except (OSError, ValueError, HTTPError, URLError) as exc:
                    self.send_json({"error": str(exc)[:240]}, 400)

            def do_POST(self):
                if not self.allowed():
                    self.send_json({"error": "页面地址无效"}, 404)
                    return
                try:
                    data = self.read_json()
                    endpoint = urlsplit(self.path).path
                    if endpoint == panel.path + "/api/config":
                        values = data.get("backends", [])
                        cleaned = []
                        for value in values if isinstance(values, list) else []:
                            cleaned.append(clean_backend(value))
                        cleaned = list(dict.fromkeys(cleaned))
                        atomic_write(CONFIG_PATH, json.dumps({"backends": cleaned}, ensure_ascii=False, indent=2) + "\n")
                        self.send_json({"backends": cleaned})
                    elif endpoint == panel.path + "/api/check":
                        text = data.get("text", "")
                        if not isinstance(text, str) or len(text.encode("utf-8")) > MAX_BYTES:
                            raise ValueError("输入超过 8 MiB")
                        self.send_json(check_text(text, panel.timeout, panel.jitter, panel.workers))
                    elif endpoint == panel.path + "/api/pipeline":
                        self.send_json(run_pipeline(clean_backend(data.get("backend", "")), panel.timeout,
                                                    panel.jitter, panel.workers))
                    else:
                        self.send_json({"error": "接口不存在"}, 404)
                except (OSError, ValueError, HTTPError, URLError) as exc:
                    self.send_json({"error": str(exc)[:240]}, 400)

        with Server(("127.0.0.1", 0), Handler) as http:
            http.daemon_threads = True
            url = f"http://127.0.0.1:{http.server_port}{self.path}"
            thread = threading.Thread(target=http.serve_forever, daemon=True)
            thread.start()
            print(f"面板地址：{url}", flush=True)
            ui = None
            if not no_open:
                opened = False
                if ashell:
                    ui = _open_fullscreen_wkwebview(url)
                    opened = ui is not None
                    if not opened:
                        opened = _open_internalbrowser(url)
                else:
                    try:
                        import webbrowser
                        opened = bool(webbrowser.open(url))
                    except (OSError, ImportError):
                        opened = False
                if not opened:
                    print("请手动打开上面的面板地址。", flush=True)
            try:
                while not self.closed.wait(.5):
                    pass
            except KeyboardInterrupt:
                pass
            finally:
                _release_ui(ui)
                http.shutdown()
                thread.join(timeout=2)


# --------------------------- 自测与命令行 ---------------------------
def self_test() -> int:
    """启动本地假后端，验证目录解析、地址生成和状态检测，不读配置。"""
    sample_node = "".join(("http://", "placeholder-account", "@", "example.com", ":80#sample"))
    sample_json = json.dumps({"subs": [{"name": "示例条目", "content": sample_node}]}, ensure_ascii=False).encode("utf-8")
    class Fake(BaseHTTPRequestHandler):
        def log_message(self, *_args):
            return
        def do_GET(self):
            if self.path == "/api/subs":
                body = sample_json
                self.send_response(200)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers(); self.wfile.write(body); return
            if self.path == "/api/collections":
                body = b'{"collections":[]}'
                self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body); return
            body = b"ok"; self.send_response(200); self.send_header("Content-Length", str(len(body))); self.end_headers(); self.wfile.write(body)
    server = ThreadingHTTPServer(("127.0.0.1", 0), Fake)
    thread = threading.Thread(target=server.serve_forever, daemon=True); thread.start()
    backend = f"http://127.0.0.1:{server.server_port}"
    passed = 0
    try:
        catalog = fetch_catalog(backend, 3)
        if len(catalog["subscriptions"]) == 1 and catalog["subscriptions"][0]["name"] == "示例条目": passed += 1
        nodes, stats = collect_nodes([sample_node])
        if len(nodes) == 1 and stats["recognized"] == 1 and nodes[0]["host"] == "example.com": passed += 1
        if download_url(backend, "示例条目").startswith(backend + "/download/"): passed += 1
        probe = probe_backend(backend, 3)
        if probe["online"] and probe["status"] == 200: passed += 1
        if is_subscription("https://example.com/feed") and not is_subscription(sample_node): passed += 1
    finally:
        server.shutdown(); thread.join(timeout=2); server.server_close()
    print(f"自测通过 {passed}/5 项")
    return 0 if passed == 5 else 1


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(description="节点工具箱本机面板")
    parser.add_argument("--panel", action="store_true", help="打开本机面板")
    parser.add_argument("--ashell", action="store_true", help="在 a-Shell 中优先尝试全屏 WKWebView")
    parser.add_argument("--no-open", action="store_true", help="只启动服务，不自动打开页面")
    parser.add_argument("--self-test", action="store_true", help="启动假后端并运行离线自测")
    parser.add_argument("--timeout", type=float, default=DEFAULT_TIMEOUT, help="每轮 TCP/TLS 超时秒数")
    parser.add_argument("--jitter", type=float, default=DEFAULT_JITTER, help="允许的两轮延迟差，毫秒")
    parser.add_argument("--workers", type=int, default=DEFAULT_WORKERS, help="并发测量数")
    args = parser.parse_args(argv)
    if args.self_test:
        return self_test()
    if args.timeout <= 0 or args.timeout > 60 or args.jitter < 0 or args.jitter > 60000 or not 1 <= args.workers <= 60:
        parser.error("测量参数超出范围")
    if not args.panel:
        parser.print_help(); return 0
    load_config()  # 首次运行生成模板
    PanelServer(args.timeout, args.jitter, args.workers).serve(args.ashell, args.no_open)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
