#!/usr/bin/env python3
"""EntryCheck · a-Shell 本机检测面板与独立静态报告。"""
from __future__ import annotations

import argparse
import base64
import errno
import hashlib
import ipaddress
import json
import os
import queue
import re
import secrets
import shlex
import socket
import ssl
import sys
import tempfile
import threading
import time
import uuid
from collections import Counter
from datetime import datetime
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import quote, unquote, urlencode, urlsplit
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

VERSION = "2.5.1"
DEFAULT_PROBE_URL = "http://cp.cloudflare.com/generate_204"
BATCH = 100
MAX_BYTES = 8 * 1024 * 1024
DEFAULT_BASE = "www.apple.com:443"
QUIC = "UDP/QUIC 未测"
PROXIES = {"socks5", "http", "https"}
UNMEASURED = {"hysteria", "hy2", "anytls"}
ALIASES = {"socks": "socks5", "socks5h": "socks5", "hysteria2": "hy2"}
PROTOCOLS = {"vless", "vmess", "trojan", "ss", "tuic"} | PROXIES | UNMEASURED
LOGIN_KEYS = {"username", "user", "password", "pass", "auth", "auth-str", "auth_str"}
TLS_KEYS = {"security", "tls", "sni", "servername", "server-name", "tls-host", "peer",
            "allowinsecure", "insecure", "skip-cert-verify", "allow_insecure", "alpn", "fp"}
NAME_KEYS = {"remarks", "remark", "name", "ps"}
NODE_QUERY_KEYS = {
    "type", "net", "network", "path", "host", "authority", "service", "servicename",
    "service-name", "flow", "encryption", "method", "plugin", "header", "headertype",
    "aid", "scy", "alterid", "mode", "obfs", "obfsparam", "pbk", "sid", "ech", "pqv", "udp", "tfo",
}


def _normalize_scheme(line):
    # 有些剪贴板会把协议后的冒号转义。仅还原这一处，保留密码和路径中的反斜线。
    return re.sub(r"^([a-zA-Z][a-zA-Z0-9+.-]*)\\://", r"\1://", line.strip(), count=1)


def _node_query(query):
    # 网页复制可能带有 HTML 分隔符，或把整段参数编码了一层。
    # 普通参数值中的 %26、%3D 要等切分完毕再解码，避免拆散账号。
    if "=" not in query and "%3d" in query.lower():
        query = unquote(query, errors="strict")
    if "@" in query.partition("=")[0]:
        raise ValueError("账号分隔符位置有误")
    return query.replace("&amp;", "&")


def is_subscription(line):
    """只允许无节点特征的 HTTPS 地址进入订阅队列。坏节点也不能回退成下载请求。"""
    if not isinstance(line, str):
        return False
    line = _normalize_scheme(line)
    if not line.lower().startswith("https://") or "#" in line:
        return False
    try:
        parts = urlsplit(line)
        port = parts.port
        query = _node_query(parts.query)
    except ValueError:
        return False
    if not parts.hostname or "@" in unquote(parts.netloc) or parts.netloc.endswith(":"):
        return False
    # 标准 Base64 身份段可能含 /，urlsplit 会把后面的 @ 和主机误放进路径。
    if "@" in parts.path.rstrip("/").rpartition("/")[2]:
        return False
    if port is not None and not 1 <= port <= 65535:
        return False
    if any(c.isspace() for c in line):
        return False
    keys = {unquote(item.partition("=")[0]).strip().lower() for item in query.split("&") if item}
    if keys & (LOGIN_KEYS | TLS_KEYS | NAME_KEYS | NODE_QUERY_KEYS):
        return False
    # 无路径、无查询且显式指定端口的地址按匿名代理处理。
    return not (port is not None and not query and parts.path in ("", "/"))


# 订阅输入。只对名称应用过滤，密码、服务器名和路径不参与正则匹配。
DEFAULT_FILTER = (
    r"官网|官網|剩[余餘]|流量[ :：]|到期|过期|過期|重置|套餐|续费|續費|"
    r"公告|客服|高倍率|倍率\s*[:：]?\s*(?:[2-9]|\d{2})|"
    r"(?<![\d.])(?:[2-9]|\d{2,})(?:\.\d+)?\s*(?:倍|[xX×](?![a-zA-Z]))"
)


def _base64_text(value: str) -> str:
    data = "".join(value.split()).encode("ascii")
    return base64.b64decode(data + b"=" * (-len(data) % 4), altchars=b"-_", validate=True).decode("utf-8-sig")


def subscription_lines(text: str) -> list[str]:
    """接受原文和整份 Base64（含 URL-safe、换行及省略补位）。保留坏行供统计。"""
    def lines(value):
        return [s for line in value.lstrip("\ufeff").splitlines()
                if (s := line.strip()) and not s.startswith(("#", ";", "//"))]

    result = lines(text)
    if result and not any("://" in line for line in result):
        try:
            result = lines(_base64_text("".join(result)))
        except ValueError:
            pass
    return result


def traffic_info(header: str) -> dict:
    """Subscription-Userinfo 的流量以字节计，过期时间为 Unix 秒。"""
    fields = {}
    for part in re.split("[;,]", header or ""):
        key, _, value = part.partition("=")
        if re.fullmatch(r"[0-9]{1,20}", value.strip()):
            fields[key.strip().lower()] = int(value)
    remaining = None
    if "total" in fields and "upload" in fields and "download" in fields:
        remaining = max(0, fields["total"] - fields["upload"] - fields["download"])
    expiry = fields.get("expire", 0)
    return {"remaining": remaining, "expire": expiry if 0 < expiry < 253402214400 else None}


# 地区只根据名称推断，不调用外部 IP 查询服务。优先匹配原旗帜和完整地区名。
_REGIONS = (
    ("HK", "香港", "香港|港岛|港島|hong[ -]?kong|港(?=\\d)"),
    ("MO", "澳门", "澳[门門]|ma[cs]au"),
    ("TW", "台湾", "[台臺][湾灣北中南]|高雄|taiwan|taipei|台(?=\\d)"),
    ("JP", "日本", "日本|東[京阪]|东京|大阪|日服|japan|tokyo|osaka|日(?=\\d)"),
    ("SG", "新加坡", "新加坡|狮城|獅城|singapore|新(?=\\d)"),
    ("KR", "韩国", "[韩韓][国國]|首尔|首爾|korea|seoul"),
    ("US", "美国", "美国|美國|洛杉[矶磯]|美[西东東]|纽约|西雅图|usa|united states|los angeles|美(?=\\d)"),
    ("GB", "英国", "英[国國]|[伦倫]敦|london|britain|united kingdom|(?<![a-z])uk(?![a-z])"),
    ("CA", "加拿大", "加拿大|多伦多|温哥华|canada|toronto"),
    ("AU", "澳大利亚", "澳大利[亚亞]|澳[洲州]|悉尼|australia|sydney"),
    ("NZ", "新西兰", "新西[兰蘭]|new zealand"),
    ("DE", "德国", "[德徳][国國]|法[兰蘭]克福|germany|frankfurt"),
    ("FR", "法国", "法[国國]|巴黎|france|paris"),
    ("NL", "荷兰", "荷[兰蘭]|netherlands|amsterdam"),
    ("RU", "俄罗斯", "俄[罗羅]斯|莫斯科|russia|moscow"),
    ("IN", "印度", "印度(?!尼西)|india"),
    ("ID", "印尼", "印尼|印度尼西[亚亞]|indonesia"),
    ("MY", "马来西亚", "[马馬][来來]|大[马馬]|malaysia"),
    ("PH", "菲律宾", "菲律[宾賓]|philippines"),
    ("VN", "越南", "越南|vietnam"),
    ("TH", "泰国", "泰[国國]|曼谷|thailand|bangkok"),
    ("TR", "土耳其", "土耳其|turkey|türkiye"),
    ("BR", "巴西", "巴西|brazil"),
    ("IT", "意大利", "意大利|italy"),
    ("ES", "西班牙", "西班牙|spain"),
    ("CH", "瑞士", "瑞士|switzerland"),
    ("SE", "瑞典", "瑞典|sweden"),
    ("FI", "芬兰", "芬[兰蘭]|finland"),
    ("ZA", "南非", "南非|south africa"),
    ("AE", "阿联酋", "阿[联聯]酋|迪拜|dubai"),
    ("CN", "中国大陆", "中国大陆|中國大陸|北京|上海|广州|深圳|china"),
)


def region_name(name: str) -> tuple[str, str]:
    cleaned = re.sub(r"[\s_·|()【】\[\]（）/]+", " ", name)
    for code, region, alias in _REGIONS:
        flag = "".join(chr(0x1F1E6 + ord(c) - ord("A")) for c in code)
        if flag in name or re.search(rf"{alias}|(?<![a-z]){code}(?![a-z])", cleaned, re.I):
            return flag, region
    return "🌐", "未知"


def _node_host(value: str) -> str:
    value = value.strip().removesuffix(".")
    if value.startswith("[") and value.endswith("]"):
        value = value[1:-1]
    if "%" not in value:
        try:
            return str(ipaddress.ip_address(value))
        except ValueError:
            pass
    value = value.encode("idna").decode("ascii").lower()
    if not value or len(value) > 253 or re.fullmatch(r"[0-9.]+", value) or any(
        not re.fullmatch(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?", label) for label in value.split(".")
    ):
        raise ValueError("主机名无效")
    return value


def _proxy_login(userinfo, params):
    """先切分 URI 的用户名与密码，再各自解码。兼容 SOCKS 常用的 Base64 身份段。"""
    if not userinfo:
        if "username" in params or "user" in params:
            return (params.get("username") or params.get("user", ""),
                    params.get("password", params.get("pass", "")))
        userinfo = params.get("auth") or params.get("auth-str") or params.get("auth_str", "")
        if not userinfo:
            if params.get("password") or params.get("pass"):
                raise ValueError("代理缺少用户名")
            return "", ""
    elif ":" in userinfo:
        left, right = userinfo.split(":", 1)
        return unquote(left, errors="strict"), unquote(right, errors="strict")
    else:
        userinfo = unquote(userinfo, errors="strict")
    if ":" not in userinfo:
        try:
            decoded = _base64_text(userinfo)
        except ValueError:
            decoded = ""
        if ":" in decoded:
            userinfo = decoded
    username, _, password = userinfo.partition(":")
    return username, password


def _uri_fields(proto: str, body: str):
    # 先分隔再解码。SS 兼容整串 Base64、SIP002 的 Base64URL 和明文转义形式。
    authority, _, query = body.partition("?")
    if proto in PROXIES | UNMEASURED:
        query = _node_query(query)
    params = {}
    for part in query.split("&"):
        if part:
            key, _, value = part.partition("=")
            key = unquote(key, errors="strict")
            if proto in PROXIES | UNMEASURED:
                key = key.lower()
            if key in params:
                raise ValueError("URI 参数重复")
            params[key] = unquote(value, errors="strict")
    legacy = proto == "ss" and "@" not in authority
    if legacy:
        authority = _base64_text(unquote(authority.rstrip("/"), errors="strict"))
    user, marker, address = authority.rpartition("@")
    if proto in PROXIES:
        if marker and not user:
            raise ValueError("代理凭据为空")
    elif not legacy:
        user = unquote(user, errors="strict")
    if proto in UNMEASURED and not user:
        user = params.get("auth") or params.get("auth-str") or params.get("auth_str") or params.get("password", "")
    if proto == "ss" and ":" not in user:
        user = _base64_text(user)
    endpoint = urlsplit("//" + address)
    port = endpoint.port
    if port is None and not endpoint.netloc.endswith(":"):
        secure = (params.get("security") or params.get("tls", "")).lower() in {"tls", "true", "1"}
        port = {"http": 443 if secure else 80, "https": 443, "hy2": 443,
                "hysteria": 443, "anytls": 443}.get(proto)
    if not endpoint.hostname or not port or endpoint.path not in ("", "/"):
        raise ValueError("缺少身份信息、地址或端口")
    return params, user, endpoint.hostname, port


def parse_node(raw: str) -> dict:
    """保留原 URI 与未消费的参数，以便导出和再次检测。"""
    raw = _normalize_scheme(raw)
    proto, sep, data = raw.partition("://")
    proto = proto.lower()
    proto = ALIASES.get(proto, proto)
    if not sep or proto not in PROTOCOLS:
        raise ValueError("未知节点格式")
    body, _, label = data.partition("#")
    name = unquote(label, errors="strict")
    vmess_json = proto == "vmess" and "@" not in body
    if vmess_json:
        try:
            params = json.loads(_base64_text(unquote(body, errors="strict")))
        except RecursionError:
            raise ValueError("VMess 数据嵌套太深") from None
        if not isinstance(params, dict) or any(not isinstance(v, (str, int, bool, type(None))) for v in params.values()):
            raise ValueError("VMess 需要扁平 JSON 对象")
        json.dumps(params, ensure_ascii=False).encode("utf-8")
        user, host, port = params.get("id"), params.get("add"), params.get("port")
        name = name or str(params.get("ps") or "")
    else:
        params, user, host, port = _uri_fields(proto, body)
    if not isinstance(host, str) or not isinstance(user, str) or (
            not user.strip() and proto not in PROXIES and proto != "hysteria"):
        raise ValueError("缺少主机名或身份信息")
    if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError("端口无效")
    host = _node_host(host)

    def option(*keys, default=""):
        for key in keys:
            if params.get(key) not in (None, ""):
                return str(params[key])
        return default

    username = uid = password = method = ""
    if proto in PROXIES:
        username, password = _proxy_login(user, params)
        if (user or password or params.get("auth")) and not username:
            raise ValueError("代理凭据缺少用户名")
        if proto != "socks5" and ":" in username:
            raise ValueError("HTTP Basic 用户名不能含冒号")
        if proto == "socks5" and username and not (
                1 <= len(username.encode()) <= 255 and 1 <= len(password.encode()) <= 255):
            raise ValueError("SOCKS5 用户名和密码须为 1–255 字节")
    elif proto in {"vmess", "vless"}:
        uid = user
        if proto == "vmess":
            method = option("scy" if vmess_json else "encryption", default="auto")
    elif proto in {"ss", "tuic"}:
        ident, _, password = user.partition(":")
        if proto == "ss":
            method = ident.lower()
            if not re.fullmatch(r"[a-z0-9_-]+", method):
                raise ValueError("SS 加密方式无效")
        else:
            uid = ident
    else:
        password = user
    if proto in {"ss", "trojan", "hy2", "tuic"} and not password:
        raise ValueError("缺少密码")
    if proto in {"vmess", "vless", "tuic"}:
        uid = str(uuid.UUID(uid))
    aid = option("aid", default="0") if vmess_json else "0"
    if not re.fullmatch("[0-9]{1,5}", aid) or int(aid) > 65535:
        raise ValueError("VMess alterId 无效")

    udp = proto in {"hysteria", "hy2", "tuic"}
    network = option("net" if vmess_json else "type", default="tcp").lower()
    network = "quic" if udp else "tcp" if network == "raw" else network
    default_security = "tls" if proto in {"trojan", "https", "anytls"} or udp else "none"
    security = option("tls", default="none") if vmess_json else option("security", "tls", default=default_security)
    security = {"1": "tls", "true": "tls", "0": "none", "false": "none"}.get(security.lower(), security.lower())
    if proto in PROXIES and security not in {"none", "tls"}:
        raise ValueError("不支持该代理的安全类型")
    if proto in {"https", "anytls", "hy2", "hysteria"} and security == "none":
        security = "tls"  # HTTPS 不因附加参数而降级为明文。
    if proto == "http" and security == "tls":
        proto = "https"
    if security not in {"none", "tls", "reality"}:
        raise ValueError("未知 TLS 类型")
    sni = option("sni", "serverName", "servername", "peer")
    if proto in PROXIES | UNMEASURED:
        sni = sni or option("server-name", "obfsparam" if proto == "hysteria" else "tls-host")
        name = name or option("remarks", "remark", "name", "ps")
    ws_host, path = option("host", "authority"), option("path")
    plugin = option("plugin") if proto == "ss" else ""
    if plugin.startswith("v2ray-plugin;"):
        opts = {k: v for k, _, v in (part.partition("=") for part in plugin.split(";")[1:])}
        network = "quic" if opts.get("mode") == "quic" else "ws"
        ws_host, path = opts.get("host", ""), opts.get("path", "")
        if "tls" in opts:
            security, sni = "tls", sni or ws_host
    if network in {"ws", "httpupgrade", "xhttp"}:
        path = path or "/"
    service = option("serviceName", "service-name") or (path if network == "grpc" else "")
    insecure = option("allowInsecure", "allowinsecure", "insecure", "skip-cert-verify", "allow_insecure").lower() in {"true", "1", "yes"}
    alpn = [v.strip() for v in option("alpn").split(",") if v.strip()]
    if any(ord(c) < 32 or ord(c) == 127 for c in user + username + password + name + sni + ws_host + raw + "".join(map(str, params.values()))):
        raise ValueError("节点包含控制字符")
    if sni:
        sni = _node_host(sni)
    return dict(proto=proto, proxy=proto in PROXIES, host=host, port=int(port), name=name or host, uuid=uid, username=username,
                password=password, method=method, aid=int(aid), tls=security != "none",
                sni=sni, insecure=insecure, network=network, ws_host=ws_host, path=path,
                service=service, alpn=alpn, fp=option("fp"), flow=option("flow"),
                pbk=option("pbk"), sid=option("sid"), security=security, plugin=plugin,
                raw=raw, params=params, vmess_json=vmess_json)


def node_key(n: dict) -> str:
    """按连接参数去重。名称、原文编码、参数顺序不影响结果，保留未知扩展的区别。"""
    canonical = {k: v for k, v in n.items() if k not in {"raw", "params", "name", "vmess_json"}}
    consumed = set("sni serverName servername peer host path serviceName service-name alpn fp flow pbk sid "
                   "allowInsecure insecure skip-cert-verify allow_insecure tls".split())
    if n["proto"] in PROXIES | UNMEASURED:
        consumed.update(NAME_KEYS | TLS_KEYS)
        consumed.update(LOGIN_KEYS if n["proto"] in PROXIES else {"auth", "auth-str", "auth_str", "password"})
    if n["vmess_json"]:
        consumed.update("v ps add port id aid scy net".split())
    else:
        consumed.update(("type", "security"))
        if n["proto"] == "vmess" or (n["proto"] == "vless" and n["params"].get("encryption") == "none"):
            consumed.add("encryption")
    canonical["extra"] = {k: v for k, v in n["params"].items() if k not in consumed}
    return hashlib.sha256(json.dumps(canonical, sort_keys=True).encode()).hexdigest()


# 导出。把连接地址改成最佳 IP，单独保留原来的 TLS 名称和虚拟主机。
def _b64(value):
    return base64.b64encode(value.encode()).decode("ascii")


def _uri(n, address, name):
    p = dict(n["params"])
    net = n["network"]
    if address != n["host"]:
        if n["tls"] and not n["sni"] and n["proto"] != "ss":
            p["sni"] = n["host"]
        if net in {"ws", "httpupgrade", "http", "xhttp", "h2", "grpc"} and not n["ws_host"]:
            if n["plugin"].startswith("v2ray-plugin"):
                p["plugin"] = n["plugin"] + ";host=" + n["host"]
            else:
                p["authority" if net == "grpc" and not n["vmess_json"] else "host"] = n["host"]
    proto = n["proto"]
    if n["vmess_json"]:
        p.update(add=address, ps=name)
        return "vmess://" + _b64(json.dumps(p, ensure_ascii=False, separators=(",", ":")))
    if proto == "ss":
        pair = n["method"] + ":" + n["password"]
        if n["method"].startswith("2022-"):
            user = n["method"] + ":" + quote(n["password"], safe="")
        else:
            user = base64.urlsafe_b64encode(pair.encode()).decode().rstrip("=")
    elif proto in PROXIES:
        if n["username"] or n["password"]:
            user = quote(n["username"], safe="") + ":" + quote(n["password"], safe="")
        else:
            user = ""
    else:
        user = n["raw"].split("://", 1)[1].split("#", 1)[0].split("?", 1)[0].rsplit("@", 1)[0]
    server = f"[{address}]" if ":" in address else address
    query = ("/?" if proto == "ss" else "?") + urlencode(p, quote_via=quote) if p else ""
    authority = (user + "@") if user else ""
    return f'{proto}://{authority}{server}:{n["port"]}{query}#{quote(name, safe="")}'


def _loon(n, server, name):
    def quoted(value):
        if re.search(r'["\\\r\n\u2028\u2029]', value):
            raise ValueError("字段含 Loon 无法安全引用的字符")
        return '"' + value + '"'

    def add(key, value, force=False):
        if value:
            fields.append(key + "=" + (quoted(value) if force or re.search(r'[,\s"\\]', value) else value))

    proto = n["proto"]
    fields = [{"vless": "VLESS", "vmess": "VMess", "ss": "Shadowsocks",
               "trojan": "Trojan", "http": "HTTP", "https": "HTTPS",
               "socks5": "SOCKS5"}[proto], server, str(n["port"])]
    if proto in PROXIES:
        if n["username"] or n["password"]:
            fields.extend([quoted(n["username"]), quoted(n["password"])])
        return name + " = " + ",".join(fields)
    if proto == "ss":
        fields.extend([n["method"], quoted(n["password"])])
        if n["plugin"]:
            typ, opts = _plugin(n["plugin"])
            if typ != "obfs" or set(opts) - {"obfs", "obfs-host", "obfs-uri"}:
                raise ValueError("Loon 不支持此 SS 插件参数")
            add("obfs-name", opts["obfs"])
            add("obfs-host", opts.get("obfs-host"))
            add("obfs-uri", opts.get("obfs-uri"))
    else:
        if proto == "vmess":
            method = {"chacha20-poly1305": "chacha20-ietf-poly1305"}.get(n["method"], n["method"])
            if method not in {"none", "auto", "aes-128-cfb", "aes-128-gcm", "chacha20-ietf-poly1305"}:
                raise ValueError("Loon 不支持此 VMess 加密方式")
            fields.append(method)
        fields.append(quoted(n["uuid"] or n["password"]))
        net = n["network"]
        add("transport", net)
        if proto == "vmess":
            add("alterId", str(n["aid"]))
        if net == "ws":
            add("path", n["path"])
            add("host", n["ws_host"] or n["host"])
        if net == "grpc":
            add("grpc-service-name", n["service"], True)
            add("host", n["ws_host"] or n["sni"] or n["host"])
            if n["params"].get("mode") == "multi":
                add("grpc-mode", "multi")
        if proto != "trojan" or not n["tls"]:
            add("over-tls", str(n["tls"]).lower())
        add("flow", n["flow"])
        if n["tls"]:
            add("sni", n["sni"] or n["host"])
            add("alpn", ",".join(n["alpn"]), True)
            if n["insecure"]:
                add("skip-cert-verify", "true")
            if n["security"] == "reality":
                add("public-key", n["pbk"], True)
                add("short-id", n["sid"])
            if n["fp"]:
                if n["fp"] not in {"chrome", "chrome147", "safari-ios18", "safari-ios-26", "default", "global"}:
                    raise ValueError("Loon 无对应 TLS 指纹")
                add("tls-profile", n["fp"])
    return name + " = " + ",".join(fields)


def _plugin(value):
    plugin, *args = value.split(";")
    opts = {}
    for arg in filter(None, args):
        k, sep, v = arg.partition("=")
        if not sep and k not in {"tls", "mux"}:
            raise ValueError("SS 插件参数缺少值")
        opts[k] = v if sep else True
    if plugin in {"simple-obfs", "obfs-local", "obfs"} and opts.get("obfs") in {"http", "tls"}:
        return "obfs", opts
    if plugin == "v2ray-plugin" and opts.get("mode", "websocket") == "websocket":
        return plugin, opts
    raise ValueError("不支持此 SS 插件")


def _outbound(n, server, name, sing):
    proto, net = n["proto"], n["network"]
    out_type = "shadowsocks" if sing and proto == "ss" else proto
    if sing and proto == "socks5":
        out_type = "socks"
    elif sing and proto == "https":
        out_type = "http"
    elif not sing and proto == "https":
        out_type = "http"
    data = {"type": out_type, "server": server,
            "tag" if sing else "name": name, "server_port" if sing else "port": n["port"]}
    if proto in PROXIES:
        if n["username"]:
            data["username"] = n["username"]
        if n["password"]:
            data["password"] = n["password"]
        if proto == "https":
            if sing:
                data["tls"] = {"enabled": True, "server_name": n["sni"] or n["host"],
                               "insecure": n["insecure"]}
            else:
                data["tls"] = True
                data["servername"] = n["sni"] or n["host"]
                data["skip-cert-verify"] = n["insecure"]
        return data
    if n["uuid"]:
        data["uuid"] = n["uuid"]
    if n["password"]:
        data["password"] = n["password"]
    if proto == "ss":
        data["method" if sing else "cipher"] = n["method"]
        if n["plugin"]:
            typ, opts = _plugin(n["plugin"])
            if sing:
                data.update(plugin="obfs-local" if typ == "obfs" else typ,
                            plugin_opts=n["plugin"].partition(";")[2])
            elif typ == "obfs" and not (set(opts) - {"obfs", "obfs-host"}):
                data.update(plugin=typ)
                data["plugin-opts"] = {"mode": opts["obfs"], "host": opts.get("obfs-host", n["host"])}
            elif typ == "v2ray-plugin" and not (set(opts) - {"mode", "host", "path", "tls", "mux"}):
                data.update(plugin=typ)
                data["plugin-opts"] = {"mode": "websocket", "host": n["ws_host"] or n["host"],
                                       "path": n["path"], "tls": n["tls"], "mux": "mux" in opts}
            else:
                raise ValueError("mihomo 不支持此插件组合")
        return data
    if proto == "vmess":
        data["security" if sing else "cipher"] = n["method"]
        data["alter_id" if sing else "alterId"] = n["aid"]
    if n["flow"]:
        data["flow"] = n["flow"]
    if n["tls"]:
        sni = n["sni"] or n["host"]
        reality = n["security"] == "reality"
        fp = n["fp"] or ("chrome" if reality else "")
        if sing:
            tls = {"enabled": True, "server_name": sni, "insecure": n["insecure"]}
            data["tls"] = tls
            if fp:
                tls["utls"] = {"enabled": True, "fingerprint": fp}
            if reality:
                tls["reality"] = {"enabled": True, "public_key": n["pbk"], "short_id": n["sid"]}
        else:
            tls = data
            if proto != "trojan":
                data["tls"] = True
            data["sni" if proto == "trojan" else "servername"] = sni
            data["skip-cert-verify"] = n["insecure"]
            if fp:
                data["client-fingerprint"] = fp
            if reality:
                data["reality-opts"] = {"public-key": n["pbk"], "short-id": n["sid"]}
        if n["alpn"]:
            tls["alpn"] = n["alpn"]
    elif proto == "trojan" and not sing:
        raise ValueError("mihomo 的 Trojan 需要 TLS")
    if net != "tcp":
        if net == "ws":
            options = {"path": n["path"], "headers": {"Host": n["ws_host"] or n["host"]}}
        else:
            if n["params"].get("mode") == "multi" or (n["ws_host"] and n["ws_host"] != (n["sni"] or server)):
                raise ValueError("无法保留 gRPC 多路模式或自定义 authority")
            options = {"service_name" if sing else "grpc-service-name": n["service"]}
        if sing:
            data["transport"] = {"type": net, **options}
        else:
            data.update(network=net)
            data[net + "-opts"] = options
    return data


def export_node(n, ip, name):
    """格式分别处理，不能无损转换的节点给出原因，仍能复制原始 URI。"""
    address = ip or n["host"]
    # 未测项没有优选 IP，原文和 Base64 保留原地址、名称和扩展参数。
    result = {"raw": _uri(n, address, name) if ip else n["raw"], "errors": {}}
    for fmt in ("loon", "clash", "sing"):
        try:
            if n["proto"] not in {"ss", "vmess", "vless", "trojan", "http", "https", "socks5"} or n["network"] not in {"tcp", "ws", "grpc"}:
                raise ValueError("该协议或传输仅支持节点原文和 Base64")
            if n["security"] == "reality" and not n["pbk"]:
                raise ValueError("REALITY 缺少公钥")
            if n["proto"] == "vless" and n["params"].get("encryption", "none") != "none":
                raise ValueError("不转换扩展 VLESS 加密参数")
            if n["params"].get("headerType", "none") != "none" or (
                    n["vmess_json"] and n["params"].get("type") not in (None, "", "none", "gun")):
                raise ValueError("不转换特殊伪装头或传输模式")
            if any(n["params"].get(k) for k in ("ech", "pqv", "extra", "pinSHA256", "pinnedPeerCertSha256")):
                raise ValueError("含无法保留的扩展参数")
            if fmt == "loon":
                result[fmt] = _loon(n, address, name)
            else:
                result[fmt] = _outbound(n, address, name, fmt == "sing")
        except ValueError as e:
            result[fmt] = None
            result["errors"][fmt] = str(e)
    return result


# 网络层仅建立 TCP / 经过证书验证的 TLS，不发送代理认证信息或业务数据。
class Cancelled(Exception):
    pass


def failure(exc, stage):
    if isinstance(exc, (TimeoutError, socket.timeout)) or getattr(exc, "errno", None) == errno.ETIMEDOUT:
        return "超时"
    if isinstance(exc, socket.gaierror) or stage == "dns":
        return "DNS 失败"
    if isinstance(exc, ConnectionRefusedError) or getattr(exc, "errno", None) == errno.ECONNREFUSED:
        return "连接拒绝"
    if isinstance(exc, ssl.SSLError) or stage == "tls":
        return "TLS 失败"
    if stage == "proxy":
        return "代理握手失败"
    return "连接失败"


class Resolver:
    """系统 DNS 不接受 socket 超时。限制解析线程数，主检测任务可以超时退出。"""
    def __init__(self, workers, stop):
        self.tasks = queue.Queue()
        self.stop = stop
        self.threads = [threading.Thread(target=self._work, daemon=True) for _ in range(min(6, workers))]
        for thread in self.threads:
            thread.start()

    def _work(self):
        while True:
            job = self.tasks.get()
            if job is None:
                return
            host, deadline, reply = job
            if self.stop.is_set() or time.monotonic() >= deadline:
                continue
            try:
                records = socket.getaddrinfo(host, None, type=socket.SOCK_STREAM)
                reply.put(list(dict.fromkeys(r[4][0] for r in records)))
            except (OSError, UnicodeError) as e:
                reply.put(e)

    def resolve(self, host, timeout):
        try:
            return [str(ipaddress.ip_address(host))]
        except ValueError:
            pass
        reply = queue.Queue()
        self.tasks.put((host, time.monotonic() + timeout, reply))
        try:
            result = reply.get(timeout=timeout)
        except queue.Empty:
            raise TimeoutError from None
        if isinstance(result, Exception):
            raise result
        if not result:
            raise socket.gaierror
        return result

    def close(self):
        for _ in self.threads:
            self.tasks.put(None)


def connect_ms(ip, port, tls_context, sni, timeout):
    """每个样本共享一个 TCP + TLS 截止时间，域名解析和加载根证书不计时。"""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    stage = "tcp"
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            start = time.perf_counter()
            sock.connect((ip, port))
            if tls_context:
                stage = "tls"
                left = timeout - (time.perf_counter() - start)
                if left <= 0:
                    raise TimeoutError
                sock.settimeout(left)
                with tls_context.wrap_socket(sock, server_hostname=sni):
                    elapsed = time.perf_counter() - start
            else:
                elapsed = time.perf_counter() - start
            if elapsed > timeout:
                raise TimeoutError
            return round(1000 * elapsed, 2), ""
    except (OSError, ValueError, OverflowError) as e:
        return None, failure(e, stage)


def _recv_exact(sock, size):
    data = bytearray()
    while len(data) < size:
        chunk = sock.recv(size - len(data))
        if not chunk:
            raise OSError("代理提前关闭连接")
        data.extend(chunk)
    return bytes(data)


def _connect_response(sock):
    """读取有限长度的 HTTP CONNECT 响应，不读取隧道中的业务数据。"""
    data = bytearray()
    while len(data) < 65536:
        chunk = sock.recv(min(4096, 65536 - len(data)))
        if not chunk:
            break
        data.extend(chunk)
        if b"\r\n\r\n" in data:
            break
    first = bytes(data).split(b"\r\n", 1)[0]
    match = re.fullmatch(rb"HTTP/[0-9.]+\s+(\d{3})(?:\s+.*)?", first)
    if not match:
        raise OSError("代理响应无效")
    return int(match[1])


def proxy_connect_ms(n, ip, tls_context, timeout, target=None):
    """检测 HTTP(S) 或 SOCKS5 代理的入口握手，绝不发送代理凭据。"""
    family = socket.AF_INET6 if ":" in ip else socket.AF_INET
    stage = "tcp"
    start = time.perf_counter()
    try:
        with socket.socket(family, socket.SOCK_STREAM) as sock:
            sock.settimeout(timeout)
            sock.connect((ip, n["port"]))
            stage = "proxy"
            active = sock
            if tls_context:
                stage = "tls"
                left = timeout - (time.perf_counter() - start)
                if left <= 0:
                    raise TimeoutError
                sock.settimeout(left)
                active = tls_context.wrap_socket(sock, server_hostname=n.get("sni") or n["host"])
            left = timeout - (time.perf_counter() - start)
            if left <= 0:
                raise TimeoutError
            active.settimeout(left)
            proto = n["proto"]
            if proto in {"http", "https"}:
                target_host, target_port = target or ("example.com", 443)
                target_name = f'[{target_host}]' if ":" in target_host else target_host
                request = (f"CONNECT {target_name}:{target_port} HTTP/1.1\r\n"
                           f"Host: {target_name}:{target_port}\r\n\r\n").encode("ascii")
                active.sendall(request)
                status = _connect_response(active)
                if status == 407:
                    return None, "代理需要认证"
                if not 200 <= status < 300:
                    return None, f"CONNECT 失败（HTTP {status}）"
            else:
                # SOCKS5 只尝试无认证方法，避免把用户保存的凭据发送到代理。
                target_host, target_port = target or ("example.com", 443)
                active.sendall(b"\x05\x01\x00")
                greeting = _recv_exact(active, 2)
                if greeting != b"\x05\x00":
                    return None, "SOCKS5 握手失败"
                host = target_host.encode("idna")
                if len(host) > 255:
                    return None, "SOCKS5 地址过长"
                packet = b"\x05\x01\x00\x03" + bytes([len(host)]) + host + int(target_port).to_bytes(2, "big")
                active.sendall(packet)
                header = _recv_exact(active, 4)
                if header[1] != 0:
                    return None, "SOCKS5 连接失败"
                size = {1: 4, 3: 1, 4: 16}.get(header[3])
                if size is None:
                    return None, "SOCKS5 响应无效"
                length = _recv_exact(active, size)
                if header[3] == 3:
                    length = _recv_exact(active, length[0])
                _recv_exact(active, 2)
            elapsed = time.perf_counter() - start
            if elapsed > timeout:
                raise TimeoutError
            return round(1000 * elapsed, 2), ""
    except (OSError, ValueError, OverflowError) as e:
        return None, failure(e, stage)


def _measure_probe(n, ip, tls_context, sni, timeout, probe, connect_target=None):
    if probe is not connect_ms:
        return probe(ip, n["port"], tls_context, sni, timeout)
    if n.get("proxy"):
        return proxy_connect_ms(n, ip, tls_context, timeout, connect_target)
    return connect_ms(ip, n["port"], tls_context, sni, timeout)


def untested(n):
    return (n["proto"] in UNMEASURED | {"tuic"} or n["network"] in {"quic", "kcp", "mkcp", "udp"}
            or (n["tls"] and bool(n["alpn"]) and all(v.startswith("h3") for v in n["alpn"])))


def _skipped(n):
    return {"status": "skip", "reason": "AnyTLS 暂未检测" if n["proto"] == "anytls" else QUIC}


def _failed(reason):
    return {"status": "fail", "reason": reason}


def measure(n, resolver, timeout, jitter, context, stop, probe=connect_ms, connect_target=None):
    if untested(n):
        return _skipped(n)
    try:
        ips = resolver.resolve(n["host"], timeout)
    except (OSError, ValueError) as e:
        return _failed(failure(e, "dns"))
    try:
        ctx = context(tuple(n["alpn"])) if n["tls"] else None
    except (OSError, ValueError, NotImplementedError, OverflowError):
        return _failed("TLS 失败")
    # 先完成所有 IP 的初测，再复测成功的地址。只在两次都稳定的候选里取最低均值。
    pending, stable, errors = [], [], []
    for turn in range(2):
        for ip, first in ([(ip, None) for ip in ips] if turn == 0 else pending):
            if stop.is_set():
                raise Cancelled
            ms, error = _measure_probe(n, ip, ctx, n["sni"] or n["host"], timeout, probe, connect_target)
            if error:
                errors.append(error)
            elif turn == 0:
                pending.append((ip, ms))
            elif abs(ms - first) > jitter:
                errors.append("抖动过大")
            else:
                stable.append({"status": "ok", "reason": "", "ip": ip, "ms": round((ms + first) / 2, 2),
                               "delta": round(abs(ms - first), 2), "samples": [first, ms]})
    if stable:
        return min(stable, key=lambda x: (x["ms"], x["delta"]))
    # 每个节点只计一个失败原因，优先显示复测失败。
    return _failed(errors[-1] if errors else "DNS 失败")


def make_context(alpn):
    ctx = ssl.create_default_context()
    if alpn:
        ctx.set_alpn_protocols(list(alpn))
    return ctx


def cache_key(node, args):
    probe = getattr(args, "probe_url", "")
    return f"{VERSION}:{args.timeout}:{args.jitter}:{probe}:{node_key(node)}"


def run_checks(nodes, args, cache, notify=None, cancel=None):
    from functools import lru_cache

    total = len(nodes)
    results = [None] * total
    jobs = []
    now = time.time()
    hits = available = done = 0
    for idx, n in enumerate(nodes):
        cached = cache.get(cache_key(n, args))
        if untested(n):
            results[idx] = _skipped(n)
        elif not args.retry and args.cache and valid_cache(cached, now, args.cache):
            results[idx] = dict(cached, cached=True)
            hits += 1
        else:
            jobs.append(idx)
            continue
        done += 1
        available += results[idx]["status"] == "ok"
    initial_done = done
    batches = (len(jobs) + BATCH - 1) // BATCH
    baseline = {"reason": "未启用" if not args.baseline else "无待测入口"}
    # 每次测量只负责收尾自己的线程。外层取消信号可能被多个条目共用，只读不写。
    stop = threading.Event()
    reasons = Counter(r["reason"] for r in results if r and r["status"] == "fail")
    context = lru_cache(maxsize=8)(make_context)
    resolver = None
    work, finished = queue.Queue(), queue.Queue()
    workers = []
    interrupted = False

    def worker():
        while not stop.is_set():
            i = work.get()
            if i is None:
                break
            try:
                value = measure(nodes[i], resolver, args.timeout, args.jitter, context, stop,
                                connect_target=getattr(args, "probe_target", args.baseline))
            except Cancelled:
                break
            except Exception as e:
                # 单条异常不应阻塞整批；只显示异常类型，避免把凭据带入日志。
                value = _failed("检测异常 " + type(e).__name__)
            finished.put((i, value))

    def progress(batch):
        title = f"批次 {batch}/{batches}" if batches else "无需新连接"
        if notify:
            notify(stage=title, done=done, total=total, ok=available, cached=hits,
                   skipped=initial_done-hits, reasons=dict(reasons))
            return
        print(f"\r{title}  已测 {done-initial_done}/{len(jobs)}  可用 {available}  缓存 {hits}  未测 {initial_done-hits}",
              end="", flush=True)

    try:
        if cancel is not None and cancel.is_set():
            raise Cancelled
        if jobs or (hits and args.baseline):
            resolver = Resolver(max(1, min(len(jobs), args.workers)), stop)
            if args.baseline:
                if notify:
                    notify(stage="测量直连基准", done=done, total=total, ok=available, cached=hits,
                           skipped=initial_done-hits, reasons=dict(reasons))
                print("正在测直连基准…", flush=True)
                host, port = args.baseline
                # 基准是直连 TLS 目标，即使协议字段写作 https 也不能走代理 CONNECT。
                target = dict(host=host, port=port, proto="https", proxy=False, tls=True,
                              sni=host, network="tcp", alpn=[])
                baseline = measure(target, resolver, args.timeout, float("inf"), context, stop)
                print("直连基准", f'{baseline["ms"]:.1f} ms' if "ms" in baseline else baseline["reason"])
            if cancel is not None and cancel.is_set():
                raise Cancelled
            for _ in range(min(len(jobs), args.workers, BATCH)):
                thread = threading.Thread(target=worker, daemon=True)
                thread.start()
                workers.append(thread)
        if not jobs:
            progress(0)
        for start in range(0, len(jobs), BATCH):
            batch = start // BATCH + 1
            current = jobs[start:start + BATCH]
            progress(batch)
            for i in current:
                work.put(i)
            remaining = len(current)
            last = time.monotonic()
            while remaining:
                if cancel is not None and cancel.is_set():
                    raise Cancelled
                try:
                    i, value = finished.get(timeout=0.15)
                except queue.Empty:
                    continue
                value["at"] = time.time()
                results[i] = value
                if args.cache and not value["reason"].startswith("检测异常"):
                    cache[cache_key(nodes[i], args)] = value
                done += 1
                available += value["status"] == "ok"
                if value["status"] == "fail":
                    reasons[value["reason"]] += 1
                remaining -= 1
                if not remaining or time.monotonic() - last > .12:
                    progress(batch)
                    last = time.monotonic()
    except (KeyboardInterrupt, Cancelled):
        interrupted = True
        stop.set()
        while not finished.empty():
            idx, result = finished.get_nowait()
            results[idx] = result
        print("\n已取消，保存已完成结果。未完成的节点不计入失败。")
    finally:
        stop.set()
        for _ in workers:
            work.put(None)
        if resolver:
            resolver.close()
        print(flush=True)
    return results, baseline, interrupted


# 持久化与输入。文件先在同目录完整写入再替换，防止中断时留下半份文件。
def atomic_write(path, text):
    tmp = None
    try:
        with tempfile.NamedTemporaryFile("w", dir=path.parent, encoding="utf-8", delete=False) as f:
            tmp = Path(f.name)
            f.write(text)
        os.replace(tmp, path)
    finally:
        if tmp:
            tmp.unlink(missing_ok=True)


def read_dict(path):
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
        if isinstance(value, dict):
            return value
    except FileNotFoundError:
        return {}
    except (ValueError, RecursionError, OSError):
        pass
    print(f"{path.name} 无法读取，已忽略。")
    return {}


def valid_cache(record, now, ttl):
    try:
        if not isinstance(record, dict) or not 0 <= now - record["at"] < ttl:
            return False
        if not isinstance(record["reason"], str):
            return False
        if record["status"] == "fail":
            return True
        ipaddress.ip_address(record["ip"])
        return (record["status"] == "ok" and isinstance(record["ip"], str)
                and 0 <= record["ms"] <= 60000 and 0 <= record["delta"] <= 60000
                and len(record["samples"]) == 2 and all(0 <= t <= 60000 for t in record["samples"]))
    except (KeyError, ValueError, TypeError, OverflowError):
        return False


def safe_url(url):
    if not isinstance(url, str):
        raise ValueError("请提供不含节点标记的 HTTPS 订阅链接")
    try:
        parts = urlsplit(url)
        port = parts.port
    except ValueError:
        raise ValueError("请提供不含节点标记的 HTTPS 订阅链接") from None
    if (not is_subscription(url) or not parts.hostname or parts.username is not None
            or port is not None and not 1 <= port <= 65535
            or any(c.isspace() for c in url)):
        raise ValueError("请提供不含节点标记的 HTTPS 订阅链接")
    return url


class SecureRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return super().redirect_request(req, fp, code, msg, headers, safe_url(newurl))


def read_input(stream):
    data = stream.read(MAX_BYTES + 1)
    if len(data) > MAX_BYTES:
        raise ValueError("每份输入最多 8 MiB")
    return data.decode("utf-8-sig")


def fetch(url, timeout):
    opener = build_opener(ProxyHandler({}), SecureRedirect())
    req = Request(safe_url(url), headers={"User-Agent": f"EntryCheck/{VERSION}", "Accept-Encoding": "identity"})
    with opener.open(req, timeout=max(timeout, 10)) as response:
        text = read_input(response)
        return text, traffic_info(response.headers.get("Subscription-Userinfo", ""))


def collect(texts, pattern):
    nodes, seen = [], set()
    stats = {"recognized": 0, "filtered": 0, "duplicated": 0, "invalid": 0}
    for text in texts:
        for line in subscription_lines(text):
            try:
                if len(line) > 65536:
                    raise ValueError("行过长")
                n = parse_node(line)
            except (ValueError, OverflowError, UnicodeError):
                stats["invalid"] += 1
                continue
            stats["recognized"] += 1  # 按成功解析的行计，过滤和去重另列。
            if pattern and pattern.search(n["name"]):
                stats["filtered"] += 1
                continue
            key = node_key(n)
            if key in seen:
                stats["duplicated"] += 1
                continue
            seen.add(key)
            nodes.append(n)
    return nodes, stats


def paste_lines():
    print("每行一个 HTTPS 订阅或节点，也能粘贴整份 Base64。单独输入 . 后回车开始。")
    rows = []
    while True:
        try:
            row = input().strip()
        except EOFError:
            break
        if row == ".":
            break
        if row:
            rows.append(row)
    return rows


def split_input(rows):
    """分开链接、节点与可换行的 Base64 订阅，避免混合输入时漏掉整份订阅。"""
    urls, texts, block = [], [], []

    def flush():
        if not block:
            return
        # 先判断每一行能否独立成份。仅凭首行含有协议前缀，无法区分整份与首个分片。
        if len(block) == 1:
            texts.append(block[0])
        else:
            try:
                separate = all(_normalize_scheme(_base64_text(item)).partition("://")[0].lower()
                               in PROTOCOLS | ALIASES.keys() for item in block)
            except ValueError:
                separate = False
            if not separate:
                try:
                    separate = "://" not in _base64_text("".join(block))
                except ValueError:
                    separate = True
            texts.extend(block if separate else ["".join(block)])
        block.clear()

    for row in rows:
        line = _normalize_scheme(row.strip().lstrip("\ufeff"))
        if not line or line.startswith(("#", ";", "//")):
            flush()
            continue
        if is_subscription(line):
            flush()
            urls.append(line)
        elif "://" in line or not re.fullmatch(r"[A-Za-z0-9+/=_-]+", line):
            flush()
            texts.append(line)
        else:
            if block and block[-1].endswith("=") and not line.startswith("="):
                flush()
            block.append(line)
    flush()
    return urls, texts


def get_sources(args, saved, entries=None, notify=None, cancel=None):
    texts, info, warnings = [], [], []
    if args.retry:
        file = args.data_dir / "待复活.txt"
        if not file.exists() or not file.stat().st_size:
            raise ValueError("还没有待复活记录，请先做一次常规检测。")
        texts.append(file.read_text(encoding="utf-8"))
        return texts, info, warnings, []
    # 命令行和旧版保存的链接同样要重新分类，避免将历史误存的节点传给下载器。
    urls, raw = split_input(args.url)
    texts.extend(raw)
    for file in args.file:
        if file == "-":
            texts.append(read_input(sys.stdin.buffer))
        else:
            with Path(file).expanduser().open("rb") as stream:
                texts.append(read_input(stream))
    if entries is not None:
        links, raw = split_input(entries.splitlines())
        urls.extend(links)
        texts.extend(raw)
    elif not (args.url or args.file or args.paste):
        urls, raw = split_input(saved)
        texts.extend(raw)
        if urls:
            print(f"使用本地保存的 {len(urls)} 条订阅。更换来源可用 --paste。")
    if entries is None and (args.paste or not (urls or texts)):
        links, raw = split_input(paste_lines())
        urls.extend(links)
        texts.extend(raw)
    urls = list(dict.fromkeys(urls))
    verified = []
    for index, url in enumerate(urls, 1):
        if cancel is not None and cancel.is_set():
            break
        if notify:
            notify(stage=f"拉取订阅 {index}/{len(urls)}")
        print(f"拉取订阅 {index}/{len(urls)}…", flush=True)
        try:
            verified.append(safe_url(url))
            body, metadata = fetch(url, args.timeout)
            if not body.strip():
                raise ValueError
            texts.append(body)
            info.append(dict(metadata, index=index))
            continue
        except HTTPError as e:
            error = f"HTTP {e.code}"
        except URLError as e:
            error = failure(e.reason, "tcp") + "，请检查直连网络和证书"
        except (OSError, HTTPException, ValueError, OverflowError):
            error = "请检查 HTTPS 地址和内容格式，需 UTF-8、最多 8 MiB"
        msg = f"订阅 {index} 拉取失败（{error}）。如 DIRECT 无法访问，可改为粘贴节点原文。"
        print(msg)
        warnings.append(msg)
        if notify:
            notify(warnings=warnings.copy())
    if cancel is not None and cancel.is_set():
        raise Cancelled
    if not (texts or warnings):
        raise ValueError("没有输入，请添加订阅链接或节点原文。")
    return texts, info, warnings, verified


def retry_text(nodes, results, retry):
    return "".join(n["raw"] + "\n" for n, r in zip(nodes, results)
                   if (r and r["status"] == "fail") or (retry and r is None))


# 出口检测只用固定的公开站点。独立于入口检测、订阅下载、缓存和导出流程。
PURITY = {
    "final": ("IPFinal", "https://api.ipfinal.com/ip-card/card.svg?layout=card&theme=clean&w=480&lang=zh&stamp=auto"),
    "pure": ("IPPure", "https://my.ippure.com/v1/info"),
    "cdn": ("cdnping", "https://cdnping.org/json"),
    "ping": ("ping123", "https://ping123.app/api/me"),
    "check": ("CheckMyIP", "https://checkmyip.com/json?ip={}"),
    "coffee": ("Net.Coffee", "https://ip.net.coffee/api/ipv2/lookup/{}"),
    "clean": ("CleanIP", "https://cleanip.io/{}"),
}
MEDIA = {
    "netflix": ("Netflix", "https://www.netflix.com/title/81280792"),
    "youtube": ("YouTube Premium", "https://www.youtube.com/premium"),
    "chatgpt": ("ChatGPT", "https://chatgpt.com/"),
    "claude": ("Claude", "https://claude.ai/login"),
    "gemini": ("Gemini", "https://gemini.google.com/"),
    "disney": ("Disney+", "https://www.disneyplus.com/"),
    "tiktok": ("TikTok", "https://www.tiktok.com/explore"),
}
EXIT_TIMEOUT = 8
LOON_URL = "loon://on"


def probe_url_value(value):
    """校验可保存的测活链接，并返回原始地址。"""
    if not isinstance(value, str):
        raise ValueError("测活链接需要是文字。")
    value = value.strip()
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ("http", "https") or not parts.hostname
                or parts.username is not None or parts.password is not None
                or parts.fragment or any(ord(ch) < 32 or ch.isspace() for ch in value)):
            raise ValueError
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError
        _node_host(parts.hostname)
    except ValueError:
        raise ValueError("测活链接需要是完整的 HTTP 或 HTTPS 地址。") from None
    return value


def probe_target(value):
    value = probe_url_value(value)
    parts = urlsplit(value)
    port = parts.port or (443 if parts.scheme == "https" else 80)
    return _node_host(parts.hostname), port


# --------------------------- 多后端服务（面板增量模块） ---------------------------
BACKEND_SUFFIX = "-筛选版"
BACKEND_PLACEHOLDERS = ("https://example.com",)


def backend_config_path(data_dir):
    return Path(data_dir) / "substore_panel.json"


def backend_address(value):
    """只接受没有登录信息的 HTTP(S) 后端地址。"""
    if not isinstance(value, str):
        raise ValueError("后端地址需要是文字。")
    value = value.strip().rstrip("/")
    try:
        parts = urlsplit(value)
        if (parts.scheme not in ("http", "https") or not parts.hostname or parts.username is not None
                or parts.password is not None or parts.query or parts.fragment
                or any(ord(ch) < 32 or ch.isspace() for ch in value)):
            raise ValueError
        if parts.port is not None and not 1 <= parts.port <= 65535:
            raise ValueError
    except ValueError:
        raise ValueError("请输入完整的 HTTP 或 HTTPS 后端地址。") from None
    return value


def backend_read_config(path, create=False):
    """仅首次提供一个可编辑的示例。空列表表示用户已主动删除。"""
    if not path.exists():
        values = list(BACKEND_PLACEHOLDERS)
        if create:
            atomic_write(path, json.dumps({"backends": values}, ensure_ascii=False, indent=2) + "\n")
        return values
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        values = data["backends"]
        if not isinstance(values, (str, list)):
            raise ValueError
    except (ValueError, KeyError, TypeError, RecursionError):
        raise ValueError("后端列表格式有误，已保留原配置。请检查 substore_panel.json。") from None
    if isinstance(values, str):
        values = values.splitlines()
    result = []
    for value in values:
        try:
            value = backend_address(value)
        except ValueError:
            raise ValueError("后端列表中有无效地址，已保留原配置。请检查 substore_panel.json。") from None
        if value not in result:
            result.append(value)
    # 旧版固定补齐这三个示例路径。升级只移除这三个固定值，保留其他地址及其顺序。
    legacy = {BACKEND_PLACEHOLDERS[0] + "/" + slot for slot in ("aaa", "bbb", "ccc")}
    if legacy.issubset(result):
        result = [value for value in result if value not in legacy] or list(BACKEND_PLACEHOLDERS)
    if create and result != values:
        atomic_write(path, json.dumps({"backends": result}, ensure_ascii=False, indent=2) + "\n")
    return result


def backend_write_config(path, values):
    clean = []
    for value in values:
        value = backend_address(value)
        if value not in clean:
            clean.append(value)
    atomic_write(path, json.dumps({"backends": clean}, ensure_ascii=False, indent=2) + "\n")
    return clean


def backend_request(url, method="GET", payload=None, timeout=10):
    body = None
    headers = {"Accept": "application/json", "User-Agent": f"EntryCheck/{VERSION}", "Cache-Control": "no-cache"}
    if payload is not None:
        body = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        headers["Content-Type"] = "application/json"
    opener = build_opener(ProxyHandler({}))
    request = Request(url, data=body, headers=headers, method=method)
    with opener.open(request, timeout=timeout) as response:
        status = getattr(response, "status", response.getcode())
        raw = response.read(MAX_BYTES + 1)
        if len(raw) > MAX_BYTES:
            raise ValueError("后端响应超过 8 MiB。")
        return status, dict(response.headers.items()), raw


def backend_json(url, method="GET", payload=None, timeout=10):
    status, headers, raw = backend_request(url, method, payload, timeout)
    if not 200 <= status < 300:
        raise ValueError(f"HTTP {status}")
    try:
        value = json.loads(raw.decode("utf-8")) if raw.strip() else {}
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise ValueError("后端返回格式不是 JSON。") from exc
    # 部分后端即使拒绝写入也会返回 HTTP 200，不能把业务错误计为成功。
    if isinstance(value, dict) and (value.get("success") is False or value.get("ok") is False
                                    or value.get("status") in ("error", "failed", "fail", "failure")
                                    or value.get("error")):
        detail = value.get("error") or value.get("message")
        if isinstance(detail, dict):
            detail = detail.get("message") or detail.get("type")
        raise ValueError(str(detail)[:160] if detail else "后端拒绝了请求。")
    return status, headers, value


def backend_probe(url, timeout=6):
    url = backend_address(url)
    started = time.perf_counter()
    try:
        status, _, _ = backend_request(url, timeout=timeout)
        return {"url": url, "online": 200 <= status < 400, "status": status,
                "ms": round((time.perf_counter() - started) * 1000, 1)}
    except HTTPError as exc:
        return {"url": url, "online": 200 <= exc.code < 400, "status": exc.code,
                "ms": round((time.perf_counter() - started) * 1000, 1)}
    except (OSError, URLError, HTTPException, ValueError) as exc:
        return {"url": url, "online": False, "status": 0,
                "ms": round((time.perf_counter() - started) * 1000, 1), "error": backend_reason(exc)}


def backend_reason(exc):
    """展示错误类型和原因，避免把地址中的参数或整行内容带入提示。"""
    if isinstance(exc, HTTPError):
        return f"HTTP {exc.code} {exc.reason}"
    if isinstance(exc, URLError):
        exc = exc.reason
    if isinstance(exc, (TimeoutError, socket.timeout)):
        return "连接超时"
    message = re.sub(r"\S+://\S+", "（地址已隐藏）", str(exc).strip())
    return type(exc).__name__ + (" · " + message[:160] if message else "")


def _backend_items(payload, keys):
    value = payload
    while isinstance(value, dict):
        for key in keys:
            if key in value:
                value = value[key]
                break
        else:
            if any(key in value for key in ("name", "title", "content", "nodes", "url")):
                return [value]
            if not value:
                return []
            raise ValueError("未找到条目列表。")
    if not isinstance(value, list):
        raise ValueError("条目列表格式有误。")
    return value


def backend_target(name):
    return name if name.endswith(BACKEND_SUFFIX) else name + BACKEND_SUFFIX


def backend_download_url(backend, name, kind):
    path = "/download/collection/" if kind == "组合" else "/download/"
    return backend + path + quote(name, safe="") + "?target=URI"


def _backend_item(item, index, kind, backend):
    if isinstance(item, str):
        name, content, url, count = f"{kind}-{index}", item, "", None
    elif isinstance(item, dict):
        name = str(item.get("name") or item.get("title") or item.get("id") or f"{kind}-{index}")
        content = item.get("content") or item.get("text") or item.get("nodes") or ""
        if isinstance(content, list):
            content = "\n".join(value for value in content if isinstance(value, str))
        if not isinstance(content, str):
            content = ""
        url = item.get("url") or item.get("download") or item.get("link") or ""
        if item.get("source") == "local":
            # 本地条目没有内嵌内容时交给后端读取，不能误用历史远端地址。
            url = ""
        count = item.get("count", item.get("nodeCount", item.get("nodes_count")))
        if not isinstance(count, (int, str)):
            count = None
    else:
        raise ValueError("条目格式有误。")
    if not isinstance(url, str) or len(url.splitlines()) > 1:
        url = ""
    if url and not url.startswith(("http://", "https://")):
        url = backend + "/" + url.lstrip("/")
    if not url:
        # 与原解析器匹配，请求逐行 URI 或其 Base64 表示。
        url = backend_download_url(backend, name, kind)
    return {"name": name, "content": content, "url": url, "count": count, "kind": kind,
            "is_filtered": name.endswith(BACKEND_SUFFIX), "target": backend_target(name)}


def backend_catalog(backend, timeout=10, counts=True):
    backend = backend_address(backend)
    result = {"backend": backend, "subscriptions": [], "collections": [], "warnings": []}
    for key, endpoint, keys in (
            ("subscriptions", "/api/subs", ("subs", "subscriptions", "items", "data")),
            ("collections", "/api/collections", ("collections", "items", "data"))):
        kind = "订阅" if key == "subscriptions" else "组合"
        try:
            _, _, payload = backend_json(backend + endpoint, timeout=timeout)
            rows = _backend_items(payload, keys)
        except Exception as exc:
            result["warnings"].append(kind + "列表 · " + backend_reason(exc))
            continue
        names = set()
        for index, value in enumerate(rows, 1):
            try:
                item = _backend_item(value, index, kind, backend)
                if item["name"] in names:
                    raise ValueError("同名条目重复，已略过。")
                if counts and item["count"] is None and item["content"]:
                    nodes, stats = collect([item["content"]], None)
                    item["count"] = stats["recognized"] if item["is_filtered"] else len(nodes)
                names.add(item["name"])
                result[key].append(item)
            except Exception as exc:
                result["warnings"].append(f"{kind}第 {index} 项 · " + backend_reason(exc))
    # 组合是订阅引用列表。两类来源的逐行结果都存为本地订阅。
    subscriptions = {item["name"] for item in result["subscriptions"]}
    for item in result["subscriptions"] + result["collections"]:
        item["filtered"] = item["target"] in subscriptions
    return result


def backend_item_text(item, timeout):
    if item.get("content"):
        return item["content"]
    return backend_download(item["url"], timeout)


def backend_download(url, timeout):
    status, _, raw = backend_request(url, timeout=max(timeout, 10))
    if not 200 <= status < 300:
        raise ValueError(f"HTTP {status}")
    return raw.decode("utf-8-sig")


def backend_filtered_lines(text):
    """直接勾选筛选版时只还原逐行原文，不测速、不筛选、不去重。"""
    lines = subscription_lines(text)
    if not lines:
        raise ValueError("筛选版没有节点，未写入。")
    for index, line in enumerate(lines, 1):
        try:
            if len(line) > 65536:
                raise ValueError
            lines[index - 1] = parse_node(line)["raw"]
        except (ValueError, OverflowError):
            raise ValueError(f"筛选版第 {index} 条无法解析，未覆盖原内容。") from None
    return lines


def backend_upload(backend, item, content, timeout):
    """Sub-Store 的 POST 只新建，PATCH 会保留未指定的旧字段。"""
    if not isinstance(content, str) or not content.strip():
        raise ValueError("筛选结果为空，未写入。")
    name = backend_target(item["name"])
    # 未指明本地来源或仍在合并远端时，下载会对旧 url 调用 split，忽略本次内容。
    payload = {"name": name, "source": "local", "content": content, "url": "", "mergeSources": ""}
    if item.get("filtered") or (item["kind"] == "订阅" and item["name"] == name):
        backend_json(backend + "/api/sub/" + quote(name, safe=""), "PATCH", payload, timeout=max(timeout, 10))
    else:
        payload["process"] = []
        backend_json(backend + "/api/subs", "POST", payload, timeout=max(timeout, 10))


def backend_verify(backend, item, lines, timeout):
    """独立读回保存的内容，并确认实际下载能解析出节点。"""
    name = item["target"]
    _, _, result = backend_json(backend + "/api/sub/" + quote(name, safe=""), timeout=max(timeout, 10))
    saved = result.get("data", result) if isinstance(result, dict) else None
    if not isinstance(saved, dict) or saved.get("name") != name:
        raise ValueError("未读到同名筛选版。")
    if saved.get("source") != "local" or saved.get("mergeSources") in ("remoteFirst", "localFirst"):
        raise ValueError("读回的订阅未使用独立的本地内容。")
    content = saved.get("content")
    if not isinstance(content, str) or not content.strip():
        raise ValueError("读回的 content 为空或不是文本。")
    stored = content.strip().splitlines()
    if stored != lines:
        raise ValueError(f"读回内容与本次回传不一致（提交 {len(lines)} 条，读回 {len(stored)} 行）。")
    # 下载时后端可能重写 URI 参数或名称，不能与存储原文逐字比较。
    downloaded = backend_download(backend_download_url(backend, name, "订阅"), timeout)
    _, stats = collect([downloaded], None)
    count = stats["recognized"]
    if not count:
        raise ValueError("筛选版下载后可识别节点为 0 条。")
    return {"source": item["name"], "name": name, "kind": item["kind"], "count": count}


def backend_selection(selected):
    """按类型和名称匹配。空选择、缺失选择或同一目标的两份内容均不能触发写入。"""
    if not isinstance(selected, list) or not selected:
        raise ValueError("请先勾选要处理的条目。")
    keys, targets = set(), set()
    for value in selected:
        if not isinstance(value, dict):
            raise ValueError("筛选条目格式有误。")
        kind, name = value.get("kind"), value.get("name")
        if kind not in ("订阅", "组合") or not isinstance(name, str) or not name:
            raise ValueError("筛选条目格式有误。")
        target = backend_target(name)
        if target in targets and (kind, name) not in keys:
            raise ValueError("写入同一筛选版的条目只能勾选其中一个。")
        keys.add((kind, name))
        targets.add(target)
    return keys


def backend_pipeline(backend, args, cancel, notify, selected=None):
    """手动逐条处理。step 是条目阶段，整个任务的 phase 只由面板管理。"""
    send = notify or (lambda **_: None)
    selected_keys = backend_selection(selected)
    catalog = backend_catalog(backend, timeout=max(args.timeout, 10), counts=False)
    by_key = {(item["kind"], item["name"]): item
              for item in catalog["subscriptions"] + catalog["collections"]}
    keys = [key for key in by_key if key in selected_keys] + sorted(selected_keys - by_key.keys())
    warnings = list(catalog["warnings"])
    completed, uploads = [], []
    local_args = argparse.Namespace(timeout=args.timeout, workers=args.workers, jitter=args.jitter,
                                    retry=False, cache=0, baseline=None, probe_url=args.probe_url,
                                    probe_target=args.probe_target)
    detected = failed = 0
    interrupted = False

    def report(step, label, done=0, total=0, ok=0):
        send(step=step, stage=f"{label} {index}/{len(keys)} · {kind} · {name}",
             item=index, items=len(keys), done=done, total=total, ok=ok,
             detected=detected, uploaded=len(uploads), failed=failed, warnings=warnings.copy())

    def progress(**state):
        report("detect", "检测", state["done"], state["total"], state["ok"])

    for index, (kind, name) in enumerate(keys, 1):
        if cancel.is_set():
            break
        stage = "读取"
        report("read", stage)
        try:
            item = by_key.get((kind, name))
            if item is None:
                raise ValueError("当前列表没有这项，请刷新条目。")
            text = backend_item_text(item, args.timeout)
            if cancel.is_set():
                break
            if not text.strip():
                raise ValueError("内容为空，未覆盖筛选版。")
            stage = "解析"
            if item["is_filtered"]:
                lines = backend_filtered_lines(text)
                total = usable = len(lines)
                invalid = 0
            else:
                nodes, stats = collect([text], getattr(args, "pattern", None))
                total, invalid = len(nodes), stats["invalid"]
                if not total:
                    raise ValueError(f"没有可检测的条目（未识别 {invalid} 行），未覆盖筛选版。")
                stage = "检测"
                report("detect", stage, total=total)
                results, _, interrupted = run_checks(nodes, local_args, {}, notify=progress, cancel=cancel)
                if interrupted or cancel.is_set():
                    break
                detected += 1
                good = [(result["ms"], node["raw"]) for node, result in zip(nodes, results)
                        if result and result.get("status") == "ok"]
                if not good:
                    reasons = Counter(r["reason"] for r in results if r and r.get("reason"))
                    detail = "、".join(f"{reason} {n}" for reason, n in reasons.most_common(3))
                    raise ValueError("无可用条目，未覆盖筛选版。" + detail)
                usable = len(good)
                lines = [line for _, line in sorted(good, key=lambda pair: pair[0])]
            stage = "回传"
            report("upload", stage, total, total, usable)
            if cancel.is_set():
                break
            backend_upload(backend, item, "\n".join(lines), args.timeout)
            stage = "读回验证"
            report("verify", stage, total, total, usable)
            uploaded = backend_verify(backend, item, lines, args.timeout)
            uploads.append(uploaded)
            completed.append({"name": name, "kind": kind, "total": total, "usable": usable,
                              "invalid": invalid, "filtered": uploaded["name"], "direct": item["is_filtered"]})
        except Exception as exc:
            failed += 1
            reason = backend_reason(exc)
            if stage == "读回验证":
                reason += "（后端可能已写入，请刷新核对。）"
            elif stage in ("读取", "解析") and name.endswith(BACKEND_SUFFIX):
                reason += "（可勾选原条目重新生成筛选版。）"
            warnings.append(f"{kind} · {name} · {stage}失败 · " + reason)
            report("error", stage + "失败")
    return {"backend": backend, "results": completed, "uploads": uploads, "warnings": warnings,
            "interrupted": interrupted or cancel.is_set(), "items": len(keys),
            "detected": detected, "failed": failed}


def store_url(value):
    """仅在用户主动打开时交给系统，不用此地址发起任何检测。"""
    if not isinstance(value, str):
        raise ValueError("请输入 Sub-Store 链接。")
    value = value.strip()
    if not value:
        return ""
    try:
        p = urlsplit(value)
        if (len(value.encode("utf-8")) <= 8192 and p.scheme in ("https", "http") and p.hostname
                and p.username is None and p.port != 0 and not re.search(r'[\s\x00-\x1f\x7f\\<>"]', value)
                and not re.search(r'%(?![0-9a-fA-F]{2})', value)):
            return value
    except ValueError:
        pass
    raise ValueError("请填写完整的 HTTP 或 HTTPS 地址，不能包含空格或登录信息。")


class ExitRedirect(HTTPRedirectHandler):
    # 不带 cookie、认证或面板来源。跨站跳转只用来识别明确的地区限制页。
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        addr = urlsplit(newurl)
        if (addr.scheme != "https" or addr.hostname != req.host or addr.username is not None
                or addr.port not in (None, 443)):
            return None
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def public_page(url):
    headers = {"User-Agent": f"EntryCheck/{VERSION}", "Accept-Encoding": "identity",
               "Accept-Language": "en-US,en;q=0.8", "Cache-Control": "no-cache"}
    opener = build_opener(ProxyHandler({}), ExitRedirect())
    try:
        response = opener.open(Request(url, headers=headers), timeout=EXIT_TIMEOUT)
    except HTTPError as exc:
        response = exc
    with response:
        dest = response.headers.get("Location") if 300 <= response.code < 400 else response.url
        path = urlsplit(dest or "").path.lower()
        raw = response.read(3 * 1024 * 1024 if response.code == 200 else 65536)
        return response.code, path, raw.decode("utf-8-sig", "replace")


def public_ip(value):
    try:
        addr = ipaddress.ip_address(value) if isinstance(value, str) and "%" not in value else None
        if addr and addr.is_global and not addr.is_multicast:
            return str(addr)
    except ValueError:
        pass
    raise ValueError("无有效公网 IP")


def score_number(value):
    if type(value) in (int, float) and 0 <= value <= 100:
        return value
    if isinstance(value, str) and re.fullmatch(r"\d{1,3}(?:\.\d+)?", value) and float(value) <= 100:
        return float(value)
    raise ValueError("未提供有效评分")


def short_text(value):
    # 站点返回的文本不作为 HTML 使用，也不让地址借地区或组织名绕过遮掩。
    if not isinstance(value, str) or len(value) > 512 or re.search(r"(?:\d+\.){3}\d+|:.*:|https?://", value, re.I | re.S):
        return ""
    return " ".join(value.split())[:80]


def final_card(text):
    """读取 IPFinal 官方公开信息卡的可见文字。绝不向页面嵌入第三方 SVG。"""
    import xml.etree.ElementTree as ET
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError
    try:
        root = ET.fromstring(text)
    except ET.ParseError:
        raise ValueError from None
    if root.tag.split("}")[-1] != "svg":
        raise ValueError
    fields = ["".join(n.itertext()).strip() for n in root.findall(".//{*}text")]
    title = (root.get("aria-label") or root.findtext("{*}title") or "").split(" · ")
    if len(title) < 2 or "纯净度" not in fields:
        raise ValueError
    idx = fields.index("纯净度")
    score = score_number(fields[idx+1])
    if score != score_number(title[-1]):
        raise ValueError
    tags = [s for s in fields[:idx] if s in ("住宅", "机房", "家宽", "移动", "原生", "广播", "数据中心")]
    asn = next((s for s in fields if re.match(r"^AS\d+\b", s)), "")
    return dict(ip=public_ip(title[0]), score=score, metric="纯净度", risk=short_text(fields[idx+2]),
                geo=short_text(" · ".join(title[1:-1])), asn=short_text(asn), kind=" · ".join(tags))


def purity_record(site, text, target=""):
    if site == "final":
        return final_card(text)
    if site == "clean":
        found = re.search(r'''\bdata-score\s*=\s*["'](\d{1,3})["']''', text)
        if not found:
            raise ValueError("页面未公开评分")
        kind = re.search(r'''\bdata-ip-type\s*=\s*["']([^"']{1,40})["']''', text)
        return dict(ip=public_ip(target), score=score_number(found[1]), metric="纯净度",
                    kind=short_text(kind[1]) if kind else "", asn="", geo="", risk="")
    d = json.loads(text)
    ip = public_ip(d.get("ip") or target)
    if target and ip != target:
        raise ValueError("返回地址与查询地址不同")
    risk = d.get("risk") or {}
    network = d.get("network") or d
    geo = d["geo"]["consensus"] if site == "check" else d
    metric, score = {
        "pure": ("风险系数", d.get("fraudScore")), "cdn": ("纯净度", d.get("quality")),
        "coffee": ("信任分", d.get("trust_score")), "check": ("风险分", risk.get("score")),
        "ping": ("风险分", risk.get("score"))
    }[site]
    level = short_text(risk.get("level")).lower()
    level = {"low": "低风险", "medium": "中风险", "moderate": "中风险",
             "high": "高风险", "critical": "极高风险"}.get(level, level)
    flags = d.get("flags") or {}
    typ = d.get("type")
    if isinstance(typ, dict):
        typ = typ.get("type")
    kind = {"hosting": "机房", "datacenter": "机房", "isp": "宽带", "residential": "住宅",
            "mobile": "移动网络"}.get(str(typ).lower(), short_text(typ))
    if d.get("is_datacenter") is True or flags.get("hosting") is True or risk.get("is_datacenter") is True:
        kind = "机房"
    elif d.get("isResidential") is True:
        kind = "住宅"
    elif site == "pure" and d.get("isResidential") is False:
        kind = "非住宅"
    tags = [kind]
    for key in ("vpn", "proxy", "tor"):
        if flags.get(key) is True or any(src.get("is_"+key) is True for src in (d, risk)):
            tags.append("代理" if key == "proxy" else key.upper())
    locations = [geo.get("country_name") or geo.get("country") or geo.get("countryCode"),
                 geo.get("region"), geo.get("city")]
    region = " · ".join(dict.fromkeys(filter(None, map(short_text, locations))))
    org = short_text(network.get("as_org") or network.get("asOrganization") or network.get("org") or d.get("asnName"))
    number = re.fullmatch(r"(?:AS)?(\d{1,10})", str(network.get("asn")), re.I)
    return dict(ip=ip, score=score_number(score), metric=metric, risk=level, geo=region,
                asn=((f"AS{number[1]} " if number else "") + org).strip(), kind=" · ".join(filter(None, tags)))


def media_record(site, code, path, text):
    """只看未登录页面的明确证据。拦截、验证码、仅返回 200 均不能说明已解锁。"""
    import html
    def verdict(status, detail):
        return dict(status=status, detail=detail)
    if code == 451 or re.search(r"/(?:unsupported-country|unsupported-region|not-available)(?:/|$)", path):
        return verdict("受限", "站点返回地区限制")
    if code == 429 or re.search(r"<title[^>]*>\s*(?:just a moment|access denied|captcha|verify you are|"
                                 r"security verification|attention required|robot check)", text, re.I):
        return verdict("失败", f"站点要求验证或限流 · HTTP {code}")
    if re.search(r'"(?:code|error)"\s*:\s*"(?:unsupported_country_region_territory|unsupported_country)"', text):
        return verdict("受限", "不支持当前国家或地区")
    # 排除翻译词典、脚本和其他套餐里的限制说明。
    visible = re.sub(r"<(script|style)\b[^>]*>.*?</\1\s*>", " ", text, flags=re.S | re.I)
    visible = " ".join(html.unescape(re.sub(r"<[^>]+>", " ", visible)).lower().split()).replace("’", "'")
    if re.search(r"(?:unavailable|not (?:yet )?available|isn't (?:yet )?available|not supported) "
                 r"(?:to watch )?(?:where you|in (?:your|this) (?:country|region|location|area))", visible):
        return verdict("受限", "样本片目在当地不可看" if site == "netflix" else "页面明确提示地区限制")
    if code != 200:
        return verdict("失败", f"HTTP {code}，无法判断地区")
    if site == "netflix" and "netflix" in visible and path.rstrip("/").endswith("/title/81280792"):
        flag = re.search(r'"isAvailable"\s*:\s*(true|false)\s*,\s*"isOriginal"\s*:\s*false', text)
        if flag:
            return verdict("解锁" if flag[1] == "true" else "受限", "非自制样本 · 81280792")
    if site == "youtube" and "youtube premium" in visible:
        if re.search(r"premium (?:isn't|is not|isn’t) available in your country", text, re.I):
            return verdict("受限", "当地不提供 Premium")
        region = re.search(r'"(?:GL|INNERTUBE_CONTEXT_GL)"\s*:\s*"([A-Z]{2})"', text)
        if region and re.search(r'get youtube premium|\d[\s\u200b]{0,4}/mo(?:nth)?\b|\d+-month trial for', text, re.I):
            return verdict("解锁", "公开订阅方案 · " + region[1])
    if site == "disney" and "disney+" in visible and re.search(r"subscribe now|\d\s*/mo\b|\d per month", visible):
        return verdict("解锁", "公开套餐页可用")
    if site == "chatgpt" and "chatgpt" in visible:
        location = re.search(r'"country"\s*:\s*"([A-Z]{2})"\s*,\s*"region"\s*:', text)
        if location and re.search(r'"authStatus"\s*:\s*"logged_out"|prompt-textarea|how can i help', text, re.I):
            return verdict("解锁", "访客入口可用 · " + location[1])
    if site == "claude" and "claude" in visible and re.search(r"continue with (?:google|email)|enter your email", visible):
        return verdict("解锁", "登录入口可用")
    if site == "gemini" and "gemini" in visible:
        if re.search(r"try gemini|ask gemini|chat with gemini|start a chat", visible):
            return verdict("解锁", "公开对话入口可用")
        if "sign in" in visible:
            return verdict("失败", "仅返回登录页，无法判断地区")
    if site == "tiktok" and "tiktok" in visible:
        data = re.search(r'<script\b[^>]*\bid="__UNIVERSAL_DATA_FOR_REHYDRATION__"[^>]*>(.*?)</script>', text, re.S)
        if data:
            scope = json.loads(data[1])["__DEFAULT_SCOPE__"]
            explore = scope.get("webapp.explore.categoryList", {})
            categories = explore.get("categoryList")
            if explore.get("statusCode") == 0 and isinstance(categories, list) and categories:
                return verdict("解锁", "公开探索分类可用")
        location = re.search(r'"(?:region|currentRegion)":"([A-Z]{2})"', text)
        if location and re.search(r'"(?:itemList|itemModule|exploreList)"\s*:\s*\[\s*\{', text, re.I):
            return verdict("解锁", "公开探索页 · " + location[1])
    return verdict("失败", "未找到可靠的公开信号")


def check_site(site, target=""):
    try:
        if site in MEDIA:
            return media_record(site, *public_page(MEDIA[site][1]))
        template = PURITY[site][1]
        url = template.format(quote(public_ip(target), safe="")) if "{}" in template else template
        code, _, text = public_page(url)
        if code != 200:
            return dict(status="失败", detail=f"HTTP {code}")
        return dict(status="完成", **purity_record(site, text, target))
    except (TimeoutError, socket.timeout):
        detail = "超时"
    except (URLError, HTTPException, OSError) as exc:
        cause = getattr(exc, "reason", exc)
        detail = ("超时" if isinstance(cause, (TimeoutError, socket.timeout)) else
                  "TLS 验证失败" if isinstance(cause, ssl.SSLError) else
                  "域名解析失败" if isinstance(cause, socket.gaierror) else "连接失败")
    except (KeyError, IndexError, AttributeError, TypeError, ValueError, OverflowError, RecursionError) as exc:
        # 不回显响应正文、原始异常或 URL，避免把出口 IP 显示在错误信息中。
        detail = str(exc) if str(exc) in ("无有效公网 IP", "未提供有效评分", "页面未公开评分",
                                          "返回地址与查询地址不同") else "未识别站点返回"
    return dict(status="失败", detail=detail)


class ExitRun:
    """一站一线程。按截止时间收尾，慢 DNS 和晚到的响应不覆盖超时或下一轮结果。"""
    def __init__(self, mode):
        self.mode = mode
        self.sites = PURITY if mode == "purity" else MEDIA
        self.lock = threading.Lock()
        self.rows = {k: dict(status="等待") for k in self.sites}
        self.stamp = datetime.now().strftime("%H:%M:%S")
        self.running = True

    def snapshot(self):
        with self.lock:
            return dict(mode=self.mode, running=self.running, stamp=self.stamp,
                        rows=[dict(id=k, name=desc[0], lookup="{}" in desc[1], **self.rows[k])
                              for k, desc in self.sites.items()])

    def batch(self, sites, closed, target=""):
        results = queue.Queue()
        deadlines = {}
        timed_out = dict(status="失败", detail=f"超时 · {EXIT_TIMEOUT} 秒")
        def worker(key):
            try:
                result = check_site(key, target)
            except Exception:
                result = dict(status="失败", detail="站点数据异常")
            results.put((key, result, time.monotonic()))
        for key in sites:
            if closed.is_set():
                return
            with self.lock:
                self.rows[key] = dict(status="检测中")
            deadlines[key] = time.monotonic() + EXIT_TIMEOUT
            try:
                threading.Thread(target=worker, args=(key,), daemon=True).start()
            except RuntimeError:
                results.put((key, dict(status="失败", detail="未能启动检测线程"), time.monotonic()))
        while deadlines and not closed.is_set():
            left = max(0., min(deadlines.values()) - time.monotonic())
            try:
                key, result, finished = results.get(timeout=min(.2, left))
            except queue.Empty:
                now = time.monotonic()
                with self.lock:
                    for key in [k for k, end in deadlines.items() if end <= now]:
                        del deadlines[key]
                        self.rows[key] = timed_out
                continue
            if key in deadlines:
                with self.lock:
                    self.rows[key] = result if finished <= deadlines.pop(key) else timed_out

    def run(self, closed):
        try:
            if self.mode == "media":
                self.batch(list(MEDIA), closed)
                return
            # 先让站点各自回显出口。分流时保留每个地址，指定地址的查询优先用 IPFinal。
            direct = [key for key, (_, url) in PURITY.items() if "{}" not in url]
            lookup = [key for key in PURITY if key not in direct]
            self.batch(direct, closed)
            target = next((self.rows[k]["ip"] for k in direct if self.rows[k].get("ip")), "")
            if target:
                self.batch(lookup, closed, target)
            else:
                with self.lock:
                    for key in lookup:
                        self.rows[key] = dict(status="失败", detail="未取得可查询的出口地址")
        finally:
            with self.lock:
                self.running = False


def make_report(nodes, results, stats, baseline, subscriptions, warnings, interrupted):
    counts = Counter()
    rows = []
    reasons = Counter()
    now = datetime.now()
    for n, result in zip(nodes, results):
        flag, region = region_name(n["name"])
        counts[region] += 1
        name = f"{flag} {region} {counts[region]:02d}"
        r = result or {"status": "skip", "reason": "已取消，未完成"}
        row = dict(r, proto=n["proto"], name=name, region=region, original=n["name"], host=n["host"],
                   port=n["port"], network=n["network"], sni=n["sni"] or n["host"],
                   security=n["security"], insecure=n["insecure"])
        if r["status"] == "ok":
            date = datetime.fromtimestamp(r.get("at", now.timestamp())).date()
            label = f'{name} · {r["ms"]:.0f}ms · {date}'
            row["out"] = export_node(n, r["ip"], label)
            if "ms" in baseline:
                row["net"] = round(r["ms"] - baseline["ms"], 2)
        elif r["status"] == "skip":
            row["out"] = export_node(n, None, name)
        else:
            row["raw"] = n["raw"]
            reasons[r["reason"]] += 1
        rows.append(row)
    if stats["invalid"]:
        reasons["解析失败"] = stats["invalid"]
    best = sorted((r for r in rows if r["status"] == "ok"), key=lambda r: r["ms"] + r["delta"])
    for pos, r in enumerate(best[:5], 1):
        r["rank"] = pos
    if interrupted:
        warnings = warnings + ["检测已取消，以下仅展示已完成的结果和未完成标记。"]
    return dict(version=VERSION, date=now.strftime("%Y-%m-%d %H:%M"), rows=rows, stats=stats,
                reasons=dict(reasons), baseline=baseline, subscriptions=subscriptions, warnings=warnings)


def render(report):
    # 防止订阅名称闭合 script 元素；显示数据一律经 DOM 的 textContent 写入。
    data = json.dumps(report, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
    return HTML.replace("@@DATA@@", data.replace("<", r"\u003c").replace(">", r"\u003e").replace("&", r"\u0026"))


HTML = r"""<!doctype html>
<html lang="zh-CN">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1, viewport-fit=cover">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>入口检测 · EntryCheck</title>
<style>
/* 面板与独立报告共享配色。仅使用系统字体和内嵌矢量图。 */
:root{
  color-scheme:light;
  --fg:#15243b;--muted:#60738c;--line:#e6edf5;--blue:#0068d9;--primary:#0875ed;
  --green:#087c49;--yellow:#9b6900;--red:#cf3843;--card:#fff;--fill:#f0f6ff;--soft:#e7f2ff;
  --shadow:0 2px 5px #284d7c04,0 9px 30px #365b8c0b;--round:24px;--gutter:18px;
  --top:env(safe-area-inset-top,0px);--bottom:env(safe-area-inset-bottom,0px)
}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
[hidden]{display:none!important}
html{min-height:100%;background:#f1f5fb;scroll-padding:14px 0 180px}
body{margin:0;min-height:100vh;min-height:100svh;background:linear-gradient(170deg,#e3efff 0,#eff5fd 370px,#f3f6fb 760px);
  color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC","Helvetica Neue",sans-serif;
  font-variant-numeric:tabular-nums;overflow-wrap:anywhere;-webkit-text-size-adjust:100%}
main,.dock,#resultsTop{width:min(100%,680px);margin:0 auto;padding-inline:max(var(--gutter),env(safe-area-inset-left,0px)) max(var(--gutter),env(safe-area-inset-right,0px))}
main{padding-top:calc(27px + var(--top));padding-bottom:30px}
h1,h2,p{margin:0}
h1{font-size:30px;letter-spacing:-.8px;line-height:1.2;font-weight:750}
h2{font-size:18px;line-height:1.35;font-weight:650}
small,.sub,.caption,time{color:var(--muted);font-size:13px}
.caption{line-height:1.65;margin:14px 3px}
.h,.between,.brand,.tools,.actions,.line,label,.primary,.row-link,summary{display:flex;align-items:center;gap:8px}
.between,.row-link,summary{justify-content:space-between}
.card,.stats>div,.empty,article,.sheet{background:var(--card);border-radius:var(--round);box-shadow:var(--shadow)}
svg{flex:none;display:block}
.icon{width:20px;height:20px;fill:none;stroke:currentColor;stroke-width:1.8;stroke-linecap:round;stroke-linejoin:round}
.mark{filter:drop-shadow(0 5px 7px #247bef25)}
button,input,select,textarea{font:inherit;color:var(--fg);border:0;border-radius:13px;background:var(--fill);min-width:0;margin:0;touch-action:manipulation}
button,select{min-height:42px;padding:7px 12px;font-size:14px;font-weight:550}
button,input[type=checkbox],select,summary{cursor:pointer}
button:disabled{cursor:default;opacity:.46}
button:enabled:active,summary:active{opacity:.7}
:focus-visible{outline:3px solid #2483f7;outline-offset:2px}
input[type=search],textarea{width:100%;padding:12px 14px;font-size:16px;line-height:1.45;appearance:none;-webkit-appearance:none}
::placeholder{color:#71849d;opacity:1}
input[type=checkbox]{accent-color:var(--primary);width:20px;height:20px;flex:none}
.link{color:var(--blue);background:transparent;padding:5px 1px;font-weight:500}
.primary{width:100%;justify-content:center;background:var(--primary);color:white;min-height:54px;border-radius:17px;
  font-weight:650;font-size:17px;letter-spacing:.2px;box-shadow:0 6px 15px #1974e52b}
.primary:disabled{box-shadow:none}
.warn,.tip,#notice:not(:empty){background:#fff5d9;color:#825508;padding:14px 16px;font-size:14px;border-radius:17px;line-height:1.55}
.warn{margin:12px 0;white-space:pre-line}
.empty{color:var(--muted);text-align:center;padding:30px 20px;margin:12px 0}
summary{list-style:none;font-weight:500;min-height:52px;font-size:14px}
summary::-webkit-details-marker{display:none}
summary::after,.row-link::after{content:"";flex:none;width:7px;height:7px;margin:0 3px 0 5px;border:solid #98a8be;border-width:2px 2px 0 0;transform:rotate(45deg)}
details[open]>summary::after{transform:rotate(135deg)}
.row-link{background:transparent;text-align:left;border-radius:0;width:100%;min-height:54px;padding:0 2px;font-size:15px;color:var(--fg)}
.row-link span,.sheet summary span{display:flex;align-items:center;gap:11px}
.row-link svg,.sheet summary svg,h2 .icon{color:var(--blue)}
.sheet{padding:0 18px;overflow:hidden}
.sheet>details,.sheet>.row-link:not([hidden])~.row-link{border-top:1px solid var(--line)}
/* 报告概览。三项统计分卡，颜色之外保留文字分类。 */
.report-head{text-align:center;margin:0 0 20px}
.brand{justify-content:center;font-size:16px;font-weight:700;letter-spacing:-.25px}
.report-head h1{margin:12px 0 5px;font-size:28px}
.stats{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:11px}
.stats>div{display:flex;align-items:center;flex-direction:column;padding:18px 3px 15px;gap:5px;font-size:13px;font-weight:500;color:var(--muted);border-radius:21px}
.stats b{color:var(--fg);font-size:clamp(28px,8.6vw,38px);font-weight:700;letter-spacing:-1px;line-height:1.1;overflow-wrap:normal}
#ok,#available,.good{color:var(--green)}
#fail,.bad{color:var(--red)}
#total,#tested{color:var(--blue)}
#parsed{margin:10px 0 0;text-align:center}
.mid{color:var(--yellow)}
.report-info{margin-top:14px}
#base{min-height:54px;font-size:15px}
#base .icon{color:var(--blue)}
#base b{font-size:16px;text-align:right}
#subs:not(:empty){border-top:1px solid var(--line);padding:10px 0}
#subs p,#breakdown p{color:var(--muted);font-size:13px;line-height:1.65;padding:3px 0}
#breakdown{padding-bottom:13px}
#brief{font-size:13px;color:var(--muted)}
.limits{margin:14px 4px 24px}
.list-heading{margin:0 2px 8px}
.list-heading h2{font-size:21px}
.list-heading label{min-height:40px;font-size:14px;color:var(--muted)}
.filters{padding:14px 14px 4px}
#list{margin-top:14px}
.searchbox{position:relative}
.searchbox svg{position:absolute;left:12px;color:#758aa5;pointer-events:none}
#search{padding:11px 12px 11px 39px}
.tools{margin-top:10px;flex-wrap:wrap}
.tools button{flex:1;min-width:90px;padding:6px 5px;color:#304966;min-height:44px}
#proto::after{content:"";display:inline-block;margin:0 0 3px 7px;width:6px;height:6px;border:solid var(--blue);border-width:0 2px 2px 0;transform:rotate(45deg)}
#proto[aria-expanded=true]::after{transform:rotate(225deg);margin-bottom:0}
#proto[aria-expanded=true],#proto.active{color:var(--blue);background:var(--soft)}
#sort::after{content:"↑";margin-left:4px;color:var(--blue)}
#sort.desc::after{content:"↓"}
#protoOptions{display:grid;grid-template-columns:repeat(auto-fit,minmax(90px,1fr));gap:6px;margin-top:9px;padding:7px;background:var(--fill);border-radius:16px}
#protoOptions button{font-size:13px;padding:5px 3px;background:var(--card);min-height:44px}
#protoOptions button[aria-pressed=true]{color:white;background:var(--primary)}
.tools label{font-weight:500;font-size:14px;min-height:40px;gap:6px}
#bulk{font-size:13px;color:var(--muted);flex-wrap:wrap;gap:3px;margin:4px 2px 0}
#bulk .link{min-height:37px;font-size:13px}
#bulk .h{gap:12px}
.region{margin:23px 5px 10px;display:flex;justify-content:space-between;align-items:baseline;font-size:17px;font-weight:650}
.region small{font-weight:450}
article{border-radius:20px;overflow:hidden}
article+article{margin-top:9px}
.line{gap:0;padding:0 16px 0 4px}
.tick{width:42px;align-self:stretch;justify-content:center;flex:none}
.tick input{width:21px;height:21px}
.node{display:flex;flex:1;align-items:center;justify-content:space-between;text-align:left;background:transparent;gap:6px;padding:16px 0}
.node>span:first-child{min-width:0}
.node strong{font-size:16px;font-weight:650}
.meta{display:flex;flex-wrap:wrap;align-items:center;gap:5px;margin-top:6px}
.tag{color:#1263bd;background:#e8f3ff;border-radius:30px;padding:2px 8px;font-size:11px;line-height:1.5;letter-spacing:.1px;font-weight:650}
.rank{background:#e0f8ed;color:var(--green)}
.grey{background:#eff2f6;color:#596a82}
.speed{text-align:right;font-size:17px;font-weight:650;white-space:nowrap;max-width:48%}
.speed small{display:block;font-size:12px;font-weight:400;margin-top:4px;white-space:normal}
.more{margin:0 16px;padding:12px 0 16px;color:#536983;border-top:1px solid var(--line);font-size:14px}
.more p{padding:3px 0}
.more button{width:100%;margin-top:12px;color:var(--blue)}
#clip{font-size:14px}
#version{text-align:center;margin-bottom:0}
/* 底栏保留完整复制和导出操作，键盘或横屏占用高度时可滚动。 */
footer{position:sticky;bottom:0;z-index:2;background:rgba(255,255,255,.96);border-top:1px solid #dfebfa;
  box-shadow:0 -5px 18px #284d7c09;-webkit-backdrop-filter:blur(18px);backdrop-filter:blur(18px)}
.dock{padding-top:10px;padding-bottom:calc(10px + var(--bottom));max-height:70vh;max-height:70dvh;overflow:auto}
#count{font-size:13px;text-align:center;color:var(--muted);padding-bottom:8px}
#notice:not(:empty){padding:9px 12px;margin-bottom:9px;font-size:13px;max-height:16vh;overflow:auto}
#manual{padding:9px 12px 12px;background:var(--fill);border-radius:15px;margin-bottom:8px}
#manual textarea{height:75px;background:white;display:block;margin-top:4px}
#manual a{color:var(--blue);font-size:14px}
#copyOK{min-height:49px;border-radius:15px;box-shadow:none}
.exports{margin-top:8px}
.exports>*{flex:1;min-width:0;font-size:14px;padding:7px 4px}
#copyFail,#export{background:var(--soft);color:var(--blue)}
#format{font-weight:500;text-align:center;flex:1.05}
@media(max-width:370px){
  :root{--gutter:13px;--round:20px}
  .stats{gap:8px}.stats>div{border-radius:17px}
  .tools{gap:5px}.tools button{min-width:78px;padding:4px;font-size:13px}
  #protoOptions{grid-template-columns:repeat(3,minmax(0,1fr))}
  .tools label,.exports>*{font-size:13px}.exports{gap:5px}
  .line{padding-right:11px}.tick{width:35px}.node strong,.speed{font-size:15px}
  .filters{padding:11px 10px 4px}.sheet{padding:0 14px}
  .tag{padding:2px 6px}.speed small{font-size:11px}
}
@media(max-height:500px){footer{position:static}.dock{max-height:none}}
@media(prefers-reduced-motion:reduce){*,*::before,*::after{transition:none!important}}
/* PANEL_STYLE */
</style>
</head>
<body>
<!-- EntryCheck 自绘标志，圆弧上的两个端点代表入口，中心勾表示核验。 -->
<svg width="0" height="0" style="position:absolute;overflow:hidden" aria-hidden="true" focusable="false" xmlns="http://www.w3.org/2000/svg">
<defs>
  <linearGradient id="ocean" x1="0" y1="0" x2=".7" y2="1">
    <stop stop-color="#48bdff"/><stop offset=".62" stop-color="#1687f8"/><stop offset="1" stop-color="#0960e4"/>
  </linearGradient>
  <symbol id="ec-mark" viewBox="0 0 72 72">
    <path fill="url(#ocean)" d="M36 1C18 1 11 1 5 9C1 14 1 22 1 36S1 58 5 63C11 71 18 71 36 71S61 71 67 63C71 58 71 50 71 36S71 14 67 9C61 1 54 1 36 1Z"/>
    <g fill="none" stroke-linecap="round" stroke-linejoin="round">
      <path stroke="#fff" stroke-opacity=".79" stroke-width="4" d="M15 39a21 21 0 0 1 31-21M57 33a21 21 0 0 1-31 21"/>
      <path stroke="#fff" stroke-width="5.4" d="m25 35 8 8 18-19"/>
    </g>
    <circle cx="15" cy="39" r="4.3" fill="#fff"/><circle cx="57" cy="33" r="4.3" fill="#cafff2"/>
  </symbol>
</defs>
</svg>
<!-- PANEL_FORM -->
<main id="report">
<header class="report-head">
  <div class="brand"><svg class="mark" width="30" height="30" aria-hidden="true"><use href="#ec-mark"/></svg>EntryCheck</div>
  <h1>节点检测报告</h1>
  <time id="date"></time>
</header>
<div class="stats">
  <div><b id="ok">–</b>可用</div><div><b id="fail">–</b>已剔除</div><div><b id="total">–</b>总数</div>
</div>
<p id="parsed" class="sub"></p>
<div id="alerts" role="alert"></div>
<section class="sheet report-info" aria-label="检测详情">
  <div class="between" id="base"><span class="h"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 18a10 10 0 1 1 18 0M12 14l5-6M5 12h1m6-7v1m6 6h1"/><circle cx="12" cy="14" r="1.6"/></svg>直连基准</span><b id="direct">–</b></div>
  <div id="subs"></div>
  <details><summary id="brief">检测详情</summary><div id="breakdown"></div></details>
</section>
<p class="caption limits">TCP+TLS 通的是节点入口，不等于代理本身可用。结果只代表当前网络环境。未测节点默认不勾选，可手动勾选后用「导出勾选项」保留原文或 Base64。</p>
<div class="list-heading between"><h2>节点列表</h2><label><input id="groupByRegion" type="checkbox">按地区分组</label></div>
<section class="card filters" aria-label="搜索与筛选">
  <label class="searchbox"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10" cy="10" r="6.7"/><path d="m15 15 6 6"/></svg>
    <input id="search" type="search" autocomplete="off" placeholder="搜索地区、节点原名或主机" aria-label="搜索地区、节点原名或主机">
  </label>
  <div class="tools">
    <button id="proto" type="button" aria-expanded="false" aria-controls="protoOptions">全部协议</button>
    <button id="sort" type="button">延迟升序</button>
    <label><input id="only" type="checkbox">只看可用</label>
  </div>
  <div id="protoOptions" role="group" aria-label="筛选协议" hidden></div>
  <div id="bulk" class="between"><span id="shown" role="status"></span><div class="h">
    <button class="link" id="choose">仅选当前可用</button>
    <button class="link" id="chooseSkip">仅选当前未测</button>
    <button class="link" id="clear">清空</button>
  </div></div>
</section>
<div id="list"><p class="empty">正在读取本地报告。若一直停在这里，请用 a-Shell 的 internalbrowser 打开，确认已允许 JavaScript。</p></div>
<p class="caption">推荐按平均延迟与两次差值之和取前 5 名。报告含节点凭据，请勿转发。</p>
<button class="link" id="clip">检查剪贴板中的订阅链接</button><p class="sub" id="clipHint"></p>
<p class="caption" id="version"></p>
</main>
<footer><div class="dock">
<div id="notice" role="status" aria-live="polite"></div>
<div id="manual" hidden>
<div class="between"><a id="download" download>保存到文件</a><button id="close" class="link">收起</button></div>
<textarea readonly id="output" spellcheck="false" aria-label="导出内容，长按全选复制"></textarea>
</div>
<p id="count"></p>
<button id="copyOK" class="primary"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="8" width="13" height="14" rx="3"/><path d="M5 16a2.5 2.5 0 0 1-2.5-2.5v-9A2.5 2.5 0 0 1 5 2h8a2.5 2.5 0 0 1 2.5 2.5"/></svg>复制可用订阅</button>
<div class="actions exports">
  <button id="copyFail">复制失败名单</button>
  <select id="format" aria-label="导出格式"><option value="base64">Base64</option><option value="raw">节点原文</option><option value="loon">Loon</option><option value="clash">Clash YAML</option><option value="sing">sing-box</option></select>
  <button id="export">导出勾选项</button>
</div>
</div></footer>
<!-- PANEL_END -->
<script type="application/json" id="data">@@DATA@@</script>
<script>
"use strict";
const $ = id => document.getElementById(id);
function el(tag, text, cls) {
  const a = document.createElement(tag);
  if (text !== undefined) a.textContent = text;
  if (cls) a.className = cls;
  return a;
}
function formatRows(rows, fmt) {
  const key = fmt === "base64" ? "raw" : fmt;
  const good = [], skipped = new Set();
  for (const r of rows) {
    if (r.out[key] == null) skipped.add(r.out.errors[key] || "不支持该格式");
    else good.push(r.out[key]);
  }
  let text = "";
  if (good.length) {
    if (fmt === "clash") text = "proxies:\n" + good.map(o => "  - " + JSON.stringify(o)).join("\n");
    else if (fmt === "sing") text = JSON.stringify({outbounds:good}, null, 2);
    else text = good.join("\n");
    if (fmt === "base64") {
      const bytes = new TextEncoder().encode(text);
      let bin = "";
      for (let i=0; i<bytes.length; i+=8192) bin += String.fromCharCode(...bytes.subarray(i,i+8192));
      text = btoa(bin);
    }
  }
  const warning = skipped.size ? "跳过 " + (rows.length-good.length) + " 项（" + [...skipped].join("、") + "），可改用节点原文。" : "";
  return {text, warning, size:good.length};
}
let blobURL;
function manual(text, file) {
  $("manual").hidden = false;
  $("output").value = text;
  if (blobURL) URL.revokeObjectURL(blobURL);
  blobURL = URL.createObjectURL(new Blob([text], {type:"text/plain;charset=utf-8"}));
  $("download").href = blobURL;
  $("download").download = file;
  $("output").focus();
  $("output").select();
}
function closeOutput() {
  $("manual").hidden = true;
  $("output").value = "";
  if (blobURL) URL.revokeObjectURL(blobURL);
  blobURL = null;
}
async function copy(text, file, note="") {
  closeOutput();
  if (!text) { $("notice").textContent = note || "暂无可复制内容"; return; }
  try {
    await navigator.clipboard.writeText(text);
    $("notice").textContent = "已复制。" + note;
  } catch (_) {
    $("notice").textContent = "系统限制自动复制，请长按全选复制。" + note;
    manual(text, file);
  }
}
// 自建 WKWebView 中直接展开协议选项，不依赖系统选择器弹窗。
function showProtocols(open) {
  $("protoOptions").hidden = !open;
  $("proto").setAttribute("aria-expanded", String(open));
  if (open) $("protoOptions").scrollIntoView({block:"nearest"});
}
$("proto").onclick = () => showProtocols($("protoOptions").hidden);
document.addEventListener("click", e => {
  if (!$("protoOptions").hidden && !e.target.closest("#proto,#protoOptions")) showProtocols(false);
});
document.addEventListener("keydown", e => {
  if (e.key === "Escape" && !$("protoOptions").hidden) {
    showProtocols(false);
    $("proto").focus();
  }
});
function start(d) {
  closeOutput();
  for (const id of ["alerts","breakdown","subs","notice","clipHint"]) $(id).replaceChildren();
  showProtocols(false);
  $("protoOptions").replaceChildren();
  $("only").checked = $("groupByRegion").checked = false;
  $("search").value = "";
  let proto = "", descending = false;
  $("format").value = "base64";
  const rows = d.rows, s = d.stats;
  const ok = rows.filter(r => r.status === "ok"), failed = rows.filter(r => r.status === "fail");
  const skipped = rows.length-ok.length-failed.length;
  const ms = t => t.toFixed(1) + " ms";
  const add = (id, text) => $(id).append(el("p", text));
  $("date").textContent = d.date;
  $("version").textContent = "EntryCheck " + d.version + " · 本地静态报告";
  $("ok").textContent = ok.length;
  $("fail").textContent = failed.length + s.invalid;
  $("total").textContent = rows.length + s.invalid;
  $("direct").textContent = d.baseline.ms == null ? "— · " + d.baseline.reason : ms(d.baseline.ms);
  const recognized = s.recognized ?? (rows.length + s.filtered + s.duplicated);
  $("parsed").textContent = "识别 " + recognized + " 行 · 未识别 " + s.invalid + " 行 · 未测 " + skipped + " 个";
  $("brief").textContent = "检测详情 · 过滤 " + s.filtered + " · 去重 " + s.duplicated;
  add("breakdown", "识别按过滤、去重前成功解析的行数统计。未测不计入可用或已剔除。");
  for (const w of d.warnings) $("alerts").append(el("p", w, "warn"));
  if (s.invalid) add("breakdown", "无法解析的行已计入总数及剔除数，不能复测或导出。");
  for (const [why, count] of Object.entries(d.reasons)) add("breakdown", why + "  " + count);
  add("breakdown","缓存命中 " + rows.filter(r=>r.cached).length + " · 净开销为节点均值减直连基准，可为负数。");
  for (const h of d.subscriptions) {
    let left = "未知", expiry = "未知";
    if (h.remaining != null) left = (h.remaining/1073741824).toFixed(2) + " GiB";
    if (h.expire != null) expiry = new Date(h.expire*1000).toLocaleString("zh-CN");
    add("subs", "订阅 " + h.index + " · 剩余 " + left + " · 到期 " + expiry);
  }
  const protocols = [...new Set(rows.map(r=>r.proto))].sort();
  for (const value of ["", ...protocols]) {
    const option = el("button", value ? value.toUpperCase() : "全部协议");
    option.type = "button";
    option.value = value;
    option.onclick = () => {
      proto = value;
      showProtocols(false);
      $("proto").focus({preventScroll:true});
      draw();
    };
    $("protoOptions").append(option);
  }
  const selected = new Set(ok), expanded = new Set();
  const selectedOK = () => ok.filter(r=>selected.has(r));
  $("chooseSkip").hidden = !skipped;
  let visible = [];
  function count() {
    const hidden = selected.size - visible.filter(r=>selected.has(r)).length;
    const available = selectedOK().length;
    $("shown").textContent = "显示 " + visible.length + " / " + rows.length;
    $("count").textContent = "已选可用 " + available + " · 未测 " + (selected.size-available) +
      (hidden ? "（含隐藏 " + hidden + "）" : "") + " · 失败名单 " + failed.length;
    $("copyOK").disabled = !available;
    $("export").disabled = !selected.size;
    $("copyFail").disabled = !failed.length;
    $("choose").disabled = !visible.some(r=>r.status==="ok");
    $("chooseSkip").disabled = !visible.some(r=>r.status==="skip");
  }
  function details(r) {
    const box = el("div", undefined, "more");
    const line = text => box.append(el("p", text));
    line("原名　" + r.original);
    line("主机　" + r.host + "　端口 " + r.port);
    line("协议　" + r.proto.toUpperCase() + " / " + r.network);
    line("TLS　" + (r.security==="none" ? "关闭，仅测 TCP" : r.security.toUpperCase() + " · SNI " + r.sni));
    if (r.security==="reality") line("仅探测普通 TLS，不验证 REALITY。");
    if (r.insecure) line("原配置允许跳过证书验证，检测仍验证证书。");
    if (r.ip) {
      line("最快 IP　" + r.ip);
      line("两轮　" + r.samples.map(ms).join(" / ") + "　差值 " + ms(r.delta));
      line("净开销　" + (r.net == null ? "无基准" : ms(r.net)));
    }
    if (r.cached) line("缓存　" + new Date(r.at*1000).toLocaleString("zh-CN"));
    if (r.reason) line((r.status==="fail" ? "失败原因　" : "未测原因　") + r.reason);
    const button = el("button", "复制此节点");
    button.onclick = () => copy(r.out ? r.out.raw : r.raw, "node.txt");
    box.append(button);
    return box;
  }
  function item(r) {
    const article = el("article"), line = el("div", undefined, "line");
    const label = el("label", undefined, "tick"), cb = el("input");
    cb.type = "checkbox";
    cb.checked = selected.has(r);
    cb.disabled = r.status !== "ok" && r.status !== "skip";
    cb.setAttribute("aria-label", "勾选 " + r.name);
    cb.onchange = () => { cb.checked ? selected.add(r) : selected.delete(r); count(); closeOutput(); $("notice").textContent=""; };
    label.append(cb);
    const button = el("button", undefined, "node"), left = el("span"), meta = el("span", undefined, "meta");
    left.append(el("strong", r.name));
    meta.append(el("span", r.proto.toUpperCase(), "tag"));
    if (r.rank) meta.append(el("span","推荐 " + r.rank, "tag rank"));
    if (r.cached) meta.append(el("span","缓存","tag grey"));
    left.append(meta);
    const speed = el("span", undefined, "speed");
    if (r.status==="ok") {
      speed.append(el("span", ms(r.ms), r.ms<200 ? "good" : r.ms<500 ? "mid" : "bad"));
      if (r.net != null) speed.append(el("small", "净 " + ms(r.net)));
    } else {
      speed.append(el("span", r.status==="fail" ? "失败" : "未测", r.status==="fail" ? "bad" : "sub"));
      speed.append(el("small",r.reason));
    }
    button.append(left, speed);
    line.append(label, button);
    article.append(line);
    let box;
    function expand() {
      const on = expanded.has(r);
      button.setAttribute("aria-expanded", String(on));
      if (on && !box) { box = details(r); article.append(box); }
      if (box) box.hidden = !on;
    }
    button.onclick = () => { expanded.has(r) ? expanded.delete(r) : expanded.add(r); expand(); };
    expand();
    return article;
  }
  function draw() {
    const query = $("search").value.trim().toLowerCase();
    $("proto").textContent = proto ? proto.toUpperCase() : "全部协议";
    $("proto").classList.toggle("active", !!proto);
    for (const option of $("protoOptions").children) option.setAttribute("aria-pressed",String(option.value===proto));
    $("sort").textContent = descending ? "延迟降序" : "延迟升序";
    $("sort").classList.toggle("desc", descending);
    $("sort").title = descending ? "切换为延迟升序" : "切换为延迟降序";
    visible = rows.filter(r => (!$("only").checked || r.status==="ok") && (!proto || r.proto===proto)
      && [r.name,r.original,r.host,r.region].join(" ").toLowerCase().includes(query));
    // 两种方向都把没有延迟的失败、未测项放在末尾，保留同值项的原始次序。
    visible.sort((a,b) => {
      if (a.ms == null || b.ms == null) return Number(a.ms == null) - Number(b.ms == null);
      return descending ? b.ms-a.ms : a.ms-b.ms;
    });
    const grouped = $("groupByRegion").checked;
    const groups = new Map(), frag = document.createDocumentFragment();
    for (const r of visible) {
      const key = grouped ? r.region : "";
      if (!groups.has(key)) groups.set(key, []);
      groups.get(key).push(r);
    }
    for (const [region, group] of groups) {
      if (region) {
        const title = el("div",region,"region");
        title.append(el("small", group.length+" 个"));
        frag.append(title);
      }
      const card = el("div",undefined,"group");
      for (const r of group) card.append(item(r));
      frag.append(card);
    }
    if (!visible.length) frag.append(el("p",rows.length ? "没有匹配项，请调整筛选条件。" : "没有可列出的节点，请检查输入和过滤规则，或改为粘贴节点原文。","empty"));
    $("list").replaceChildren(frag);
    count();
  }
  $("search").oninput = draw;
  $("only").onchange = $("groupByRegion").onchange = draw;
  $("sort").onclick = () => { descending = !descending; draw(); };
  function choose(items) {
    closeOutput();
    $("notice").textContent = "";
    selected.clear();
    for (const r of items) selected.add(r);
    draw();
  }
  $("choose").onclick = () => choose(visible.filter(r=>r.status==="ok"));
  $("chooseSkip").onclick = () => choose(visible.filter(r=>r.status==="skip"));
  $("clear").onclick = () => choose([]);
  $("copyOK").onclick = () => {
    const items = selectedOK();
    const note = items.length < selected.size ? "仅复制已选可用节点。要包含未测节点，请用「导出勾选项」。" : "";
    return copy(formatRows(items,"base64").text, "subscription.txt", note);
  };
  $("copyFail").onclick = () => copy(failed.map(r=>r.raw).join("\n"), "待复活.txt");
  $("export").onclick = () => {
    const fmt = $("format").value, result = formatRows(rows.filter(r=>selected.has(r)),fmt);
    const ext = {clash:"yaml",sing:"json",loon:"list"}[fmt] || "txt";
    closeOutput();
    $("notice").textContent = "已生成 " + result.size + " 项。长按复制或保存。" + result.warning;
    if (result.text) manual(result.text,"EntryCheck-" + fmt + "." + ext);
  };
  $("format").onchange = () => { closeOutput(); $("notice").textContent=""; };
  $("close").onclick = () => { closeOutput(); $("notice").textContent=""; };
  $("clip").onclick = async () => {
    let hint;
    try {
      const text = await navigator.clipboard.readText();
      hint = /^https:\/\/\S+$/mi.test(text.trim()) ? "发现可能的订阅链接。回到 a-Shell 运行 --paste，粘贴后另起一行输入 . 完成。" : "未识别到 HTTPS 订阅链接。";
    } catch (_) { hint = "当前浏览器未授权读取。可在 a-Shell 中用 --paste 手动粘贴。"; }
    $("clipHint").textContent = hint;
  };
  draw();
}
if ($("data").textContent) {
  try { start(JSON.parse($("data").textContent)); }
  catch (_) { $("list").textContent = "报告读取失败，请使用 a-Shell 重新生成并在内置浏览器打开。"; }
}
</script>
<!-- PANEL_SCRIPT -->
</body></html>
"""


# 静态报告不附带表单、联网权限或回环地址。面板和报告共享列表与导出逻辑。
def panel_page(mobile=False):
    script = (PANEL_MOBILE if mobile else "") + PANEL_SCRIPT
    return (HTML.replace("default-src 'none';", "default-src 'none'; connect-src 'self'; img-src data:;")
            .replace("<title>入口检测", '<link rel="icon" href="data:,"><title>节点检测')
            .replace("/* PANEL_STYLE */", PANEL_STYLE + BACKEND_STYLE)
            .replace('<time id="date"></time>', '<time id="date"></time><span id="outcome"></span>')
            .replace("<!-- PANEL_FORM -->", PANEL_FORM).replace("<!-- PANEL_END -->", "</div>")
            .replace("<!-- EXIT_TOOLS -->", EXIT_TOOLS)
            .replace("<!-- BACKEND_TOOLS -->", BACKEND_TOOLS)
            .replace("@@DATA@@", "").replace("<!-- PANEL_SCRIPT -->", script + PROBE_SCRIPT + BACKEND_SCRIPT))


EXIT_TOOLS = r"""
<section id="outlets" class="card" aria-labelledby="exitTitle">
  <div class="between">
    <h2 class="h" id="exitTitle"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><ellipse cx="12" cy="12" rx="4" ry="9.5"/><path d="M3 9h18M3 15h18"/></svg>出口检测</h2>
    <label class="switch">遮掩 IP<input type="checkbox" role="switch" id="maskIp" checked></label>
  </div>
  <p class="route">先开启 Loon 并选好节点，可直接检测当前出口。</p>
  <div class="actions probeBtns">
    <button id="purityBtn">纯净度检测</button>
    <button id="mediaBtn">媒体解锁检测</button>
  </div>
  <p id="exitMsg" role="status" hidden></p>
  <button id="resumeTools" class="link" hidden>重新获取出口结果</button>
  <details id="purityBox" hidden>
    <summary>纯净度<span id="purityTime"></span></summary>
    <p class="sub" id="ipSummary"></p>
    <div id="purityRows"></div>
    <p class="sub">纯净度、信任分越高越好，风险分、风险系数越低越好。各站标准不同，缺失项不推算。</p>
  </details>
  <details id="mediaBox" hidden>
    <summary>媒体解锁<span id="mediaTime"></span></summary>
    <p class="sub">解锁仅表示公开页面有可用信号。未验证登录、付费、实际播放或对话。分流时各站出口可能不同。</p>
    <div id="mediaRows"></div>
  </details>
</section>
"""


PANEL_STYLE = r"""
/* 首页和进行中的检测共用居中的品牌区。状态点只表示本机服务状态。 */
#panel{max-width:586px;padding-top:var(--top);padding-bottom:calc(28px + var(--bottom))}
.hero{position:relative;text-align:center;padding:30px 0 24px}
#exit{position:absolute;right:2px;top:6px;min-height:40px;font-size:13px;font-weight:450;color:#547294}
.hero .mark{width:66px;height:66px;margin:auto}
.hero h1{margin:10px 0 4px;letter-spacing:-1.35px;font-size:34px;line-height:1.15}
.service{display:flex;align-items:center;justify-content:center;gap:7px;min-height:22px;font-size:13px;color:#47617e;font-weight:500}
#heading{display:flex;align-items:center;gap:7px}
#heading::before{content:"";height:8px;width:8px;border-radius:100%;background:#21b66c;box-shadow:0 0 0 3px #21b66c17}
#heading[data-state="waiting"]::before{background:#8fa2bb;box-shadow:none}
#heading[data-state="offline"]::before{background:#e49a13;box-shadow:none}
#release{font-size:12px;font-weight:450}
#release:not(:empty)::before{content:"·";margin-right:7px}
.subtitle{font-size:13px;color:#617895;margin-top:3px}
#panel fieldset{border:0;padding:0;margin:0;min-width:0}
#panel .card{padding:19px 20px 6px;margin-bottom:16px}
#panel h2,#panel h2 label{display:flex;align-items:center;gap:9px;font-size:18px;line-height:1.4;font-weight:650}
#panel h2 .icon{width:21px;height:21px}
.title-row{min-height:26px;margin-bottom:15px}
.title-row small{font-size:12px}
#erase{font-size:14px;margin:-8px 0}
#source{display:block;resize:vertical;min-height:90px;height:clamp(100px,12.3vh,138px);border-radius:16px;padding:14px;line-height:1.5}
.pills{flex-wrap:wrap;gap:10px;margin:12px 0 15px}
.pills button{display:flex;align-items:center;justify-content:center;gap:6px;color:var(--blue);background:var(--soft);border-radius:30px;padding:7px 15px;font-size:14px;font-weight:550}
.pills .icon{width:17px;height:17px}
.switch{justify-content:space-between;font-size:15px;font-weight:500;min-height:51px;border-top:1px solid var(--line);cursor:pointer}
.switch small{margin-left:6px;font-weight:400;font-size:12px}
.switch input{-webkit-appearance:none;appearance:none;position:relative;width:48px;height:29px;border-radius:28px;background:#dfe5ee;transition:background .16s}
.switch input:checked{background:#30c562}
.switch input::before{content:"";position:absolute;top:2px;left:2px;width:25px;height:25px;border-radius:50%;background:white;box-shadow:0 1px 4px #122b5538;transition:transform .16s}
.switch input:checked::before{transform:translateX(19px)}
#forget,#forget svg{color:var(--red)}
#numbers{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:10px;margin-bottom:14px}
#numbers label{flex-direction:column;gap:1px;justify-content:center;min-width:0;background:var(--fill);border-radius:15px;padding:9px 3px 7px;font-size:13px;color:#546c89}
#numbers input{width:100%;text-align:center;font-size:21px;line-height:1.35;font-weight:650;background:none;min-height:31px;padding:0;border-radius:7px;-moz-appearance:textfield;appearance:textfield}
#numbers input::-webkit-inner-spin-button,#numbers input::-webkit-outer-spin-button{-webkit-appearance:none;margin:0}
.probe-row{display:flex;align-items:center;gap:8px;min-height:51px;border-top:1px solid var(--line);font-size:14px;font-weight:500}.probe-row span{flex:0 0 auto}.probe-row input{flex:1;min-width:0;height:36px;border:1px solid var(--line);border-radius:10px;padding:6px 9px;background:#fff;color:var(--fg);font:12px ui-monospace,monospace}.probe-row button{flex:0 0 auto;padding:5px 3px;font-size:13px}
#numbers input:invalid{box-shadow:inset 0 0 0 1px var(--red)}
.tip{display:flex;align-items:flex-start;gap:10px;margin:0 0 16px;color:#765116;background:#fff5dc}
.tip .icon{color:#b9770b;margin-top:1px}
.tip strong{font-weight:650}
#begin .icon{width:22px;height:22px}
#panel .secondary{margin-top:20px}
#panel .secondary summary{font-size:15px;min-height:54px;padding:0 2px}
.guide{font-size:14px;color:#526782;line-height:1.65;padding:0 2px 17px}
.guide p+p{margin-top:9px}
#panel .caption{font-size:12px;text-align:center}
#reconnect{margin-bottom:18px}
#panel #live{padding:25px 20px}
#stage{font-size:17px;font-weight:650}
#percent{font-size:19px;font-weight:650;color:var(--blue)}
#live .stats{gap:0;margin:24px -8px 18px}
#live .stats>div{padding:0;box-shadow:none;border-radius:0}
#live .stats>div+div{border-left:1px solid var(--line)}
#progress{height:9px;background:#e6effa;overflow:hidden;border-radius:10px;margin-top:15px}
#bar{width:0;height:100%;border-radius:inherit;background:var(--primary);transition:width .2s ease-out}
#counts{text-align:center;padding-top:15px;border-top:1px solid var(--line)}
#failures:not(:empty){margin-top:10px;font-size:14px;text-align:center;color:#ab5627}
#cancel{display:flex;align-items:center;justify-content:center;gap:7px;color:#c23441;background:#fff0f0;width:100%;margin-top:21px;min-height:49px;border-radius:15px;font-size:16px}
#busyHint{font-size:14px;margin:16px 0;text-align:center;color:var(--muted)}
#resultsTop{padding-top:calc(6px + var(--top));flex-wrap:wrap;gap:3px}
#reportView #report{padding-top:10px}
#back{gap:3px}
#back .icon{width:17px;height:17px}
#reportView #clip,#reportView #clipHint{display:none}
/* 首页出口检测与报告页应用入口共用确认对话框。 */
#outcome{font-size:12px;color:var(--green);margin-left:8px}
.appLinks{gap:7px}
.appLinks button{color:var(--blue);white-space:nowrap;padding:7px 10px;background:transparent;font-size:14px}
.storeLink{gap:0;border-radius:14px;background:#ffffffd9}
#openStore{padding-right:6px}
#editStore{padding:5px 9px;position:relative}
#editStore:before{content:"";position:absolute;left:0;top:12px;height:18px;border-left:1px solid #d4e4f5}
#editStore .icon{width:17px;height:17px}
#openLoon{background:var(--primary);color:white;display:flex;align-items:center;gap:3px}
#openLoon .icon{width:16px;height:16px}
#panel #outlets{padding-block:10px 13px}
#outlets .switch{min-height:34px;font-size:13px;gap:7px;margin:0;border:0;color:var(--muted)}
#outlets .switch input{transform:scale(.85);transform-origin:right center}
#outlets h2 .icon{width:21px;height:21px}
.route{font-size:13px;line-height:1.5;color:#526782;margin:2px 0 10px}
#toolMsg,#toolText{font-size:14px;line-height:1.6;color:#4b617d;margin:7px 0 12px}
.probeBtns button,#toolDialog .actions button{flex:1;min-height:44px;color:var(--blue);background:var(--soft)}
#toolMsg:empty,#toolError:empty{display:none}
#toolError{margin:10px 0 0;color:#945409;font-size:13px}
#toolMsg,#exitMsg{margin:8px 0 0;flex:0 0 100%;color:#825508;font-size:13px;background:#fff5d9;border-radius:12px;padding:9px 12px}
#outlets details{border-top:1px solid var(--line);margin-top:14px}
#outlets summary{font-size:16px;font-weight:650}
#outlets summary span{margin-left:auto;color:var(--muted);font-size:12px;font-weight:450}
#outlets .sub{margin-bottom:9px;line-height:1.6}
#outlets details p:last-child{margin:9px 0 0}
.checkRow{padding:12px 0;font-size:14px}
.checkRow+.checkRow{border-top:1px solid var(--line)}
.checkRow p{font-size:13px;line-height:1.55;margin:4px 0 0;color:#526986}
.checkRow b{font-size:15px}
.checkRow .score{font-weight:600;font-size:13px;color:var(--blue)}
.checkRow .score b{font-size:20px;margin-left:6px;font-weight:700}
.checkRow .outIp{font-family:ui-monospace,monospace;color:var(--fg)}
.checkRow .outIp span{margin-left:7px;font-family:-apple-system,sans-serif;color:var(--muted);font-size:12px}
#ipFinal{border-radius:17px;background:linear-gradient(125deg,#e4f1ff,#eff8ff);padding:14px 15px 16px;margin:4px 0 3px}
#ipFinal+.checkRow{border-top:none}
#ipFinal .score b{font-size:30px;line-height:1.15}
#ipFinal strong{color:#11519f;font-size:20px}
#toolDialog{border:none;border-radius:22px;width:min(360px,calc(100% - 32px));margin:auto;color:var(--fg);background:white;
  padding:22px;position:fixed;inset:0;z-index:12;overflow:auto;max-height:90vh;max-height:90dvh}
#toolDialog:not([open]){display:none}
#toolDialog::backdrop{background:#15243b60}
#toolDialog.legacy{box-shadow:0 0 0 100vmax #15243b60}
#toolDialog .actions{margin-top:18px}
#toolDialog #toolConfirm{color:white;background:var(--primary)}
#storeFields label{font-weight:550;font-size:14px}
#storeUrl{font-size:16px;width:100%;padding:12px;margin-top:6px}
#clearStore{color:var(--red);font-size:13px}
@media(max-width:390px){
  #resultsTop button{font-size:13px}
  #resultsTop .appLinks button{padding-inline:8px}
  #resultsTop #editStore{padding-inline:8px}
}
@media(max-width:355px){
  #resultsTop #openLoon svg{display:none}
  #resultsTop .appLinks{gap:4px}
  #resultsTop .appLinks button{padding-inline:6px;font-size:12px}
  #outlets{padding-inline:13px}
  .probeBtns button{padding-inline:4px}
}
/* 竖屏预留状态栏和底部手势区，短屏仍可滚动到所有操作。 */
@media(max-height:960px){
  .hero{padding:19px 0 17px}.hero .mark{width:56px;height:56px}.hero h1{margin-top:7px;font-size:31px}
  #panel .card{padding:15px 17px 4px;margin-bottom:13px}
  .title-row{margin-bottom:11px}
  #source{height:92px;padding:11px 13px}
  .pills{margin:10px 0}.pills button{min-height:39px}
  #numbers{margin-bottom:10px}#numbers label{padding:6px 3px 5px}
  .switch{min-height:46px}
  .tip{padding:11px 14px;font-size:13px;margin-bottom:13px}
  #panel .secondary{margin-top:16px}
}
@media(max-height:880px){
  .hero{padding:14px 0 12px}.hero h1{margin:5px 0 2px}
  #panel .card{padding-block:12px 2px;margin-bottom:11px}
  .title-row{margin-bottom:8px}
  #source{min-height:80px;height:80px}
  .pills{margin:8px 0}
  #numbers{margin-bottom:6px}#numbers label{padding:4px 3px 3px}
  .switch{min-height:44px}
  .tip{padding-block:9px;margin-bottom:11px}
  #begin{min-height:50px}
}
@media(max-height:820px){
  .hero{padding:11px 0 9px}.hero .mark{width:50px;height:50px}
}
@media(max-width:365px){
  #panel .card{padding-inline:13px}
  #panel h2,#panel h2 label{font-size:17px}
  .pills{gap:7px}.pills button{font-size:13px;padding:7px 10px;gap:4px}
  .switch{font-size:14px}.switch small{display:block;margin:0}
  #numbers{gap:7px}#numbers input{font-size:18px}
  #numbers label{font-size:12px}
  #panel #live{padding:21px 15px}
  #source{min-height:101px}
}
"""


BACKEND_TOOLS = r"""
<section id="backendService" class="card backendService" aria-labelledby="backendTitle">
  <div class="between title-row"><h2 id="backendTitle"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="3" y="4" width="18" height="6" rx="2"/><rect x="3" y="14" width="18" height="6" rx="2"/><path d="M7 7h.1M7 17h.1"/></svg>后端服务</h2><small>手动筛选</small></div>
  <div class="backendAdd" id="backendAdd"><input id="backendUrl" type="url" inputmode="url" aria-label="后端地址" autocomplete="off" autocapitalize="off" spellcheck="false" placeholder="输入后端地址（HTTP 或 HTTPS）"><button id="backendSave" class="primary">保存</button></div>
  <button id="backendEditCancel" class="link" hidden>取消编辑</button>
  <p id="backendMessage" class="sub" role="status"></p>
  <div id="backendList"><p class="empty">正在读取后端服务列表。</p></div>
  <section id="backendDetail" hidden>
    <div class="between backendDetailHead"><div><b id="backendName"></b><p id="backendStatus" class="sub"><span id="backendDetailDot" class="backendDot"></span><span id="backendStatusText"></span></p></div><button id="backendBack" class="link">返回列表</button></div>
    <p class="sub">请手动勾选。原条目保留，订阅和组合的筛选结果都存到订阅列表。同名目标只能选一项，读回并确认能下载后才计为成功。</p>
    <div class="actions"><button id="backendRefresh">刷新条目</button><button id="backendRun" class="primary" disabled>筛选并回传</button></div>
    <p id="backendJobMessage" class="sub" role="status"></p>
    <p id="backendCounts" class="sub"></p>
    <progress id="backendProgress" aria-label="条目处理进度" hidden></progress>
    <button id="backendResume" class="link" hidden>重新查看进度</button>
    <button id="backendCancel" class="link" hidden>停止筛选</button>
    <div id="backendWarnings" role="alert"></div>
    <div id="backendCatalog"><p class="empty">请选择后端服务。</p></div>
  </section>
</section>
"""

BACKEND_STYLE = r"""
#backendService .backendPick{accent-color:#6454ff}
/* 后端模块沿用浅色 siboot 卡片，仅增加暗色顶栏、等宽数值和轮廓发光。 */
#backendService{position:relative;overflow:hidden;background:linear-gradient(145deg,#f9fbff,#eef6ff);border-color:#c9dff2}
#backendService:before{content:"";position:absolute;inset:0 0 auto;height:3px;background:linear-gradient(90deg,#6454ff,#53f6e1);opacity:.9}
.backendAdd{display:flex;gap:8px;align-items:center;margin:2px 0 8px}
.backendAdd input{min-width:0;flex:1;height:44px;border:1px solid var(--line);border-radius:12px;padding:0 12px;background:#fff;color:var(--fg);font-size:16px}
.backendAdd button{width:70px;flex:0 0 70px;min-height:44px;padding:8px 12px;border-radius:12px}
#backendList{display:grid;gap:8px;margin:10px 0}
.backendEntry,.backendItem{border:1px solid #d4e3f1;border-radius:14px;padding:8px 11px;background:#ffffffdb}
.backendEntry:hover{border-color:#6454ff;box-shadow:0 0 0 3px #6454ff12}
.backendEntry .address{flex:1;padding:2px 0;text-align:left;background:transparent;word-break:break-all}
.backendEntry .address span{display:block}
.backendEntry .url{font-size:14px;font-weight:620}
.backendEntry .meta,#backendStatus,#backendCounts{font:12px/1.6 ui-monospace,monospace;color:var(--muted);margin-top:3px}
.backendEntry .link,#backendBack,#backendRefresh,.backendItem .count{flex:none;white-space:nowrap}
.backendEntry .link{font-size:13px;padding:4px 2px}
.backendEntry .remove,#backendCancel{color:var(--red)}
.backendDot{display:inline-block;width:8px;height:8px;border-radius:50%;margin-right:6px;background:#9badc1}
.backendDot.online{background:#21b66c;box-shadow:0 0 8px #21b66c}
.backendDot.offline{background:#d76169;box-shadow:0 0 8px #d76169}
.backendDetailHead{margin-bottom:9px}
.backendDetailHead b{font-size:15px;word-break:break-all}
#backendDetail .actions{margin:12px 0}
#backendRun{flex:1;width:auto;min-height:44px;font-size:15px;border-radius:13px}
#backendJobMessage:not(:empty){font-weight:600;color:#284f82}
#backendWarnings:not(:empty){color:#a33131;background:#fff1f0;border-radius:12px;margin:8px 0;padding:10px;font-size:13px;max-height:200px;overflow:auto}
#backendWarnings p+p{margin-top:6px}
#backendProgress{width:100%;height:8px;accent-color:#6454ff}
.backendGroup{margin-top:12px}
.backendGroup h3{font-size:14px;margin:0 0 7px;color:#3d5874}
.backendItem{display:block;margin-bottom:7px;cursor:pointer}
.backendItem .h{font-size:14px;min-height:30px}
.backendItem .count{font:13px ui-monospace,monospace;color:#315f91}
.backendItem .pair{display:block;font-size:12px;color:#5845c6;margin-left:28px}
"""

PROBE_SCRIPT = r"""
<script>
async function saveProbeUrl() {
  const input = $("probeUrl");
  if (!input.reportValidity()) return;
  try {
    const reply = await api("save-probe", {url:input.value.trim()});
    input.value = reply.probe_url; message("测活链接已保存。");
  } catch (err) { message(err.userMessage || "测活链接保存失败。"); }
}
$("saveProbe").onclick = saveProbeUrl;
</script>
"""

BACKEND_SCRIPT = r"""
<script>
"use strict";
let backendCurrent = "", backendEditing = "", backendJobId = "", backendPollTimer;
let backendGeneration = 0, backendCatalogData = null, backendListVersion = 0;
function backendMessage(value) { $("backendMessage").textContent = value; }
function backendJobMessage(value) { $("backendJobMessage").textContent = value; }
function backendWarnings(rows=[]) {
  $("backendWarnings").replaceChildren(...rows.map(text => el("p",text)));
}
function backendEdit(url="") {
  backendEditing = $("backendUrl").value = url;
  $("backendEditCancel").hidden = !url;
  backendMessage(url ? "编辑中，保存后将替换此地址。" : "");
  if (url) { $("backendUrl").focus(); $("backendUrl").select(); }
}
function backendStatus(item) {
  if (item.placeholder) return "示例地址 · 点此编辑";
  if (item.online == null) return "正在查询状态…";
  return [item.online ? "在线" : "离线", item.status ? "HTTP "+item.status : item.error,
          item.ms == null ? "" : item.ms+" ms"].filter(Boolean).join(" · ");
}
function backendPaintStatus(item, state) {
  const cls = "backendDot" + (item.online == null ? "" : item.online ? " online" : " offline");
  state.replaceChildren(el("i",undefined,cls),backendStatus(item));
  if (backendCurrent === item.url) {
    $("backendDetailDot").className = cls;
    $("backendStatusText").textContent = backendStatus(item);
  }
}
async function backendLoad() {
  const version = ++backendListVersion, box = $("backendList");
  try {
    const data = await api("backend-list");
    if (version !== backendListVersion) return;
    box.replaceChildren();
    if (!data.items.length) box.append(el("p","还没有后端地址，请在上方保存。","empty"));
    const pending = [];
    for (const item of data.items) {
      const row = el("div",undefined,"backendEntry between");
      const address = el("button",undefined,"address"), state = el("span",undefined,"meta");
      address.append(el("span",item.url,"url"),state);
      address.onclick = () => item.placeholder ? backendEdit(item.url) : backendOpen(item,state);
      const edit = el("button","编辑","link"), remove = el("button","删除","link remove");
      edit.onclick = () => backendEdit(item.url);
      remove.onclick = async () => {
        if (!await askTool("删除后端服务？",item.url,"删除")) return;
        try {
          await api("backend-delete",{url:item.url});
          if (backendEditing === item.url) backendEdit();
          backendMessage("已删除。"); backendLoad();
        } catch (err) { backendMessage(err.userMessage || "删除失败。"); }
      };
      row.append(address,edit,remove); box.append(row); backendPaintStatus(item,state);
      if (!item.placeholder) pending.push([item,state]);
    }
    if (data.job && !backendCurrent) {
      const match = pending.find(([item]) => item.url === data.job.backend);
      if (match) backendOpen(...match,data.job);
    }
    // 先显示已保存地址，再逐个查在线状态。慢地址不妨碍编辑和点选。
    for (const [item,state] of pending) {
      if (version !== backendListVersion) return;
      try { Object.assign(item,await api("backend-probe",{url:item.url})); }
      catch (err) { item.online = false; item.error = err.userMessage || "状态查询失败"; }
      if (version === backendListVersion) backendPaintStatus(item,state);
    }
  } catch (err) {
    box.replaceChildren(); backendMessage(err.userMessage || "无法读取后端列表。");
  }
}
async function backendSave() {
  const value = $("backendUrl").value.trim();
  if ($("backendSave").disabled) return;
  if (!value) { backendMessage("请填写后端地址。"); return; }
  $("backendSave").disabled = true;
  try {
    const data = {url:value}; if (backendEditing) data.old = backendEditing;
    await api("backend-save",data);
    backendEdit(); backendMessage("已保存。"); backendLoad();
  } catch (err) { backendMessage(err.userMessage || "地址保存失败。"); }
  finally { $("backendSave").disabled = false; }
}
function backendOpen(item,state,job=null) {
  backendEdit(); backendCurrent = item.url; $("backendName").textContent = item.url;
  backendPaintStatus(item,state);
  $("backendDetail").hidden = false;
  $("backendAdd").hidden = $("backendList").hidden = true;
  if (job) {
    $("backendCatalog").replaceChildren();
    backendJobId = job.id; backendLock(true); backendPoll(job.id);
  } else backendLoadCatalog();
}
function backendClose() {
  ++backendGeneration; backendCurrent = ""; backendCatalogData = null;
  $("backendDetail").hidden = true; $("backendList").hidden = $("backendAdd").hidden = false;
  backendClear();
}
function backendClear() {
  backendJobMessage(""); backendWarnings(); $("backendCounts").textContent = "";
  $("backendProgress").hidden = $("backendResume").hidden = true;
}
function backendItemCard(item) {
  const row = el("label",undefined,"backendItem"), top = el("span",undefined,"between");
  const title = el("span",undefined,"h"), pick = el("input");
  pick.type = "checkbox"; pick.className = "backendPick";
  pick.checked = false;
  pick.dataset.kind = item.kind; pick.dataset.name = item.name;
  pick.dataset.target = item.target;
  pick.onchange = () => {
    // 原条目、同名组合和已有筛选版可能写入同一订阅，后勾选的生效。
    if (pick.checked) for (const other of document.querySelectorAll("#backendCatalog .backendPick")) {
      if (other !== pick && other.dataset.target === item.target) other.checked = false;
    }
  };
  title.append(pick,el("strong",item.name)); top.append(title);
  top.append(el("span",item.count == null ? "数量未知" : item.count+" 条","count"));
  row.append(top);
  if (item.is_filtered) row.append(el("span","直接回传节点，不再检测","pair"));
  else if (item.filtered) row.append(el("span","已有对应筛选版，回传后更新","pair"));
  return row;
}
function backendRenderCatalog(data) {
  backendCatalogData = data;
  const box = $("backendCatalog"); box.replaceChildren();
  for (const [key,title] of [["subscriptions","订阅列表"],["collections","组合列表"]]) {
    const group = el("div",undefined,"backendGroup"); group.append(el("h3",title));
    const rows = data[key] || [];
    if (!rows.length) group.append(el("p","暂无条目。","empty"));
    else rows.forEach(item => group.append(backendItemCard(item)));
    box.append(group);
  }
}
async function backendLoadCatalog() {
  const generation = ++backendGeneration;
  backendClear(); backendCatalogData = null;
  $("backendRun").disabled = $("backendRefresh").disabled = true;
  $("backendCatalog").replaceChildren(el("p","正在读取条目列表…","empty"));
  try {
    const data = await api("backend-catalog",{url:backendCurrent});
    if (generation !== backendGeneration) return;
    backendRenderCatalog(data); backendWarnings(data.warnings);
    $("backendRun").disabled = !document.querySelector("#backendCatalog .backendPick");
  } catch (err) {
    if (generation !== backendGeneration) return;
    $("backendCatalog").replaceChildren(); backendWarnings([err.userMessage || "读取条目失败。"]);
  } finally { if (generation === backendGeneration) $("backendRefresh").disabled = false; }
}
function backendLock(busy) {
  $("backendRun").disabled = busy || !backendCatalogData;
  $("backendBack").disabled = $("backendRefresh").disabled = busy;
  for (const pick of document.querySelectorAll("#backendCatalog .backendPick")) pick.disabled = busy;
  $("backendCancel").hidden = !busy; $("backendCancel").disabled = !backendJobId;
  if (!busy) backendJobId = "";
}
async function backendRun() {
  if (!backendCurrent || $("backendRun").disabled) return;
  const selected = [...document.querySelectorAll("#backendCatalog .backendPick:checked")]
    .map(input => ({kind:input.dataset.kind,name:input.dataset.name}));
  if (!selected.length) { backendJobMessage("请先勾选要处理的条目。"); return; }
  const settings = {probe_url:$("probeUrl").value.trim()};
  for (const id of ["timeout","workers","jitter","probeUrl"]) {
    if (!$(id).reportValidity()) { backendJobMessage("请检查检测设置。"); return; }
    if (id !== "probeUrl") settings[id] = $(id).valueAsNumber;
  }
  backendClear(); backendLock(true); backendJobMessage("正在读取所选条目，请保持页面打开…");
  try {
    const state = await api("backend-pipeline",{url:backendCurrent,selected,...settings});
    backendJobId = state.id; $("backendCancel").disabled = false;
    backendPoll(state.id);
  } catch (err) { backendLock(false); backendWarnings([err.userMessage || "未能确认是否启动，请刷新页面查看。"]); backendJobMessage(""); }
}
function backendApplyUploads(result) {
  if (!backendCatalogData) {
    $("backendCatalog").replaceChildren(el("p","可点「刷新条目」查看最新列表。","empty"));
    return;
  }
  const {subscriptions,collections} = backendCatalogData;
  for (const [index,item] of result.uploads.entries()) {
    for (const row of [...subscriptions,...collections]) {
      if (row.target !== item.name) continue;
      row.filtered = true;
      if (row.kind === item.kind && row.name === item.source && row.count == null) {
        row.count = result.results[index].total;
      }
    }
    const target = subscriptions.find(r => r.name === item.name);
    if (target) target.count = item.count;
    else subscriptions.push({name:item.name,kind:"订阅",target:item.name,count:item.count,is_filtered:true});
  }
  backendRenderCatalog(backendCatalogData);
}
async function backendPoll(id) {
  clearTimeout(backendPollTimer); $("backendResume").hidden = true;
  try {
    const state = await api("backend-pipeline-status",{id});
    if (id !== backendJobId) return;
    const {items,detected,uploaded,failed} = state;
    backendWarnings(state.warnings);
    $("backendCounts").textContent = `共 ${items} 项 · 已检测 ${detected} · 回传已验证 ${uploaded} · 失败 ${failed}`;
    const bar = $("backendProgress");
    bar.max = items; bar.value = uploaded + failed; bar.hidden = false;
    if (state.phase === "running") {
      const inner = state.step === "detect" ? ` · 已测 ${state.done}/${state.total}，可用 ${state.ok}` : "";
      backendJobMessage(state.stage + inner);
      backendPollTimer = setTimeout(() => backendPoll(id),400);
      return;
    }
    backendLock(false);
    backendJobMessage(state.message || "筛选未完成。");
    if (state.phase === "done") backendApplyUploads(state.result);
  } catch (err) {
    backendJobMessage(err.userMessage || "进度查询中断，可重新查看，不会重复提交。");
    $("backendResume").hidden = false; $("backendBack").disabled = false;
  }
}
$("backendSave").onclick = backendSave;
$("backendEditCancel").onclick = () => backendEdit();
$("backendUrl").addEventListener("keydown", event => { if (event.key === "Enter") backendSave(); });
$("backendBack").onclick = () => { backendLock(false); backendClose(); };
$("backendRefresh").onclick = backendLoadCatalog;
$("backendRun").onclick = backendRun;
$("backendResume").onclick = () => { $("backendBack").disabled = true; backendPoll(backendJobId); };
$("backendCancel").onclick = async () => {
  $("backendCancel").disabled = true;
  try { await api("backend-pipeline-cancel",{id:backendJobId}); }
  catch (err) { $("backendCancel").disabled = false; backendWarnings([err.userMessage || "停止请求未确认。"]); }
};
backendLoad();
</script>
"""

PANEL_FORM = r"""
<main id="panel">
<header class="hero">
  <button id="exit" class="link" disabled>结束服务</button>
  <svg class="mark" viewBox="0 0 72 72" aria-hidden="true"><use href="#ec-mark"/></svg>
  <h1>EntryCheck</h1>
  <div class="service"><span id="heading" role="status" data-state="waiting">正在连接</span><small id="release"></small></div>
  <p class="subtitle">检查当前出口，检测并筛选节点入口</p>
</header>
<div id="message" role="alert" class="warn" hidden></div>
<button id="reconnect" class="primary" hidden>重新连接</button>
<section id="live" class="card" aria-label="检测进度" hidden>
  <div class="between"><b id="stage" role="status">准备检测</b><span id="percent"></span></div>
  <div id="progress" role="progressbar" aria-label="检测进度" aria-valuemin="0" aria-valuemax="100"><div id="bar"></div></div>
  <div class="stats"><div><b id="tested">0</b>已测</div><div><b id="jobs">0</b>待测总数</div><div><b id="available">0</b>可用</div></div>
  <p id="counts" class="sub"></p><p id="failures"></p>
  <button id="cancel"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><rect x="8.5" y="8.5" width="7" height="7" rx="1" fill="currentColor" stroke="none"/></svg>取消并保留已测结果</button>
</section>
<p id="busyHint" hidden>请保持 a-Shell 在前台，不要锁屏或切换网络。</p>
<fieldset id="editor" disabled>
  <!-- EXIT_TOOLS -->
  <!-- BACKEND_TOOLS -->
  <section class="card">
    <div class="between title-row">
      <h2><label for="source"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m9.5 14.5 5-5M8 10l-3.4 3.4a4.3 4.3 0 0 0 6 6L14 16m-4-8 3.4-3.4a4.3 4.3 0 0 1 6 6L16 14"/></svg>订阅与节点</label></h2>
      <button class="link" id="erase">清空</button>
    </div>
    <textarea id="source" rows="4" spellcheck="false" autocapitalize="off" autocorrect="off" autocomplete="off" placeholder="粘贴 HTTPS 订阅、节点原文或 Base64&#10;每行一项，支持混合输入"></textarea>
    <div class="actions pills">
      <button id="paste"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="8" y="2.5" width="8" height="5" rx="2"/><path d="M8 5H6a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V7a2 2 0 0 0-2-2h-2M8.5 12H16m-7.5 4H14"/></svg>从剪贴板粘贴</button>
      <button id="saved"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M7 3h10a2 2 0 0 1 2 2v16l-7-4.5L5 21V5a2 2 0 0 1 2-2Z"/></svg>填入常用</button>
    </div>
    <label class="switch" id="saveRow">明文保存并替换常用链接<input type="checkbox" role="switch" id="remember"></label>
  </section>
  <section class="card">
    <div class="between title-row">
      <h2><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h8m5 0h5M3 12h3m5 0h10M3 18h10m5 0h3"/><circle cx="13.5" cy="6" r="2.3"/><circle cx="8.5" cy="12" r="2.3"/><circle cx="15.5" cy="18" r="2.3"/></svg>检测设置</h2>
      <small>自动记住参数</small>
    </div>
    <div id="numbers">
      <label>超时 / 秒<input type="number" inputmode="decimal" id="timeout" min="0.1" max="60" step="any" required></label>
      <label>并发数<input type="number" inputmode="numeric" id="workers" min="1" max="60" step="1" required></label>
      <label>抖动 / ms<input type="number" inputmode="decimal" id="jitter" min="0" max="60000" step="any" required></label>
    </div>
    <label class="probe-row"><span>测活链接</span><input type="url" id="probeUrl" required maxlength="8192" autocapitalize="off" autocorrect="off" spellcheck="false"><button type="button" class="link" id="saveProbe">保存</button></label>
    <label class="switch"><span>直连基准 <small id="host"></small></span><input type="checkbox" role="switch" id="baseline"></label>
    <label class="switch"><span>使用缓存 <small>关闭后清空并重测</small></span><input type="checkbox" role="switch" id="cache"></label>
  </section>
  <div class="tip"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 7.5v5m0 3.5v.3" stroke-width="2.2"/></svg><p><strong>测入口时让 Loon 走 DIRECT 即可。</strong>保持前台，不要锁屏。</p></div>
  <button id="begin" class="primary"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="m10 8 6 4-6 4Z" fill="currentColor" stroke-width="1.3"/></svg>开始检测</button>
  <div class="sheet secondary">
    <button id="view" class="row-link" hidden><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="3"/><path d="M8 8h8m-8 4h8m-8 4h5"/></svg>查看本次报告</span></button>
    <button id="retry" class="row-link"><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5v5h5M4 10a8 8 0 1 1 1 7"/><path d="M12 8v5l3 2"/></svg>复测待复活名单</span></button>
    <button id="forget" class="row-link" hidden><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18M9 6V3h6v3M5 6l1 14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-14M10 10v7m4-7v7"/></svg>删除常用</span></button>
    <details><summary><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M9 9a3 3 0 1 1 4.3 2.7c-1 .5-1.3 1.1-1.3 2.3m0 3v.2"/></svg>检测说明</span></summary>
      <div class="guide">
        <p>检测会复测第一轮连通的 IP，保留两轮延迟差不超过抖动阈值的结果。直连基准用于计算净开销。</p>
        <p>入口连通不代表代理可用。Hysteria、HY2、AnyTLS、TUIC 等未测入口会单列。切换网络后，建议关闭缓存重新检测。</p>
        <p>复测只读取上次失败的节点，忽略输入框。常用链接和报告可能含凭据，请勿转发。</p>
      </div>
    </details>
  </div>
  <p class="caption">仅检测入口连通性，结果只代表当前网络环境。</p>
</fieldset>
<noscript>请在 a-Shell 内置浏览器中允许 JavaScript。</noscript>
</main>
<dialog id="toolDialog" aria-labelledby="toolTitle">
  <h2 id="toolTitle"></h2>
  <p id="toolText"></p>
  <div id="storeFields" hidden>
    <label for="storeUrl">Sub-Store 链接</label>
    <input type="url" id="storeUrl" autocapitalize="off" autocorrect="off" spellcheck="false" autocomplete="off" placeholder="https://…" maxlength="8192">
    <button id="clearStore" class="link">清空并删除已存链接</button>
  </div>
  <p role="alert" id="toolError"></p>
  <div class="actions"><button id="toolCancel">取消</button><button id="toolConfirm"></button></div>
</dialog>
<div id="reportView" hidden>
<div id="resultsTop" class="between">
  <button class="link h" id="back" aria-label="返回检测面板"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m15 4-8 8 8 8" stroke-width="2.4"/></svg>返回面板</button>
  <div class="h appLinks">
    <div class="h storeLink">
      <button id="openStore">打开 Sub-Store</button>
      <button id="editStore" aria-label="设置 Sub-Store 链接"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="3"/><path d="M10 2h4l.7 2.4 1.8.8 2.3-1.1 2.8 3-1.2 2.1.7 1.7 1.9.6v3l-2.3.7-.9 1.6 1 2-2.9 2.7-2.1-1.1-1.5.6-.7 2H10l-.8-2-1.6-.7-2.1 1.1-2.8-2.8 1.1-2.1-.7-1.7L1 14v-3.5l2.2-.7.7-1.6-1-2.1 2.9-2.7 2.1 1.1 1.5-.6Z"/></svg></button>
    </div>
    <button id="openLoon">打开 Loon <svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M6 18 18 6M7 6h11v11" stroke-width="2.4"/></svg></button>
  </div>
  <p id="toolMsg" role="status"></p>
</div>
"""

PANEL_SCRIPT = r"""
<script>
"use strict";
let job = 0, stopping = false, initialized = false;
const message = text => {
  $("message").textContent = text || "";
  $("message").hidden = !text;
};
function showReport(show) {
  showProtocols(false);
  if (!$("maskIp").checked) {
    $("maskIp").checked = true;
    drawExits();
  }
  $("panel").hidden = show;
  $("reportView").hidden = !show;
  window.scrollTo(0,0);
}
function busy(value) {
  $("editor").disabled = $("editor").hidden = $("exit").disabled = value;
  $("live").hidden = $("busyHint").hidden = !value;
  $("heading").dataset.state = "ready";
  $("heading").textContent = value ? "正在检测" : "本机服务就绪";
}
function problem(err) {
  message(err.userMessage || "本机连接中断。请保持 a-Shell 在前台并重新连接。若已退出，请重新运行快捷指令。");
  $("reconnect").hidden = !!err.userMessage;
  if (err.userMessage) busy(false);
  else {
    $("heading").dataset.state = "offline";
    $("heading").textContent = "连接中断";
  }
  window.scrollTo(0,0);
}
async function api(action, extra={}) {
  const abort = new AbortController();
  const timer = setTimeout(() => abort.abort(),action === "backend-catalog" ? 130000 : 15000);
  try {
    const res = await fetch(location.pathname, {method:"POST",cache:"no-store",signal:abort.signal,
      headers:{"Content-Type":"application/json"},body:JSON.stringify({action,job,...extra})});
    const result = await res.json();
    if (!res.ok) throw {userMessage:result.error};
    return result;
  } finally { clearTimeout(timer); }
}
// 工具对话框不依赖 WKWebView 的 JavaScript 弹窗代理。
let remindLoon = false, exitRuns = [], pollTimer, launchTimer, hiddenCount = 0;
const toolMsg = text => {
  $("toolMsg").textContent = text;
  if (text && !$("reportView").hidden) $("toolMsg").scrollIntoView({block:"nearest"});
};
function askTool(title, text, confirmLabel, link) {
  const dialog = $("toolDialog"), editing = link !== undefined;
  if (dialog.hasAttribute("open")) return Promise.resolve(false);
  $("toolTitle").textContent = title;
  $("toolText").textContent = text;
  $("toolConfirm").textContent = confirmLabel;
  $("toolError").textContent = "";
  $("storeFields").hidden = !editing;
  $("storeUrl").value = link || "";
  $("clearStore").hidden = !link;
  return new Promise(resolve => {
    const buttons = [$("toolCancel"), $("toolConfirm"), $("clearStore")];
    const end = ok => {
      if (dialog.close) dialog.close(); else dialog.removeAttribute("open");
      $("storeUrl").value = "";
      for (const b of buttons) b.onclick = null;
      dialog.oncancel = null;
      resolve(ok);
    };
    dialog.oncancel = e => { e.preventDefault(); if (!$("toolCancel").disabled) end(false); };
    $("toolCancel").onclick = () => end(false);
    const save = async value => {
      if (value) {
        try {
          const parsed = new URL(value);
          if (!["https:","http:"].includes(parsed.protocol) || parsed.username || parsed.password) throw Error();
        } catch (_) {
          $("toolError").textContent = "请输入完整的 HTTP 或 HTTPS 链接。";
          return;
        }
      }
      for (const b of buttons) b.disabled = true;
      try {
        const reply = await api("save-store",{url:value});
        toolMsg(reply.saved ? "已在本机保存。点「打开 Sub-Store」访问。" : "已清空本机的 Sub-Store 链接。");
        end(true);
      } catch (err) {
        $("toolError").textContent = err.userMessage || "未能保存，请检查本机连接后重试。";
      } finally {
        for (const b of buttons) b.disabled = false;
      }
    };
    $("clearStore").onclick = () => save("");
    $("toolConfirm").onclick = () => {
      if (!editing) return end(true);
      const value = $("storeUrl").value.trim();
      if (value) save(value);
      else $("toolError").textContent = "请填写链接。删除已保存的链接可点「清空」。";
    };
    if (dialog.showModal) dialog.showModal();
    else { dialog.className = "legacy"; dialog.setAttribute("open",""); }
    $(editing ? "storeUrl" : "toolCancel").focus();
  });
}
function storeSettings(link) {
  return askTool("设置 Sub-Store","请填写自己的网页地址，建议使用 HTTPS。链接明文保存在本机，不进入报告、导出或检测请求。","保存",link);
}
document.addEventListener("visibilitychange", () => {
  if (document.hidden) {
    hiddenCount++;
    clearTimeout(launchTimer);
    $("maskIp").checked = true;
    drawExits();
  }
});
async function launchApp(loon) {
  if (loon && !await askTool("打开 Loon 并开启 VPN？","将通过 loon://on 请求开启 VPN。请在 Loon 里选好要测的节点，再返回本页。","打开 Loon")) return;
  if (loon) remindLoon = true;
  clearTimeout(launchTimer);
  const before = hiddenCount;
  const manual = loon ? "若未跳转，请确认已安装 Loon，手动打开并开启 VPN。" : "若未打开，请检查链接或从设置中复制到浏览器。";
  toolMsg("");
  try {
    const data = await api(loon ? "launch-loon" : "launch-store", {confirmed:true});
    if (!loon && data.url === "") return storeSettings("");
    if (data.requested === false) { toolMsg(manual); return; }
    if (data.url) {
      // 桌面浏览器只在用户点按后打开。禁止传递面板地址和窗口引用。
      const a = el("a");
      a.href = data.url;
      a.rel = "noopener noreferrer";
      if (!loon) a.target = "_blank";
      a.click();
    }
    if (before === hiddenCount) launchTimer = setTimeout(() => {
      if (before === hiddenCount && !document.hidden) toolMsg(manual);
    },2200);
  } catch (err) {
    if (before === hiddenCount) toolMsg(err.userMessage || manual);
  }
}
$("openLoon").onclick = () => launchApp(true);
$("openStore").onclick = () => launchApp(false);
$("editStore").onclick = async () => {
  clearTimeout(launchTimer);
  try { await storeSettings((await api("get-store")).url); }
  catch (err) { toolMsg(err.userMessage || "无法读取设置，请检查本机连接。"); }
};
function displayIp(ip) {
  if (!$("maskIp").checked) return ip;
  if (ip.includes(":")) return (ip.split(":")[0] || "••••") + ":••••:…";
  return ip.split(".").slice(0,2).join(".") + ".•••.•••";
}
function exitRow(row, ips) {
  const box = el("div",undefined,"checkRow"), head = el("div",undefined,"between");
  if (row.id === "final") box.id = "ipFinal";
  head.append(el("strong", row.name));
  box.append(head);
  if (row.status === "完成") {
    const score = el("span",row.metric,"score");
    score.append(el("b",String(row.score)));
    head.append(score);
    const ip = el("p",displayIp(row.ip),"outIp");
    ip.append(el("span",(row.lookup ? "查询" : "出口")+" "+(1+ips.indexOf(row.ip))));
    box.append(ip);
    const tags = [row.risk,row.kind].filter(Boolean);
    if (tags.length) box.append(el("p",tags.join(" · ")));
    if (row.geo) box.append(el("p",row.geo));
    if (row.asn) box.append(el("p",row.asn));
  } else {
    const color = {"解锁":"good","受限":"mid","失败":"bad"}[row.status] || "sub";
    head.append(el("b",row.status,color));
    if (row.detail) box.append(el("p",row.detail));
  }
  return box;
}
function lockTools(value) {
  for (const id of ["openLoon","openStore","editStore","purityBtn","mediaBtn","begin","retry"]) $(id).disabled = value;
}
function drawExits() {
  for (const mode of ["purity","media"]) {
    const run = exitRuns.find(r => r.mode === mode), box = $(mode+"Box");
    box.hidden = !run;
    if (!run) { $(mode+"Rows").replaceChildren(); continue; }
    const ips = [...new Set(run.rows.filter(r=>!r.lookup && r.ip).map(r=>r.ip))];
    if (mode === "purity") {
      $("ipSummary").textContent = (ips.length > 1 ? "发现多个出口，可能有分流。请按编号分别看分数。" :
        "出口为各站看到的地址，查询为指定地址的评分。");
    }
    const count = run.rows.filter(r=>!["等待","检测中"].includes(r.status)).length;
    $(mode+"Time").textContent = run.stamp + " · " + (run.running ? count + "/" + run.rows.length : "已结束");
    $(mode+"Rows").replaceChildren(...run.rows.map(row=>exitRow(row,ips)));
  }
}
$("maskIp").onchange = drawExits;
function resetExits() {
  clearTimeout(pollTimer);
  exitRuns = [];
  $("exitMsg").hidden = $("resumeTools").hidden = true;
  $("maskIp").checked = true;
  $("purityBox").open = $("mediaBox").open = false;
  drawExits();
  lockTools(false);
}
async function syncExits(mode) {
  const current = job;
  clearTimeout(pollTimer);
  $("exitMsg").hidden = $("resumeTools").hidden = true;
  lockTools(true);
  try {
    const data = await (mode ? api("exit-start",{mode,confirmed:true}) : api("exit-status"));
    if (job !== current) return;
    exitRuns = data.runs;
    const running = exitRuns.some(r=>r.running);
    const active = mode || exitRuns.find(r=>r.running && $(r.mode+"Box").hidden)?.mode;
    if (active) {
      $(active+"Box").open = true;
      $(active === "media" ? "purityBox" : "mediaBox").open = false;
    }
    drawExits();
    if (mode && !$("panel").hidden) $("outlets").scrollIntoView({block:"start"});
    lockTools(running);
    if (running) pollTimer = setTimeout(()=>syncExits(),500);
  } catch (err) {
    if (job !== current) return;
    lockTools(false);
    $("exitMsg").textContent = err.userMessage || "本机连接暂时中断。可重新获取结果，无需重测。";
    $("exitMsg").hidden = false;
    $("resumeTools").hidden = false;
  }
}
$("resumeTools").onclick = () => syncExits();
async function confirmProbe(mode) {
  const purity = mode === "purity";
  const note = purity ? "7 个公开站点会看到请求 IP，部分站点会收到查到的出口地址。" :
    "将访问 7 个公开服务的未登录页面。";
  if (!await askTool(purity ? "开始纯净度检测？" : "开始媒体解锁检测？",
      "请确认 Loon 已开启、已选好目标节点，且检测流量走该节点。这里只测当前出口，不使用列表勾选项。"+note, "已选好，开始")) return;
  remindLoon = true;
  clearTimeout(launchTimer);
  toolMsg("");
  $("maskIp").checked = true;
  drawExits();
  await syncExits(mode);
}
$("purityBtn").onclick = () => confirmProbe("purity");
$("mediaBtn").onclick = () => confirmProbe("media");

function appendSource(text) {
  const box = $("source");
  if (!text.trim()) { message("没有可粘贴的文本。"); return; }
  box.value = [box.value.trim(),text.trim()].filter(Boolean).join("\n");
  box.scrollTop = box.scrollHeight;
  message("");
}
$("paste").onclick = async () => {
  try { appendSource(await navigator.clipboard.readText()); }
  catch (_) { message("系统未允许读取剪贴板，请长按输入框并选择粘贴。"); $("source").focus(); }
};
$("erase").onclick = () => { $("source").value = ""; message(""); $("source").focus(); };
$("saved").onclick = async () => {
  try {
    const {urls} = await api("saved");
    if (!urls.length) { message("还没有常用链接。勾选明文保存并开始检测后，可在这里填入。"); return; }
    const present = new Set($("source").value.split(/\r?\n/).map(s=>s.trim()));
    const fresh = urls.filter(url=>!present.has(url));
    if (fresh.length) appendSource(fresh.join("\n"));
    else message("常用链接已全部填入。");
  } catch (err) { problem(err); }
};
$("forget").onclick = async () => {
  const ask = typeof confirmRemoval === "function" ? confirmRemoval : window.confirm.bind(window);
  if (!await ask("删除本机保存的常用订阅链接？输入框和报告会保留。")) return;
  try {
    await api("forget");
    $("forget").hidden = true;
    $("remember").checked = false;
    message("已删除常用链接。");
  } catch (err) { problem(err); }
};
function progress(s) {
  const done = s.done - s.skipped, total = s.total - s.skipped;
  const percent = total ? Math.floor(100*done/total) : 0;
  $("available").textContent = s.ok;
  $("tested").textContent = done;
  $("jobs").textContent = total;
  $("percent").textContent = total ? percent+"%" : "";
  $("bar").style.width = percent+"%";
  $("progress").setAttribute("aria-valuenow",percent);
  $("stage").textContent = stopping ? "正在取消并保存…" : s.stage;
  $("counts").textContent = "未测 "+s.skipped+" · 缓存 "+s.cached+" · 解析失败 "+s.invalid;
  $("failures").textContent = Object.entries(s.reasons).map(([k,v])=>k+" "+v).join(" · ");
  message(s.warnings.join(" "));
}
async function track(s, restoreExits=false) {
  job = s.job;
  while (s.phase === "running") {
    progress(s);
    await new Promise(resolve=>setTimeout(resolve,350));
    s = await api("status");
  }
  if (s.phase === "done") {
    const d = await api("result");
    start(d);
    clearTimeout(launchTimer);
    toolMsg("");
    $("outcome").textContent = (s.interrupted ? "已取消" : "检测结束");
    $("view").hidden = false;
    $("remember").checked = false;
    $("forget").hidden = !s.saved;
    $("version").textContent = "EntryCheck " + d.version + " · 已保存静态报告";
    message(d.warnings.join(" "));
    showReport(!restoreExits);
  } else if (s.phase === "error") {
    message([...s.warnings, s.message].join(" "));
  }
  busy(false);
  if (restoreExits) await syncExits();
}
async function begin(retry) {
  const values = {};
  for (const id of ["timeout","workers","jitter"]) {
    if (!$(id).reportValidity()) return;
    values[id] = $(id).valueAsNumber;
  }
  if (!retry && !$("source").value.trim()) {
    message("请粘贴订阅链接或节点原文，也可以填入常用链接。");
    $("source").focus();
    return;
  }
  if (exitRuns.some(r=>r.running)) {
    message("出口检测还在进行，请等待结束后再测节点入口。");
    window.scrollTo(0,0);
    return;
  }
  values.probe_url = $("probeUrl").value.trim();
  if (!$("probeUrl").reportValidity()) return;
  for (const id of ["baseline","cache","remember"]) values[id] = $(id).checked;
  values.source = retry ? "" : $("source").value;
  values.retry = retry;
  message("");
  stopping = false;
  $("reconnect").hidden = true;
  $("cancel").disabled = true;
  progress({done:0,skipped:0,total:0,ok:0,stage:"准备输入",cached:0,invalid:0,reasons:{},warnings:[]});
  busy(true);
  window.scrollTo(0,0);
  try {
    const state = await api("start",values);
    clearTimeout(launchTimer);
    resetExits();
    remindLoon = false;
    $("view").hidden = true;
    $("cancel").disabled = false;
    await track(state);
  } catch (err) { problem(err); }
}
$("cancel").onclick = async () => {
  stopping = $("cancel").disabled = true;
  $("stage").textContent = "正在取消并保存…";
  try { await api("cancel"); }
  catch (_) { stopping = $("cancel").disabled = false; }
};
$("begin").onclick = () => begin(false);
$("retry").onclick = () => begin(true);
$("back").onclick = () => { closeOutput(); showReport(false); };
$("view").onclick = () => showReport(true);
$("exit").onclick = async () => {
  try {
    await api("close");
    clearTimeout(pollTimer);
    clearTimeout(launchTimer);
    exitRuns = [];
    drawExits();
    $("editor").hidden = $("exit").hidden = $("reconnect").hidden = true;
    $("source").value = "";
    $("heading").dataset.state = "waiting";
    $("heading").textContent = "服务已结束";
    if ($("leaveHint")) $("leaveHint").hidden = true;
    message($("panel").dataset.display === "internalbrowser"
      ? "请点导航栏的终端图标返回 a-Shell。已生成的报告保存在本机。"
      : "可以关闭此页。再次检测请重新运行快捷指令。已生成的报告保存在本机。");
  } catch (err) { problem(err); }
};
async function init() {
  $("reconnect").hidden = true;
  $("heading").dataset.state = "waiting";
  $("heading").textContent = "正在连接";
  message("");
  try {
    const data = await api("init", {display:$("panel").dataset.display});
    if (!initialized) {
      for (const id of ["timeout","workers","jitter"]) $(id).value = data[id];
      for (const id of ["baseline","cache"]) $(id).checked = data[id];
      $("probeUrl").value = data.probe_url;
      $("host").textContent = data.host;
      $("release").textContent = "v"+data.version;
      initialized = true;
    }
    remindLoon = data.remind;
    $("forget").hidden = !data.saved;
    message("");
    stopping = $("cancel").disabled = false;
    busy(data.state.phase === "running" || data.state.phase === "done");
    await track(data.state, data.hasExits);
  } catch (err) { problem(err); }
}
$("reconnect").onclick = init;
init();
</script>
"""


# 只加在 a-Shell 的交互面板中，Mac 和离线报告不加载这些手势或退出提示。
PANEL_MOBILE = r"""
<style>
/* 将图标与标题并排，给首页的出口操作和入口设置留出空间。 */
#panel .hero{display:grid;grid-template-columns:auto auto;justify-content:center;column-gap:12px;padding:13px 0}
#panel .hero .mark{grid-row:1/3;width:49px;height:49px}
#panel .hero h1{margin:0;font-size:27px;text-align:left}
#panel .hero .service{justify-content:flex-start}
#panel .hero .subtitle{display:none}
#panel #exit{position:static;width:100%;min-height:44px;margin:5px 0 0;color:#425d7c;font-size:14px}
#panel #exit+.secondary{margin-top:6px}
#leaveHint{font-size:12px;text-align:center;line-height:1.6;color:var(--muted);margin:12px auto}
#askForget{position:fixed;inset:0;z-index:8;display:grid;place-items:center;background:#15243b55;padding:22px}
#askForget .card{padding:22px;width:min(100%,340px)}
#askForget .actions{margin-top:20px}
#askForget button{flex:1;min-height:45px;color:var(--blue)}
#askForget #agreeForget{color:var(--red);background:#fff1f2}
</style>
<div id="askForget" role="alertdialog" aria-modal="true" aria-labelledby="forgetText" hidden>
  <div class="card"><p id="forgetText"></p>
    <div class="actions"><button id="keepSaved">取消</button><button id="agreeForget">删除常用</button></div>
  </div>
</div>
<script>
"use strict";
// 自建 WKWebView 没有处理 confirm 的界面代理。保留删除前的二次确认。
function confirmRemoval(text) {
  return new Promise(resolve => {
    const dialog = $("askForget");
    $("forgetText").textContent = text;
    const end = ok => {
      dialog.hidden = true;
      $("keepSaved").onclick = $("agreeForget").onclick = dialog.onkeydown = null;
      if (!ok) $("forget").focus();
      resolve(ok);
    };
    $("keepSaved").onclick = () => end(false);
    $("agreeForget").onclick = () => end(true);
    dialog.onkeydown = e => { if (e.key === "Escape") end(false); };
    dialog.hidden = false;
    $("keepSaved").focus();
  });
}
(() => {
  const fullscreen = location.hash === "#fullscreen";
  $("panel").dataset.display = fullscreen ? "fullscreen" : "internalbrowser";
  const exit = $("exit"), hint = el("p", fullscreen
    ? "全屏下双指长按 1.5 秒可退出。检测中退出会保留已测结果。"
    : "结束服务后，请点导航栏的终端图标返回 a-Shell。");
  hint.id = "leaveHint";
  $("begin").after(exit);
  if (fullscreen) exit.textContent = "结束服务，返回终端";
  $("busyHint").after(hint);
  // 等待键盘或旋转后的实际可视高度。只在编辑框被挡住时调整位置。
  let resizeTimer;
  function reveal() {
    clearTimeout(resizeTimer);
    resizeTimer = setTimeout(() => {
      const a = document.activeElement;
      if (!a || !a.matches("textarea,input:not([type=checkbox])")) return;
      const r = a.getBoundingClientRect(), v = window.visualViewport;
      const top = v ? v.offsetTop : 0;
      let end = top + (v ? v.height : innerHeight);
      const dock = document.querySelector("footer");
      if (dock.offsetHeight && !dock.contains(a) && !a.closest("dialog")) end = Math.min(end,dock.getBoundingClientRect().top);
      if (r.top < top+8 || r.bottom > end-8) a.scrollIntoView({block:"center",inline:"nearest"});
    },120);
  }
  addEventListener("focusin",reveal);
  addEventListener("resize",reveal);
  if (window.visualViewport) visualViewport.addEventListener("resize",reveal);
  // 单指明确横滑才切换现有面板和报告，避开编辑、勾选、导出和系统选区。
  let origin;
  const blocked = () => $("toolDialog").hasAttribute("open") || !$("protoOptions").hidden || !$("askForget").hidden || !$("manual").hidden || !$("live").hidden ||
    !$("reconnect").hidden || !getSelection().isCollapsed;
  addEventListener("touchstart",e => {
    origin = null;
    if (e.touches.length === 1 && !blocked() &&
        !e.target.closest("input,textarea,select,button,label,a,summary,footer,[contenteditable]")) {
      origin = e.touches[0];
    }
  },{passive:true});
  addEventListener("touchcancel",()=>{origin=null;},{passive:true});
  addEventListener("touchend",e => {
    const a = origin;
    origin = null;
    if (!a || blocked() || e.touches.length || e.changedTouches.length !== 1) return;
    const b = e.changedTouches[0], dx = b.clientX-a.clientX, dy = b.clientY-a.clientY;
    if (Math.abs(dx)<65 || Math.abs(dx)<2*Math.abs(dy)) return;
    if (dx>0 && !$("reportView").hidden) $("back").click();
    if (dx<0 && !$("panel").hidden && !$("view").hidden && !$("editor").hidden) $("view").click();
  },{passive:true});
})();
</script>
"""


# 不把 Python 函数注册为原生回调。主线程只执行已核对签名的系统方法。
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
            print("未能完全恢复界面，请切回 a-Shell 终端。", flush=True)


def open_ios_url(url):
    """由系统打开外部应用，绝不把当前 WKWebView 导航到第三方页面。"""
    ui = None
    try:
        ui = _MainUI()
        ui.window()
        address = ui.call("NSURL", "URLWithString:", ui.string(url))
        if not address:
            return False
        # a-Shell 未必声明可查询 loon，canOpenURL 的否定结果不可靠。
        # 不向系统传 Python 回调。页面会根据是否切到后台给出手动打开提示。
        ui.do(ui.call("UIApplication", "sharedApplication"), "openURL:options:completionHandler:",
              address, ui.call("NSDictionary", "dictionary"), None)
        return True
    except Exception:
        return False
    finally:
        _release_ui(ui)


def _present_panel(url, args, panel):
    """仅在 a-Shell 面板启动时进入。页面成功发起初始化请求才算全屏打开。"""
    ui = None
    try:
        ui = _MainUI()
        ui.show(url)
        # 等待初始化的 8 秒内每隔 250 ms 检查退出手势。视图已移除时退出优先于 init。
        for _ in range(32):
            ready = panel.fullscreen_ready.wait(.25)
            if panel.closed.is_set() or not ui.attached():
                panel.closed.set()
                _release_ui(ui)
                return None
            if ready:
                print("显示方式 · 全屏 WKWebView（双指长按 1.5 秒可退出）", flush=True)
                return ui
        raise RuntimeError("页面初始化超时")
    except BaseException as error:
        _release_ui(ui)
        if not isinstance(error, Exception):
            raise
        reason = str(error) if isinstance(error, RuntimeError) else type(error).__name__
    return _fallback_panel(url, args, panel, reason)


def _fallback_panel(url, args, panel, reason):
    closed = panel.closed
    if closed.is_set():
        return None
    # 始终复用原服务、端口和路径。没有 ctypes 或系统不允许控制导航栏时保留原生返回入口。
    panel.browser_ready.clear()
    open_target(url, args)
    if panel.browser_ready.wait(4):
        for delay in (.15, .35, .6):
            if closed.wait(delay):
                return None
            ui = None
            try:
                ui = _MainUI()
                if ui.hide_browser_bar(url) and not closed.is_set():
                    print(f"显示方式 · internalbrowser（已隐藏导航栏，全屏未启用：{reason}）", flush=True)
                    return ui
            except BaseException as error:
                # 中途失败时立即回滚，避免把浏览器的返回入口一直藏到服务退出。
                _release_ui(ui)
                if not isinstance(error, Exception):
                    raise
                break
            _release_ui(ui)
    if not closed.is_set():
        print(f"显示方式 · internalbrowser（导航栏未隐藏，可点终端图标返回，全屏未启用：{reason}）", flush=True)
    return None


# 本机面板只接受当前随机路径的请求。检测在线程里运行，界面可随时读取快照和取消。
class Panel:
    def __init__(self, args, baseline):
        self.args = args
        self.baseline = baseline
        self.settings = args.data_dir / "settings.json"
        self.lock = threading.RLock()
        self.closed = threading.Event()
        self.fullscreen_ready = threading.Event()
        self.browser_ready = threading.Event()
        self.cancel = threading.Event()
        self.last = time.monotonic()
        self.state = dict(phase="idle", job=0)
        self.report = None
        self.thread = None
        self.exits = {}
        self.exit_thread = None
        self.remind_loon = False
        self.backend_job = None
        self.backend_job_state = {"phase": "idle", "stage": "", "result": None, "message": ""}
        self.backend_job_cancel = threading.Event()
        self.backend_job_thread = None

    def exit_busy(self):
        return any(run.snapshot()["running"] for run in self.exits.values())

    def backend_busy(self):
        return self.backend_job_state["phase"] == "running"

    def report_action(self, action, data):
        """首页可以独立测出口，报告页的应用跳转仍需本轮报告。"""
        if action in ("exit-start", "exit-status"):
            if self.state["phase"] == "running":
                raise ValueError("正在检测节点入口，请等检测结束后再测出口。")
        elif self.state["phase"] != "done" or self.report is None:
            raise ValueError("请先完成节点检测。")
        if action == "exit-status":
            return {"runs": [run.snapshot() for run in self.exits.values()]}
        if self.exit_busy():
            raise ValueError("正在检测出口，请等本轮结束再切换应用或开始其他检测。")
        if action == "exit-start":
            if self.backend_busy():
                raise ValueError("后端筛选进行中，请结束后再测出口。")
            mode = data.get("mode")
            if mode not in ("purity", "media") or data.get("confirmed") is not True:
                raise ValueError("请确认已开启 Loon 并选好节点。")
            self.remind_loon = True
            run = ExitRun(mode)
            thread = threading.Thread(target=run.run, args=(self.closed,), daemon=True)
            try:
                thread.start()
            except RuntimeError:
                raise ValueError("未能启动出口检测，请稍后重试。") from None
            self.exit_thread = thread
            self.exits[mode] = run
            return {"runs": [r.snapshot() for r in self.exits.values()]}
        if action == "launch-loon":
            if data.get("confirmed") is not True:
                raise ValueError("请先确认通过 Loon 开启 VPN。")
            self.remind_loon = True
            url = LOON_URL
        else:
            config = read_dict(self.settings)
            if action == "save-store":
                value = store_url(data.get("url"))
                if value:
                    config["sub_store"] = value
                else:
                    config.pop("sub_store", None)
                atomic_write(self.settings, json.dumps(config))
                return {"saved": bool(value)}
            try:
                url = store_url(config.get("sub_store", ""))
            except ValueError:
                url = ""
            if action == "get-store" or not url:
                return {"url": url}
        # 只允许固定的 Loon 操作和本机保存过的地址，忽略请求附带的其他网址。
        if _in_ashell(self.args):
            return {"requested": open_ios_url(url)}
        return {"url": url}

    def save_probe(self, data):
        value = probe_url_value(data.get("url"))
        config = read_dict(self.settings)
        config["probe_url"] = value
        atomic_write(self.settings, json.dumps(config))
        self.args.probe_url, self.args.probe_target = value, probe_target(value)
        return {"saved": True, "probe_url": value}

    def backend_action(self, action, data):
        config_path = backend_config_path(self.args.data_dir)
        if action == "backend-list":
            values = backend_read_config(config_path, create=True)
            items = [{"url": value, "placeholder": value in BACKEND_PLACEHOLDERS} for value in values]
            return {"items": items, "job": self.backend_job_state.copy() if self.backend_busy() else None}
        if action == "backend-save":
            value = backend_address(data.get("url"))
            values = backend_read_config(config_path, create=True)
            old = data.get("old")
            if old is not None:
                old = backend_address(old)
                if old not in values:
                    raise ValueError("原地址已删除，请重新添加。")
                if value != old and value in values:
                    raise ValueError("该地址已保存，原地址未修改。")
                values[values.index(old)] = value
            elif values == list(BACKEND_PLACEHOLDERS) and value not in BACKEND_PLACEHOLDERS:
                values = [value]
            else:
                values.append(value)
            backend_write_config(config_path, values)
            return {"saved": True, "url": value}
        if action == "backend-delete":
            value = backend_address(data.get("url"))
            values = [item for item in backend_read_config(config_path, create=True) if item != value]
            backend_write_config(config_path, values)
            return {"deleted": True}
        if action == "backend-pipeline-status":
            if not self.backend_job or data.get("id") != self.backend_job:
                raise ValueError("没有这次筛选任务。")
            return self.backend_job_state.copy()
        if action == "backend-pipeline-cancel":
            if self.backend_job and data.get("id") == self.backend_job:
                self.backend_job_cancel.set()
            else:
                raise ValueError("没有这次筛选任务。")
            return {"ok": True}
        if action == "backend-pipeline":
            if self.state["phase"] == "running":
                raise ValueError("入口检测进行中，请完成后再筛选后端条目。")
            if self.exit_busy():
                raise ValueError("出口检测进行中，请结束后让 Loon 走 DIRECT 再筛选。")
            if self.backend_busy():
                raise ValueError("已有后端筛选任务，请等待完成。")
            backend = backend_address(data.get("url"))
            if backend in BACKEND_PLACEHOLDERS:
                raise ValueError("请先编辑示例地址。")
            selected = data.get("selected")
            keys = backend_selection(selected)
            # 在启动前固定本轮设置。后续编辑测活链接不会改变进行中的任务。
            options = argparse.Namespace(**vars(self.args))
            for key in ("workers", "timeout", "jitter", "probe_url"):
                if key in data:
                    setattr(options, key, data[key])
            if (type(options.workers) is not int or type(options.timeout) not in (int, float)
                    or type(options.jitter) not in (int, float)):
                raise ValueError("请检查检测设置，并发须为整数。")
            options.baseline = "off"
            configure(options, {})
            self.backend_job = secrets.token_urlsafe(12)
            self.backend_job_cancel = threading.Event()
            self.backend_job_state = {"id": self.backend_job, "phase": "running", "stage": "准备读取",
                                      "backend": backend, "items": len(keys), "step": "catalog",
                                      "detected": 0, "uploaded": 0, "failed": 0, "warnings": [],
                                      "result": None, "message": ""}
            thread = threading.Thread(target=self.run_backend, args=(backend, selected, options), daemon=True)
            self.backend_job_thread = thread
            try:
                thread.start()
            except RuntimeError as exc:
                self.backend_job_state.update(phase="error", message="无法启动筛选任务 · " + backend_reason(exc))
            return self.backend_job_state.copy()
        raise ValueError("后端服务动作无效。")

    def update_backend(self, **values):
        with self.lock:
            self.backend_job_state.update(values)

    def run_backend(self, backend, selected, options):
        try:
            result = backend_pipeline(backend, options, self.backend_job_cancel,
                                      self.update_backend, selected)
            message = "已取消" if result["interrupted"] else "处理结束"
            self.update_backend(phase="done", stage=message, result=result, message=message,
                                detected=result["detected"], uploaded=len(result["uploads"]),
                                failed=result["failed"], warnings=result["warnings"])
        except Exception as exc:
            self.update_backend(phase="error", message="筛选未完成 · " + backend_reason(exc), result=None)
        finally:
            self.last = time.monotonic()

    def update(self, **values):
        with self.lock:
            self.state.update(values)

    def run(self, args, saved, entries):
        try:
            report, interrupted = run_job(args, saved, entries, self.update, self.cancel)
            with self.lock:
                self.report = report
                self.args.timeout, self.args.workers = args.timeout, args.workers
                self.args.jitter, self.args.baseline = args.jitter, args.baseline
                self.args.probe_url, self.args.probe_target = args.probe_url, args.probe_target
                self.update(phase="done", interrupted=interrupted, saved=bool(read_dict(self.settings).get("urls")))
        except Cancelled:
            self.update(phase="error", message="已取消，尚未开始检测。已保留输入和上次报告。")
        except ValueError as exc:
            self.update(phase="error", message=str(exc))
        except Exception as exc:
            self.update(phase="error", message=f"检测未完成（{type(exc).__name__}）。请检查存储空间和输入后重试。")
        finally:
            self.last = time.monotonic()

    def start(self, data):
        args = argparse.Namespace(**vars(self.args))
        entries = data.get("source", "")
        if not isinstance(entries, str) or len(entries.encode("utf-8")) > MAX_BYTES:
            raise ValueError("输入最多 8 MiB，请拆分后再试。")
        for key in ("retry", "remember", "baseline", "cache"):
            if type(data.get(key)) is not bool:
                raise ValueError("请检查面板开关。")
        args.retry, args.remember = data["retry"], data["remember"]
        if args.retry:
            entries, args.remember = "", False
        elif not entries.strip():
            raise ValueError("请粘贴节点或订阅，或填入已保存的链接。")
        if (type(data.get("workers")) is not int or type(data.get("timeout")) not in (float, int)
                or type(data.get("jitter")) not in (float, int)):
            raise ValueError("请填写超时、并发和抖动，并发须为整数。")
        args.workers, args.timeout, args.jitter = data["workers"], data["timeout"], data["jitter"]
        args.probe_url = probe_url_value(data.get("probe_url", self.args.probe_url))
        args.probe_target = probe_target(args.probe_url)
        args.baseline = self.baseline if data["baseline"] else "off"
        args.cache = (self.args.cache or 300) if data["cache"] else 0
        saved = configure(args, read_dict(self.settings))
        self.cancel = threading.Event()
        self.report = None
        self.exits.clear()
        self.remind_loon = False
        self.state = dict(job=self.state["job"] + 1, phase="running", stage="准备输入", done=0, total=0,
                          ok=0, skipped=0, cached=0, invalid=0, reasons={}, warnings=[])
        self.thread = threading.Thread(target=self.run, args=(args, saved, entries), daemon=True)
        try:
            self.thread.start()
        except RuntimeError:
            self.thread = None
            self.update(phase="error", message="无法启动检测线程，请关闭其他任务后重试。")
        return self.state.copy()

    def request(self, data):
        if not isinstance(data, dict):
            raise ValueError("面板数据格式有误。")
        action = data.get("action")
        # 慢请求不能占用面板锁，否则首页初始化、查询进度和取消都会被阻塞。
        if action in ("backend-probe", "backend-catalog"):
            with self.lock:
                if self.closed.is_set():
                    raise ValueError("面板已关闭。")
                self.last = time.monotonic()
                backend = backend_address(data.get("url"))
                if backend in BACKEND_PLACEHOLDERS:
                    raise ValueError("请先编辑示例地址。")
                timeout = max(self.args.timeout, 10)
            if action == "backend-probe":
                return backend_probe(backend)
            catalog = backend_catalog(backend, timeout=timeout)
            # 展示列表只需要名称、计数和配对信息，避免把整份原文带入页面。
            for item in catalog["subscriptions"] + catalog["collections"]:
                item.pop("content", None)
                item.pop("url", None)
            return catalog
        with self.lock:
            self.last = time.monotonic()
            if self.closed.is_set():
                raise ValueError("面板已关闭。")
            if action == "save-probe":
                return self.save_probe(data)
            if isinstance(action, str) and action.startswith("backend-"):
                return self.backend_action(action, data)
            if action == "init":
                args = self.args
                return dict(timeout=args.timeout, workers=args.workers, jitter=args.jitter,
                            baseline=bool(args.baseline), host=self.baseline, cache=bool(args.cache),
                            version=VERSION, state=self.state.copy(), remind=self.remind_loon, hasExits=bool(self.exits),
                            probe_url=args.probe_url, saved=bool(read_dict(self.settings).get("urls")))
            tools = ("exit-start", "exit-status", "get-store", "save-store", "launch-store", "launch-loon")
            if action in ("status", "cancel", "result", *tools) and data.get("job") != self.state["job"]:
                raise ValueError("另一页面已启动新检测，请刷新。")
            if action in tools:
                return self.report_action(action, data)
            if action == "status":
                return self.state.copy()
            if action == "result" and self.report is not None:
                return self.report
            if action == "cancel" and self.state["phase"] == "running":
                self.cancel.set()
                return {"ok": True}
            if self.state["phase"] == "running":
                raise ValueError("已有检测正在进行，请等待完成或先取消。")
            if action == "start":
                if self.backend_busy():
                    raise ValueError("正在筛选后端条目，请等待本轮结束。")
                if self.exit_busy():
                    raise ValueError("正在检测出口，请结束后让 Loon 走 DIRECT 再测入口。")
                return self.start(data)
            if action == "saved":
                links = read_dict(self.settings).get("urls", [])
                if not isinstance(links, list) or not all(isinstance(link, str) for link in links):
                    links = []
                return {"urls": links}
            if action == "forget":
                config = read_dict(self.settings)
                config.pop("urls", None)
                atomic_write(self.settings, json.dumps(config))
            elif action == "close":
                self.backend_job_cancel.set()
                self.closed.set()
            elif action != "cancel":
                raise ValueError("当前没有可读取的检测结果。")
            return {"ok": True}


def serve_panel(args, baseline):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from socketserver import TCPServer

    panel = Panel(args, baseline)
    # 后端配置只在卡片读取时初始化，配置问题不影响原有检测和报告。
    mobile = not args.no_open and _in_ashell(args)
    path = "/" + secrets.token_urlsafe(24)

    class LocalServer(ThreadingHTTPServer):
        def server_bind(self):
            # 直接绑定回环地址，启动面板无需查询本机域名。
            TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

        def handle(self):
            # 撤下视图会中断 WebKit 预先打开的连接，未写完的 init 也不计为就绪。
            try:
                super().handle()
            except ConnectionError:
                pass

        def log_message(self, *unused):
            pass

        def reply(self, data, code=200, html=False):
            raw = (data if html else json.dumps(data, ensure_ascii=False, allow_nan=False,
                                                separators=(",", ":"))).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", ("text/html" if html else "application/json") + "; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("Referrer-Policy", "no-referrer")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.end_headers()
            self.wfile.write(raw)

        def allowed(self):
            return (self.path == path and self.headers.get("Host") == address and
                    self.headers.get("Origin", origin) == origin)

        def do_GET(self):
            if self.allowed():
                self.reply(panel_page(mobile), html=True)
            else:
                self.reply({}, 404)

        def do_POST(self):
            if not self.allowed() or self.headers.get_content_type() != "application/json":
                self.reply({}, 403)
                return
            try:
                length = int(self.headers.get("Content-Length", "0"))
                if not 0 < length <= 2 * MAX_BYTES:
                    raise ValueError
                data = json.loads(self.rfile.read(length).decode("utf-8"))
            except (ValueError, RecursionError, OSError):
                self.reply({"error": "输入过大或格式有误，请分批提交。"}, 400)
                return
            try:
                result = panel.request(data)
            except (ValueError, OverflowError) as exc:
                self.reply({"error": str(exc)}, 400)
            except OSError:
                self.reply({"error": "无法读写本机数据，请检查存储空间。"}, 500)
            else:
                self.reply(result)
                if mobile and data.get("action") == "init":
                    if data.get("display") == "fullscreen":
                        panel.fullscreen_ready.set()
                    elif data.get("display") == "internalbrowser":
                        panel.browser_ready.set()

    # 浏览器与 Python 都留在 a-Shell 内。空闲退出后，静态报告仍可单独打开。
    with LocalServer(("127.0.0.1", 0), Handler) as http:
        http.daemon_threads = False
        address = f"127.0.0.1:{http.server_port}"
        origin = "http://" + address
        print(f"EntryCheck {VERSION} · 仅本机访问。面板空闲 15 分钟后退出，Ctrl+C 可结束。")
        # 先让服务响应，再打开内置浏览器，避免等待首屏加载时互相阻塞。
        server = threading.Thread(target=http.serve_forever, args=(.2,), daemon=True)
        server.start()
        ui = None
        try:
            url = origin + path
            if mobile:
                ui = _present_panel(url, args, panel)
            else:
                open_target(url, args)
            while not panel.closed.wait(.5):
                if ui and ui.attached:
                    try:
                        if not ui.attached():
                            break
                    except Exception:
                        _release_ui(ui)
                        ui = None
                        ui = _fallback_panel(url, args, panel, "全屏视图连接中断")
                with panel.lock:
                    if (panel.state["phase"] != "running" and not panel.exit_busy()
                            and not panel.backend_busy() and time.monotonic() - panel.last > 900):
                        panel.closed.set()
        except KeyboardInterrupt:
            print("正在关闭面板并保存进度。")
        finally:
            with panel.lock:
                panel.closed.set()
                panel.cancel.set()
                panel.backend_job_cancel.set()
            _release_ui(ui)
            http.shutdown()
            server.join()
            if panel.thread:
                panel.thread.join()
            if panel.exit_thread:
                panel.exit_thread.join()
            if panel.backend_job_thread and panel.backend_job_thread.ident is not None:
                panel.backend_job_thread.join()
    print("面板已关闭。")
    return 0


def arguments(argv):
    parser = argparse.ArgumentParser(description="EntryCheck · 订阅入口检测和离线报告")
    parser.add_argument("--version", action="version", version="EntryCheck " + VERSION)
    parser.add_argument("--self-test", action="store_true", help="运行内置离线自测，不访问网络")
    parser.add_argument("--panel", action="store_true", help="打开本机图形面板，填写来源后开始检测")
    parser.add_argument("--url", action="append", default=[], help="HTTPS 订阅，可重复")
    parser.add_argument("--file", action="append", default=[], help="节点文件，可重复，- 表示标准输入")
    parser.add_argument("--paste", action="store_true", help="交互粘贴，单独输入 . 结束")
    parser.add_argument("--remember", action="store_true", help="以明文替换本机常用订阅列表")
    parser.add_argument("--forget", action="store_true", help="清除保存的订阅并退出")
    parser.add_argument("--retry", action="store_true", help="仅复测待复活名单，不读缓存")
    parser.add_argument("--timeout", type=float, help="DNS 或每轮连接超时秒数（默认 4）")
    parser.add_argument("-j", "--workers", type=int, help="同时检测节点数（默认 30）")
    parser.add_argument("--jitter", type=float, help="两轮允许的最大差值，毫秒（默认 150）")
    parser.add_argument("--cache", type=int, default=300, help="缓存秒数，0 清空并禁用（默认 300）")
    parser.add_argument("--baseline", help="直连 TLS 主机:端口，off 关闭")
    parser.add_argument("--probe-url", help="测活链接（默认 Cloudflare 204 地址）")
    parser.add_argument("--filter", help="替换默认名称过滤正则，空串禁用")
    parser.add_argument("--data-dir", type=Path, default=Path.home() / "Documents" / "EntryCheck",
                        help="本地数据目录（默认 ~/Documents/EntryCheck）")
    parser.add_argument("--no-open", action="store_true", help="生成后不自动打开")
    parser.add_argument("--ashell", action="store_true", help="用 a-Shell 打开，面板优先全屏，静态报告用 internalbrowser")
    args = parser.parse_args(argv)
    if args.panel and (args.url or args.file or args.paste or args.remember or args.retry or args.forget):
        parser.error("--panel 时请在面板中填写来源、管理订阅或复测")
    if args.retry and (args.url or args.file or args.paste or args.remember):
        parser.error("--retry 仅允许使用待复活名单")
    args.data_dir = args.data_dir.expanduser().resolve()
    return args


def configure(args, config):
    if args.jitter is None:
        old = config.get("jitter")
        args.jitter = old if args.panel and type(old) in (float, int) and 0 <= old <= 60000 else 150
    if args.baseline is None:
        args.baseline = "off" if args.panel and config.get("baseline_enabled") is False else DEFAULT_BASE
    for key, default, kind in (("timeout", 4.0, (float, int)), ("workers", 30, (int,))):
        if getattr(args, key) is None:
            old = config.get(key)
            if type(old) not in kind or not 0.1 <= old <= 60:
                old = default
            setattr(args, key, old)
    if not 0.1 <= args.timeout <= 60 or not 1 <= args.workers <= 60:
        raise ValueError("超时必须在 0.1–60 秒之间，并发必须是 1–60 的整数。")
    args.timeout = float(args.timeout)
    if not 0 <= args.jitter <= 60000 or not 0 <= args.cache <= 86400:
        raise ValueError("抖动阈值范围是 0–60000 毫秒，缓存范围是 0–86400 秒。")
    args.jitter = float(args.jitter)
    if args.baseline == "off":
        args.baseline = None
    else:
        try:
            endpoint = urlsplit("//" + args.baseline)
            if not endpoint.hostname or not endpoint.port or endpoint.username or endpoint.path or endpoint.query:
                raise ValueError
            args.baseline = _node_host(endpoint.hostname), endpoint.port
        except ValueError:
            raise ValueError("基准请填写 TLS 主机:端口，或 off。") from None
    if args.probe_url is None:
        old_probe = config.get("probe_url", DEFAULT_PROBE_URL)
        try:
            args.probe_url = probe_url_value(old_probe)
        except ValueError:
            args.probe_url = DEFAULT_PROBE_URL
    else:
        args.probe_url = probe_url_value(args.probe_url)
    args.probe_target = probe_target(args.probe_url)
    rule = args.filter if args.filter is not None else ("" if args.retry else DEFAULT_FILTER)
    try:
        args.pattern = re.compile(rule, re.I) if rule else None
    except (re.error, OverflowError, RecursionError):
        raise ValueError("过滤正则无效，请检查 --filter。") from None
    saved = config.get("urls", [])
    return saved if isinstance(saved, list) and all(isinstance(v, str) for v in saved) else []


def _in_ashell(args):
    return (args.ashell or sys.platform == "ios" or "/mobile/" in str(args.data_dir)
            or "SHORTCUTS" in os.environ or (args.panel and os.environ.get("TERM_PROGRAM") == "a-Shell"))


def open_target(target, args):
    command = "internalbrowser " + shlex.quote(str(target))
    print("静态报告" if isinstance(target, Path) else "本机面板", target, flush=True)
    if args.no_open:
        return
    print("a-Shell 打开命令", command, flush=True)
    try:
        if _in_ashell(args):
            try:
                import subprocess
                if subprocess.run(["internalbrowser", str(target)]).returncode == 0:
                    return
            except (OSError, ImportError, NotImplementedError, AttributeError):
                pass
            if os.system(command) == 0:
                return
        else:
            import webbrowser
            if webbrowser.open(target.as_uri() if isinstance(target, Path) else target):
                return
    except (ImportError, AttributeError, OSError, NotImplementedError):
        pass
    print("无法自动打开，请手动使用上面的命令。")


def main(argv=None):
    args = arguments(argv)
    if args.self_test:
        return self_test()
    folder = args.data_dir
    folder.mkdir(mode=0o700, parents=True, exist_ok=True)
    settings = folder / "settings.json"
    config = read_dict(settings)
    if args.forget:
        config.pop("urls", None)
        atomic_write(settings, json.dumps(config))
        print("已清除常用订阅。报告、待复活名单和缓存仍保留。")
        return 0
    baseline = args.baseline
    saved = configure(args, config)
    if args.panel:
        return serve_panel(args, baseline if baseline and baseline != "off" else DEFAULT_BASE)
    print(f"EntryCheck {VERSION} · 测入口时让 Loon 走 DIRECT，检测期间不要切出 a-Shell。Ctrl+C 可结束检测并保存进度。")
    report, interrupted = run_job(args, saved)
    open_target(folder / "report.html", args)
    return 130 if interrupted else (0 if report["rows"] else 1)


def run_job(args, saved, entries=None, notify=None, cancel=None):
    """命令行和面板共用输入、检测、报告和待复活名单。"""
    folder = args.data_dir
    settings, cached = folder / "settings.json", folder / "cache.json"
    report_file, retry_file = folder / "report.html", folder / "待复活.txt"
    print(f"超时 {args.timeout:g} 秒 · 并发 {args.workers} · 抖动上限 {args.jitter:g} ms")
    texts, info, warnings, urls = get_sources(args, saved, entries, notify, cancel)
    if notify:
        if not texts and warnings:
            raise ValueError("未取得订阅内容，已保留输入。请重试或改用节点原文。")
        notify(stage="解析并去重")
    if args.remember:
        if not urls:
            raise ValueError("保存常用订阅需要 HTTPS 链接，未更改已保存的订阅。")
        saved = urls
        print(f"已选择明文保存 {len(saved)} 条订阅，仅限个人设备使用。")
    config = read_dict(settings)
    config.update(urls=saved, workers=args.workers, timeout=args.timeout, probe_url=args.probe_url)
    if args.panel:
        config.update(jitter=args.jitter, baseline_enabled=bool(args.baseline))
    atomic_write(settings, json.dumps(config))
    nodes, stats = collect(texts, args.pattern)
    if notify:
        notify(stage="准备检测", total=len(nodes), invalid=stats["invalid"])
    print(f'识别 {stats["recognized"]} 行 · 未识别 {stats["invalid"]} 行 · 去重 {stats["duplicated"]} · '
          f'过滤 {stats["filtered"]} · 共 {len(nodes)} 个入口')
    now = time.time()
    cache = {k: v for k, v in read_dict(cached).items() if args.cache and valid_cache(v, now, args.cache)}
    results, baseline, interrupted = run_checks(nodes, args, cache, notify, cancel)
    if notify:
        notify(stage="保存报告")
    report = make_report(nodes, results, stats, baseline, info, warnings, interrupted)
    if nodes and (not args.retry or not (stats["invalid"] or stats["filtered"])):
        atomic_write(retry_file, retry_text(nodes, results, args.retry))
    elif args.retry:
        print("名单含未解析或被过滤的条目，保留原名单。")
    atomic_write(report_file, render(report))
    atomic_write(cached, json.dumps(cache))
    counts = Counter(r["status"] for r in report["rows"])
    print(f'可用 {counts["ok"]} · 失败 {counts["fail"]} · 未测 {counts["skip"]} · 解析失败 {stats["invalid"]}')
    if report["reasons"]:
        print("  ".join(f"{k} {v}" for k, v in report["reasons"].items()))
    if counts["fail"]:
        print("待复活名单", retry_file)
    print("检测结束。报告含凭据，请勿转发。")
    return report, interrupted


def self_test():
    """纯离线回归。只使用保留域名、文档地址和合成身份，不读取用户的设置。"""
    import unittest
    from contextlib import redirect_stdout
    from io import StringIO
    from types import SimpleNamespace
    from unittest.mock import Mock, patch

    uid = "00000000-0000-4000-8000-000000000001"
    sample_host, sample_port, sample_user = "example.com", 1080, "user1"
    sample_login = ":".join((sample_user, "pass"))
    sample_addr = ":".join((sample_host, str(sample_port)))
    feed = "".join(("https", "://", sample_host, "/feed?token=demo"))

    def sample_uri(scheme, credential, query="", label=""):
        return "".join((scheme, credential, "@", sample_addr, query, label))

    vless = sample_uri("vless://", uid, "?type=ws&security=tls&path=%2Fdemo", "#HK01")
    trojan_secret = quote("user1@pass", safe="")
    trojan = sample_uri("trojan://", trojan_secret, "?peer=example.com", "#东京")
    ss_auth = _b64(":".join(("aes-128-gcm", sample_user)))
    ss = sample_uri("ss://", ss_auth, label="#SG")
    vmess = "vmess://" + _b64(json.dumps(dict(v="2", ps="美国", add=sample_host, port=str(sample_port),
                                               id=uid, net="ws", tls="tls", aid=0, path="/a")))
    hy2 = sample_uri("hy2://", sample_user, "", "#香港")
    hy2_alt = sample_uri("hy2://", sample_user, "?alpn=h2", "#JP")
    hysteria = "".join(("hysteria", "://", sample_addr, "?auth=", sample_user, "#", quote("东京")))
    anytls = sample_uri(r"anytls\://", sample_user, "?sni=" + sample_host, "#SG")
    tuic = sample_uri("tuic://", ":".join((uid, sample_user)), "", "#SG")
    ip = "192.0.2.10"
    stop = threading.Event()
    panel_url = "http://127.0.0.1:12345/demo"

    def saved_subscription(backend, url, record):
        """严格区分单条详情和可下载结果，两次 GET 都只使用合成数据。"""
        name = quote(record["name"], safe="")
        if url == backend + "/api/sub/" + name:
            return 200, {}, json.dumps({"status": "success", "data": record}).encode()
        if url == backend + "/download/" + name + "?target=URI":
            if record.get("source") != "local" or record.get("mergeSources") in ("localFirst", "remoteFirst"):
                return 500, {}, b'{"status":"failed","error":{"details":"split"}}'
            return 200, {}, _b64(record["content"]).encode()
        raise AssertionError("未预期的请求")

    class BrowserUI(_MainUI):
        """模拟两个 WebView 的 UIKit 查询，保留实际的查找、修改、恢复逻辑。"""
        def __init__(self):
            self.pool = True
            self.web = self.hold = self.box = self.browser_page = None
            self.restore_bar = self.restore_swipe = False
            self.c = SimpleNamespace(c_bool=bool, c_ulong=int, c_double=float)
            self.k = self.string = str
            self.window = Mock(return_value="window")
            self.values = {
                "window": dict(rootViewController="root", subviews=["web", "other"]),
                "root": dict(presentedViewController=None),
                "other": dict(URL=panel_url + "-old"),
                "web": dict(URL=panel_url, window="window", superview="content", nextResponder="nav",
                            allowsBackForwardNavigationGestures=True),
                "content": dict(superview="window"),
                "nav": dict(topViewController="top", visibleViewController="top", isNavigationBarHidden=False),
                "top": dict(viewIfLoaded="content", presentedViewController=None),
            }
            self.writes = []

        def call(self, obj, name, *args, result=None):
            if name == "URLWithString:": return args[0]
            if name == "isEqual:": return obj == args[0]
            if name == "isKindOfClass:":
                return obj in ("web", "other") if args[0] == "WKWebView" else obj == "nav"
            if name == "isDescendantOfView:": return args[0] == "content"
            if name == "count": return len(obj)
            if name == "objectAtIndex:": return obj[args[0]]
            if name == "isHidden": return self.values[obj].get(name, False)
            if name == "alpha": return self.values[obj].get(name, 1.)
            return self.values[obj][name]

        def do(self, obj, name, value, *args):
            self.writes.append((obj, name, value))
            key = {"setNavigationBarHidden:animated:": "isNavigationBarHidden",
                   "setAllowsBackForwardNavigationGestures:": "allowsBackForwardNavigationGestures"}[name]
            self.values[obj][key] = value

        def drain(self):
            self.pool = None

    def simulated(values):
        samples = iter(values)
        def probe(*args):
            item = next(samples)
            return (None, item) if isinstance(item, str) else (item, "")
        resolver = SimpleNamespace(resolve=lambda *_: [ip, "2001:db8::1"])
        return measure(parse_node(vless), resolver, 1, 80, lambda _: True, stop, probe)

    class Offline(unittest.TestCase):
        def new_panel(self):
            folder = tempfile.TemporaryDirectory()
            self.addCleanup(folder.cleanup)
            args = arguments(["--panel", "--data-dir", folder.name])
            configure(args, {})
            return Panel(args, DEFAULT_BASE)

        def submit(self, panel, **changes):
            values = dict(action="start", source=hy2, baseline=False,
                          remember=False, cache=True, retry=False, workers=2, timeout=3.5, jitter=90)
            with redirect_stdout(StringIO()):
                state = panel.request(dict(values, **changes))
                panel.thread.join(5)
            self.assertFalse(panel.thread.is_alive())
            return panel.request(dict(action="status", job=state["job"]))

        def test_store_url(self):
            for link in ("https://store.test/#/a?b=2", "http://localhost:8000/", "https://[2001:db8::1]/"):
                self.assertEqual(store_url("  " + link + " "), link)
            for bad in (None, 1, "javascript:alert(1)", "file:///demo", "//store.test", "https://",
                        sample_uri("https://", sample_user),
                        "https://a:0", "http://a:65536", "https://a/\\b", "http://a/b c", "https://a/%xx",
                        "https://a/\nb", "https://a/" + "x"*8192):
                with self.subTest(value=str(bad)[:50]), self.assertRaises(ValueError):
                    store_url(bad)

        def test_store_local(self):
            panel = self.new_panel()
            job = self.submit(panel)["job"]
            def request(action, **args):
                return panel.request(dict(action=action, job=job, **args))
            self.assertEqual(request("launch-store"), {"url": ""})
            url = "https://store.test/#/sample-secret"
            for link in ("https://store.test/old", url):
                request("save-store", url=link)
                self.assertEqual(request("get-store")["url"], link)
            with self.assertRaises(ValueError):
                request("save-store", url="file:///demo")
            request("forget")
            self.assertEqual(read_dict(panel.settings)["sub_store"], url)
            job = self.submit(panel)["job"]
            self.assertEqual(request("get-store")["url"], url)
            for action in ("init", "status", "saved", "result", "exit-status"):
                self.assertNotIn("sample-secret", json.dumps(request(action)))
            for path in panel.settings.parent.iterdir():
                if path != panel.settings:
                    self.assertNotIn("sample-secret", path.read_text(encoding="utf-8"))
            request("save-store", url="")
            self.assertNotIn("sub_store", read_dict(panel.settings))

        def test_app_launch(self):
            panel = self.new_panel()
            panel.args.ashell = True
            job = self.submit(panel)["job"]
            url = "https://store.test/#/demo"
            panel.request(dict(action="save-store", job=job, url=url))
            with patch(__name__ + ".open_ios_url", return_value=False) as launch:
                with self.assertRaises(ValueError):
                    panel.request(dict(action="launch-loon", job=job))
                launch.assert_not_called()
                reply = panel.request(dict(action="launch-loon", job=job, confirmed=True, url="loon://off"))
                self.assertFalse(reply["requested"])
                launch.assert_called_once_with("loon://on")
                launch.return_value = True
                reply = panel.request(dict(action="launch-store", job=job, url="https://other.test/"))
                self.assertTrue(reply["requested"])
                launch.assert_called_with(url)
            self.assertTrue(panel.request(dict(action="init"))["remind"])
            self.assertEqual(self.submit(panel)["phase"], "done")

        def test_ios_jump_failure(self):
            ui = Mock()
            ui.do.side_effect = RuntimeError("unavailable")
            with patch(__name__ + "._MainUI", return_value=ui):
                self.assertFalse(open_ios_url(LOON_URL))
            ui.close.assert_called_once()
            self.assertEqual(ui.do.call_args.args[1], "openURL:options:completionHandler:")

        def test_public_addresses(self):
            for invalid in ("", None, 123, "example.test", "127.0.0.1", "::1", "fe80::1%en0",
                            "169.254.1.1", "10.0.0.1", "224.0.0.1", "192.0.2.1/24", "https://demo.test"):
                with self.assertRaises(ValueError):
                    public_ip(invalid)
            for invalid in (False, 101, -1, "n/a", float("nan"), "12/100"):
                with self.assertRaises(ValueError):
                    score_number(invalid)
            self.assertEqual(score_number("0"), 0)
            self.assertEqual(score_number(100), 100)
            for value in ("示例 192.0.2.1", "2001:db8::fa", "https://example.test"):
                self.assertEqual(short_text(value), "")

        def test_ipfinal(self):
            # 保留地址只在解析样本时放行，线上查询仍拒绝本机和私网地址。
            fields = ["日本", "AS64496 Example", "住宅", "原生", "纯净度", "89", "低风险"]
            doc = ('<svg xmlns="http://www.w3.org/2000/svg" aria-label="192.0.2.10 · 日本 · 东京 · 89">' +
                   "".join("<text>"+v+"</text>" for v in fields) + "</svg>")
            with patch(__name__ + ".public_ip", side_effect=lambda value: str(ipaddress.ip_address(value))):
                parsed = final_card(doc)
                self.assertEqual(parsed, dict(ip=ip, score=89, metric="纯净度", risk="低风险", geo="日本 · 东京",
                                              asn="AS64496 Example", kind="住宅 · 原生"))
                for bad in (doc.replace(">89<", ">2<"), "<!DOCTYPE svg>"+doc, "<html/>", "<svg>"):
                    with self.assertRaises(ValueError):
                        final_card(bad)

        def test_purity_json(self):
            samples = {
                "pure": (dict(fraudScore=0, isResidential=True, asOrganization="Example"), "风险系数", "住宅"),
                "check": (dict(geo=dict(consensus=dict(country="JP")), network=dict(asn="AS64496"),
                               risk=dict(score=0, level="low"), type=dict(type="hosting")), "风险分", "机房"),
                "cdn": (dict(quality=0, flags=dict(hosting=True)), "纯净度", "机房"),
                "ping": (dict(risk=dict(score=0, level="high"), flags=dict(vpn=True)), "风险分", "VPN"),
                "coffee": (dict(trust_score="0", is_datacenter=True), "信任分", "机房"),
            }
            with patch(__name__ + ".public_ip", side_effect=lambda value: str(ipaddress.ip_address(value))):
                for key, (data, metric, kind) in samples.items():
                    payload = json.dumps(dict(data, ip=ip, asn=64496, country="JP"))
                    r = purity_record(key, payload)
                    self.assertEqual((r["ip"], r["score"], r["metric"], r["kind"]), (ip, 0, metric, kind))
                    self.assertIn("AS64496", r["asn"])
                    self.assertEqual(r["geo"], "JP")
                    with self.assertRaises(ValueError):
                        purity_record(key, payload, "192.0.2.99")
                self.assertEqual(purity_record("clean", '<div data-score="76" data-ip-type="住宅">', ip)["score"], 76)
                with self.assertRaisesRegex(ValueError, "未公开"):
                    purity_record("clean", "<title>纯净度 100</title>", ip)

        def test_media_positive(self):
            demo = {
                "netflix": 'Netflix <script>{"isAvailable":true,"isOriginal":false}</script>',
                "youtube": 'YouTube Premium <script>{"GL":"JP","price":"¥900/month"}</script>',
                "chatgpt": 'ChatGPT <script>{"country":"JP","region":"Tokyo","authStatus":"logged_out"}</script>',
                "claude": "Claude · Continue with email", "gemini": "Google Gemini · Try Gemini",
                "disney": "Disney+ $8.99/mo.",
                "tiktok": ('TikTok<script id="__UNIVERSAL_DATA_FOR_REHYDRATION__">'
                           '{"__DEFAULT_SCOPE__":{"webapp.explore.categoryList":'
                           '{"statusCode":0,"categoryList":[{"name":"演示"}]}}}</script>'),
            }
            self.assertEqual(set(demo), set(MEDIA))
            for key, body in demo.items():
                with self.subTest(site=key):
                    path = urlsplit(MEDIA[key][1]).path
                    self.assertEqual(media_record(key, 200, path, body)["status"], "解锁")
                    self.assertEqual(media_record(key, 200, path, "<title>Just a moment</title>"+body)["status"], "失败")

        def test_media_evidence(self):
            for key in MEDIA:
                for code, path, body, state in [
                    (200, "/", "普通首页", "失败"), (200, "/", "not yet available in your region", "受限"),
                    (200, "/", "<script>not available in your country</script>", "失败"),
                    (200, "/", "Google Gemini Sign in", "失败"), (302, "/unsupported-country", "", "受限"),
                    (403, "/", '{"code":"unsupported_country_region_territory"}', "受限"),
                    (403, "/", "Forbidden", "失败"), (429, "/", "rate limited", "失败"), (451, "/", "", "受限")
                ]:
                    self.assertEqual(media_record(key, code, path, body)["status"], state)
            body = "Netflix · This title currently isn’t available to watch in your country."
            self.assertEqual(media_record("netflix", 200, "/title/81280792", body)["status"], "受限")

        def test_site_errors(self):
            with patch(__name__ + ".public_page") as fetch_page:
                for err, expected in [(URLError(socket.timeout()), "超时"), (ssl.SSLError(), "TLS 验证失败"),
                                      (socket.gaierror(), "域名解析失败"), (OSError(ip), "连接失败")]:
                    fetch_page.side_effect = err
                    self.assertEqual(check_site("pure"), dict(status="失败", detail=expected))
                fetch_page.side_effect = None
                for reply in [(503, "/", ip), (200, "/", "{}"), (200, "/", ip), (200, "/", "[]")]:
                    fetch_page.return_value = reply
                    result = check_site("pure")
                    self.assertEqual(result["status"], "失败")
                    self.assertNotIn(ip, result["detail"])
                fetch_page.reset_mock()
                self.assertEqual(check_site("check", "127.0.0.1")["status"], "失败")
                fetch_page.assert_not_called()

        def test_public_request(self):
            original = Request("".join(("https://", sample_host, "/page")))
            login_url = "".join(("https://", sample_user, "@", sample_host, "/"))
            for url in ("http://" + sample_host + "/page", "https://other.test", login_url):
                self.assertIsNone(ExitRedirect().redirect_request(original, None, 302, "", {}, url))
            with patch(__name__ + ".build_opener") as make:
                response = make.return_value.open.return_value
                response.code, response.url = 200, original.full_url
                response.read.return_value = b"sample"
                self.assertEqual(public_page(original.full_url), (200, "/page", "sample"))
                req = make.return_value.open.call_args.args[0]
                self.assertIsNone(req.data)
                self.assertEqual(req.get_method(), "GET")
                self.assertEqual({k.lower() for k,v in req.header_items()},
                                 {"user-agent", "accept-encoding", "accept-language", "cache-control"})

        def test_exit_routing(self):
            for primary in (True, False, None):
                lookups = []
                def probe(site, target):
                    if target:
                        lookups.append((site, target))
                    if (primary and site == "final") or (primary is not None and site == "pure"):
                        return dict(status="完成", ip=ip if site == "final" else "2001:db8::fa")
                    return dict(status="失败")
                run = ExitRun("purity")
                with patch(__name__ + ".check_site", side_effect=probe):
                    run.run(stop)
                expected = ip if primary else "2001:db8::fa"
                self.assertEqual(sorted(lookups), [] if primary is None else
                                 [(k,expected) for k in ("check", "clean", "coffee")])
                snap = run.snapshot()
                self.assertFalse(snap["running"])
                self.assertEqual(len(snap["rows"]), 7)
                self.assertEqual(snap["rows"][0]["name"], "IPFinal")
                self.assertTrue(all(row["status"] in ("完成", "失败") for row in snap["rows"]))

        def test_exit_timeout(self):
            release, finished = threading.Event(), threading.Event()
            def slow(site, target):
                if site == "netflix":
                    release.wait(2)
                    finished.set()
                return dict(status="解锁")
            run = ExitRun("media")
            with patch(__name__ + ".check_site", side_effect=slow), patch(__name__ + ".EXIT_TIMEOUT", .2):
                try:
                    run.run(stop)
                finally:
                    release.set()
                self.assertTrue(finished.wait(1))
            self.assertIn("超时", run.rows["netflix"]["detail"])
            self.assertEqual(run.rows["disney"]["status"], "解锁")

        def test_home_exit_without_report(self):
            panel = self.new_panel()
            self.assertEqual(panel.request(dict(action="exit-status", job=0)), {"runs": []})
            with self.assertRaises(ValueError):
                panel.request(dict(action="launch-loon", job=0, confirmed=True))
            with patch(__name__ + ".check_site", return_value=dict(status="失败", detail="本地模拟")) as probe:
                for mode in ("purity", "media"):
                    request = dict(action="exit-start", mode=mode, confirmed=True, job=0)
                    with self.assertRaises(ValueError):
                        panel.request(dict(request, confirmed=False))
                    panel.request(request)
                    panel.exit_thread.join(3)
                    self.assertFalse(panel.exit_busy())
                self.assertTrue(probe.called)
            init = panel.request({"action": "init"})
            self.assertTrue(init["remind"] and init["hasExits"] and init["baseline"])
            self.assertEqual(init["state"]["phase"], "idle")
            self.assertIsNone(panel.report)
            self.assertFalse(list(panel.args.data_dir.iterdir()))
            runs = panel.request(dict(action="exit-status", job=0))["runs"]
            self.assertEqual([r["mode"] for r in runs], ["purity", "media"])
            self.assertEqual(self.submit(panel)["phase"], "done")
            self.assertFalse(panel.request({"action": "init"})["hasExits"])

        def test_home_tools_layout(self):
            for mobile in (False, True):
                page = panel_page(mobile)
                home, report = page.split('<div id="reportView"')
                for key in ("purityBtn", "mediaBtn", "maskIp", "purityBox", "mediaBox", "baseline"):
                    self.assertEqual(home.count(f'id="{key}"'), 1)
                    self.assertNotIn(f'id="{key}"', report)
                    self.assertNotIn(f'id="{key}"', HTML)
                self.assertIn('id="direct"', report)
                self.assertIn('id="openLoon"', report)
                self.assertIn('id="openStore"', report)

        def test_probe_url_and_backend_slots(self):
            panel = self.new_panel()
            self.assertEqual(panel.args.probe_url, DEFAULT_PROBE_URL)
            self.assertEqual(probe_target(DEFAULT_PROBE_URL), ("cp.cloudflare.com", 80))
            root = "https://" + sample_host
            saved = root + "/generate_204"
            panel.request({"action": "save-probe", "url": saved})
            args = arguments(["--panel", "--data-dir", str(panel.args.data_dir)])
            configure(args, read_dict(panel.settings))
            self.assertEqual(args.probe_url, saved)
            self.assertEqual(args.probe_target, (sample_host, 443))
            self.assertEqual(panel.request({"action": "init"})["probe_url"], saved)
            path = backend_config_path(panel.args.data_dir)
            with patch(__name__ + ".backend_request") as network:
                first = panel.request(dict(action="backend-list"))
                self.assertEqual(first["items"], [dict(url=root, placeholder=True)])
                network.assert_not_called()
            panel.request(dict(action="backend-save", old=root + "/", url=root + "/one/"))
            self.assertEqual(backend_read_config(path, create=True), [root + "/one"])
            panel.request(dict(action="backend-delete", url=root + "/one"))
            self.assertEqual(backend_read_config(path, create=True), [])
            for name in ("one", "two", "three", "four"):
                panel.request(dict(action="backend-save", url=root + "/" + name))
            panel.request(dict(action="backend-save", old=root + "/two", url=root + "/new"))
            rows = Panel(args, DEFAULT_BASE).request(dict(action="backend-list"))["items"]
            self.assertEqual([r["url"] for r in rows], [root + "/" + n for n in ("one", "new", "three", "four")])

        def test_backend_legacy_config(self):
            panel = self.new_panel()
            root = "https://" + sample_host
            path = backend_config_path(panel.args.data_dir)
            old = [root + "/" + name for name in ("aaa", "bbb", "ccc")]
            backend_write_config(path, old)
            self.assertEqual(backend_read_config(path, create=True), [root])
            saved = [root + "/one", root + "/two"]
            backend_write_config(path, old + saved)
            self.assertEqual(backend_read_config(path, create=True), saved)
            self.assertEqual(read_dict(path)["backends"], saved)
            path.write_text("{", encoding="utf-8")
            with self.assertRaisesRegex(ValueError, "已保留"):
                panel.request(dict(action="backend-save", url=root + "/new"))
            self.assertEqual(path.read_text(encoding="utf-8"), "{")

        def test_backend_fake(self):
            """目录、配对标记和在线状态只使用内存响应。"""
            sample_node = "".join(("http://", "placeholder-account", "@", sample_host, ":80#sample"))
            backend = "http://" + sample_host + "/backend"
            rows = [{"name": "样例", "nodes": [sample_node]}, {"name": "样例" + BACKEND_SUFFIX, "count": 7}]
            replies = {
                backend: (200, {}, b"ok"),
                backend + "/api/subs": (200, {}, json.dumps({"data": {"subs": rows}}).encode()),
                backend + "/api/collections": (200, {}, json.dumps([dict(name="样例")]).encode()),
            }
            panel = self.new_panel()
            with patch(__name__ + ".backend_request", side_effect=lambda url, *a, **kw: replies[url]):
                catalog = panel.request(dict(action="backend-catalog", url=backend))
                first, other = catalog["subscriptions"]
                self.assertEqual((first["count"], other["count"]), (1, 7))
                self.assertTrue(first["filtered"] and other["is_filtered"])
                self.assertTrue(catalog["collections"][0]["filtered"])
                self.assertEqual(catalog["collections"][0]["target"], other["name"])
                self.assertNotIn("content", first)
                status = panel.request(dict(action="backend-probe", url=backend))
                self.assertTrue(status["online"])
                self.assertEqual(status["status"], 200)

        def test_backend_13_items(self):
            """复现 1/13 后停止的问题。保留真实队列、进度回调、任务线程与面板查询。"""
            panel = self.new_panel()
            backend = "https://" + sample_host + "/demo"
            names = [f"示例{i}" for i in range(1, 14)]
            rows = [dict(name=name, content=vless) for name in names]
            selected = [dict(kind="订阅", name=name) for name in names]
            payloads, snapshots = [], []
            entered, release = threading.Event(), threading.Event()
            def request(url, method="GET", payload=None, timeout=10):
                if method == "POST":
                    payloads.append(payload)
                    return 201, {}, b'{"status":"success"}'
                if payloads:
                    return saved_subscription(backend, url, payloads[-1])
                return 200, {}, json.dumps(rows if url.endswith("/subs") else []).encode()
            def measured(*a, **kw):
                entered.set()
                if not release.wait(4):
                    raise TimeoutError
                return 15, ""
            def update(**state):
                Panel.update_backend(panel, **state)
                if state.get("step"):
                    snapshots.append((state["step"], panel.backend_job_state["phase"], state["item"]))
            start = dict(action="backend-pipeline", url=backend, selected=selected, timeout=2.5,
                         jitter=100, workers=2, probe_url="https://" + sample_host + "/generate_204")
            with patch(__name__ + ".backend_request", side_effect=request), \
                    patch.object(Resolver, "resolve", return_value=[ip]), \
                    patch(__name__ + ".make_context", return_value=True), \
                    patch(__name__ + "._measure_probe", side_effect=measured) as measure_mock, \
                    patch.object(panel, "update_backend", side_effect=update), redirect_stdout(StringIO()):
                job = panel.request(start)
                query = dict(action="backend-pipeline-status", id=job["id"])
                try:
                    self.assertTrue(entered.wait(3))
                    state = panel.request(query)
                    self.assertEqual((state["phase"], state["step"], state["item"], state["items"]),
                                     ("running", "detect", 1, 13))
                    with self.assertRaisesRegex(ValueError, "已有后端"):
                        panel.request(start)
                finally:
                    release.set()
                    panel.backend_job_thread.join(5)
                state = panel.request(query)
                self.assertEqual(measure_mock.call_count, 26)
                self.assertEqual(measure_mock.call_args.args[4], 2.5)
                self.assertEqual(measure_mock.call_args.args[6], (sample_host, 443))
                self.assertEqual(panel.args.probe_url, DEFAULT_PROBE_URL)
            self.assertFalse(panel.backend_job_thread.is_alive())
            self.assertFalse(panel.backend_job_cancel.is_set())
            self.assertEqual((state["phase"], state["detected"], state["uploaded"], state["failed"]),
                             ("done", 13, 13, 0))
            self.assertEqual(state["warnings"], [])
            self.assertTrue(all(phase == "running" for _, phase, _ in snapshots))
            self.assertEqual([n for step, _, n in snapshots if step == "upload"], list(range(1, 14)))
            self.assertEqual([n for step, _, n in snapshots if step == "verify"], list(range(1, 14)))
            self.assertEqual([p["name"] for p in payloads], [name + BACKEND_SUFFIX for name in names])
            for p in payloads:
                self.assertEqual(p, dict(name=p["name"], source="local", content=vless, url="",
                                         mergeSources="", process=[]))

        def test_backend_pipeline_selection_and_errors(self):
            """读取、解析、检测和回传出错均继续。筛选版只原样回传，未勾选的条目不处理。"""
            panel = self.new_panel()
            backend = "https://" + sample_host + "/demo"
            rows = [dict(name="读取错误", url="/bad"), dict(name="内容错误", content="坏行"),
                    dict(name="检测错误", content=ss), dict(name="回传错误", content=trojan),
                    dict(name="原条目", content="\n".join([trojan, ss, vless])),
                    dict(name="原条目" + BACKEND_SUFFIX, content="旧内容"),
                    dict(name="另一条" + BACKEND_SUFFIX, content=_b64(ss + "\n" + ss)), dict(name="未选", url="/other")]
            names = [row["name"] for row in rows if row["name"] not in ("未选", "原条目" + BACKEND_SUFFIX)]
            selected = [dict(kind="订阅", name=name) for name in names]
            posted, reads, stages = [], [], []
            def request(url, method="GET", payload=None, timeout=10):
                if method in ("POST", "PATCH"):
                    posted.append((method, url, payload))
                    if payload["name"] == "回传错误" + BACKEND_SUFFIX:
                        return 200, {}, json.dumps(dict(status="error", message="拒绝写入")).encode()
                    return 200, {}, b'{}'
                reads.append(url)
                if posted:
                    return saved_subscription(backend, url, posted[-1][2])
                if url.endswith("/bad"):
                    raise RuntimeError("模拟读取失败")
                if url.endswith("/collections"):
                    return 200, {}, json.dumps([dict(name="原条目", url="/other")]).encode()
                return 200, {}, json.dumps(rows).encode()
            def measured(node, *a, **kw):
                if node["raw"] == ss:
                    return _failed("超时")
                return dict(status="ok", reason="", ms=35 if node["raw"] == trojan else 10)
            with patch(__name__ + ".backend_request", side_effect=request), \
                    patch(__name__ + ".measure", side_effect=measured) as probe, redirect_stdout(StringIO()):
                result = backend_pipeline(backend, panel.args, threading.Event(),
                                          lambda **state: stages.append(state), selected)
            self.assertEqual(reads[:3], [backend + path for path in ("/api/subs", "/api/collections", "/bad")])
            self.assertEqual(len(reads), 7)
            self.assertEqual(probe.call_count, 5)
            self.assertEqual(result["failed"], 4)
            self.assertEqual([u["name"] for u in result["uploads"]],
                             ["原条目" + BACKEND_SUFFIX, "另一条" + BACKEND_SUFFIX])
            self.assertEqual(len(posted), 3)
            self.assertEqual(posted[1][2]["content"], vless + "\n" + trojan)
            self.assertEqual(posted[2][2]["content"], ss + "\n" + ss)
            self.assertEqual(posted[0][:2], ("POST", backend + "/api/subs"))
            for method, url, record in posted[1:]:
                self.assertEqual((method, url), ("PATCH", backend + "/api/sub/" + quote(record["name"], safe="")))
                self.assertEqual((record["source"], record["url"], record["mergeSources"]), ("local", "", ""))
            self.assertEqual([u["count"] for u in result["uploads"]], [2, 2])
            for reason in ("模拟读取失败", "未识别", "超时", "拒绝写入"):
                self.assertIn(reason, "\n".join(result["warnings"]))
            self.assertEqual({s["step"] for s in stages}, {"read", "detect", "upload", "verify", "error"})
            self.assertEqual(len(stages[-1]["warnings"]), 4)
            self.assertFalse(result["interrupted"])

        def test_backend_collection_without_inline_content(self):
            """组合通过下载读取，结果保存为本地订阅。名称中的特殊字符按单段编码。"""
            panel = self.new_panel()
            root = "https://" + sample_host + "/panel"
            name = "示例 #一"
            calls, posted = [], []
            def reply(url, method="GET", payload=None, timeout=10):
                calls.append((method, url))
                if method == "POST":
                    posted.append(payload)
                    return 204, {}, b""
                if posted:
                    return saved_subscription(root, url, posted[0])
                if url.endswith("/api/subs"):
                    return 503, {}, b""
                if url.endswith("/api/collections"):
                    return 200, {}, json.dumps(dict(collections=[dict(name=name)])).encode()
                return 200, {}, _b64(vless).encode()
            selected = [dict(kind="组合", name=name)]
            with patch(__name__ + ".backend_request", side_effect=reply), \
                    patch(__name__ + ".measure", return_value=dict(status="ok", reason="", ms=12)), \
                    redirect_stdout(StringIO()):
                result = backend_pipeline(root, panel.args, threading.Event(), None, selected)
            target = quote(name + BACKEND_SUFFIX, safe="")
            self.assertEqual(calls, [("GET", root + "/api/subs"), ("GET", root + "/api/collections"),
                                     ("GET", root + "/download/collection/" + quote(name, safe="") + "?target=URI"),
                                     ("POST", root + "/api/subs"), ("GET", root + "/api/sub/" + target),
                                     ("GET", root + "/download/" + target + "?target=URI")])
            self.assertEqual(posted[0]["content"], vless)
            self.assertIn("503", result["warnings"][0])
            self.assertEqual(result["uploads"][0]["name"], name + BACKEND_SUFFIX)

        def test_backend_selection_guard(self):
            panel = self.new_panel()
            url = "https://" + sample_host + "/demo"
            original = dict(kind="组合", name="示例")
            paired = dict(kind="组合", name="示例" + BACKEND_SUFFIX)
            with patch(__name__ + ".backend_request") as network:
                for choice in (None, [], [{}], [original, paired], [original, dict(paired, kind="订阅")],
                               [original, dict(original, kind="订阅")]):
                    with self.assertRaises(ValueError):
                        panel.request(dict(action="backend-pipeline", url=url, selected=choice))
                network.assert_not_called()
            with patch(__name__ + ".backend_json") as send:
                backend_upload(url, original, vless, 3)
                self.assertEqual(send.call_args.args[:2], (url + "/api/subs", "POST"))
                self.assertEqual(send.call_args.args[2]["name"], paired["name"])
                self.assertEqual(send.call_args.args[2]["source"], "local")

        def test_backend_manual_checkboxes(self):
            panel = self.new_panel()
            self.assertEqual(panel.request({"action": "init"})["version"], VERSION)
            for mobile in (True, False):
                page = panel_page(mobile)
                self.assertIn('pick.checked = false;', page)
                self.assertNotIn("item.checked ??", page)
                self.assertIn('querySelectorAll("#backendCatalog .backendPick:checked")', page)
                self.assertIn('$("release").textContent = "v"+data.version', page)

        def test_backend_invalid_filtered_content(self):
            """坏行和只有空白、注释的筛选版都不能覆盖现有订阅。"""
            panel = self.new_panel()
            backend = "https://" + sample_host + "/demo"
            rows = [dict(name=str(i) + BACKEND_SUFFIX, content=text)
                    for i, text in enumerate((" \n", "# 注释", vless + "\n坏行", _b64("无效")))]
            selected = [dict(kind="订阅", name=row["name"]) for row in rows]
            with patch(__name__ + ".backend_request", side_effect=[
                    (200, {}, json.dumps(rows).encode()), (200, {}, b'[]')]) as network, \
                    patch(__name__ + ".run_checks") as checks:
                result = backend_pipeline(backend, panel.args, threading.Event(), None, selected)
                self.assertEqual(result["failed"], len(rows))
                self.assertEqual(result["uploads"], [])
                self.assertTrue(all("勾选原条目" in warning for warning in result["warnings"]))
                self.assertEqual(network.call_count, 2)
                checks.assert_not_called()
                with self.assertRaises(ValueError):
                    backend_upload(backend, selected[0], "  ", 1)
                self.assertEqual(network.call_count, 2)

        def test_backend_verify_failure_continues(self):
            """写入返回完整正确的 JSON 仍须独立读回。空、旧、错误结果不计数，也不自动重写。"""
            panel = self.new_panel()
            backend = "https://" + sample_host + "/demo"
            cases = ("空内容", "非文本", "错名", "远端", "合并", "旧内容", "详情错误",
                     "下载失败", "下载空", "下载坏行", "正常")
            rows = [dict(name=case + BACKEND_SUFFIX, content=vless) for case in cases]
            selected = [dict(kind="订阅", name=row["name"]) for row in rows]
            writes, reads, downloads = [], [], []
            def request(url, method="GET", payload=None, timeout=10):
                if url.endswith("/api/subs"):
                    return 200, {}, json.dumps(dict(status="success", data=rows)).encode()
                if url.endswith("/api/collections"):
                    return 200, {}, b'[]'
                if method == "PATCH":
                    writes.append(payload)
                    return 200, {}, json.dumps(dict(status="success", data=payload)).encode()
                record = writes[-1].copy()
                case = record["name"][:-len(BACKEND_SUFFIX)]
                if "/api/sub/" in url:
                    reads.append(case)
                    if case == "详情错误":
                        return 200, {}, b'{"status":"failed","error":{"message":"read error"}}'
                    record.update({"空内容": dict(content="", count=3), "非文本": dict(content=[vless]),
                                   "错名": dict(name="其他"), "远端": dict(source="remote"),
                                   "合并": dict(mergeSources="remoteFirst"), "旧内容": dict(content=trojan)
                                   }.get(case, {}))
                    return 200, {}, json.dumps(dict(status="success", data=record)).encode()
                downloads.append(case)
                if case == "下载失败":
                    return 500, {}, b""
                if case in ("下载空", "下载坏行"):
                    return 200, {}, b"" if case == "下载空" else b'{"error":"split"}'
                return saved_subscription(backend, url, record)
            with patch(__name__ + ".backend_request", side_effect=request):
                job = panel.request(dict(action="backend-pipeline", url=backend, selected=selected))
                panel.backend_job_thread.join(4)
                end = panel.request(dict(action="backend-pipeline-status", id=job["id"]))
            self.assertEqual((end["phase"], end["uploaded"], end["failed"]), ("done", 1, len(rows) - 1))
            self.assertEqual([w["name"] for w in writes], [row["name"] for row in rows])
            self.assertEqual(reads, list(cases))
            self.assertEqual(downloads, list(cases[-4:]))
            self.assertEqual(end["result"]["uploads"][0]["name"], rows[-1]["name"])
            self.assertTrue(all("读回验证失败" in warning for warning in end["warnings"]))
            self.assertTrue(all("可能已写入" in warning for warning in end["warnings"]))
            self.assertNotIn(vless, json.dumps(end, ensure_ascii=False))

        def test_backend_cancel_and_fatal_error(self):
            panel = self.new_panel()
            url = "https://" + sample_host + "/demo"
            item = dict(kind="订阅", name="示例" + BACKEND_SUFFIX)
            start = dict(action="backend-pipeline", url=url, selected=[item])
            def cancel_during_read(*args):
                panel.request(dict(action="backend-pipeline-cancel", id=panel.backend_job))
                return vless
            catalog = dict(subscriptions=[dict(item, is_filtered=True)], collections=[], warnings=[])
            with patch(__name__ + ".backend_catalog", return_value=catalog), \
                    patch(__name__ + ".backend_item_text", side_effect=cancel_during_read), \
                    patch(__name__ + ".backend_upload") as write:
                state = panel.request(start)
                panel.backend_job_thread.join(3)
                end = panel.request(dict(action="backend-pipeline-status", id=state["id"]))
                self.assertTrue(end["result"]["interrupted"])
                write.assert_not_called()
            with patch(__name__ + ".backend_catalog", side_effect=RuntimeError("模拟任务异常")):
                state = panel.request(start)
                panel.backend_job_thread.join(3)
                end = panel.request(dict(action="backend-pipeline-status", id=state["id"]))
                self.assertEqual(end["phase"], "error")
                self.assertIn("模拟任务异常", end["message"])

        def test_report_controls(self):
            nodes, stats = collect([trojan, hy2, ss, anytls], None)
            data = make_report(nodes, [simulated([55, 10, 45, 20]), _skipped(nodes[1]),
                                       simulated([25, 50, 35, 60]), _skipped(nodes[3])],
                               stats, {"ms": 12}, [], [], False)
            self.assertEqual([r.get("ms") for r in data["rows"]], [15, None, 30, None])
            for page in (render(data), panel_page(), panel_page(True)):
                self.assertIn('aria-controls="protoOptions"', page)
                self.assertIn('id="protoOptions" role="group"', page)
                self.assertIn('id="sort" type="button"', page)
                self.assertIn("延迟降序", page)
                self.assertIn("延迟升序", page)
                self.assertNotIn('<select id="proto"', page)
                self.assertNotIn('<select id="sort"', page)

        def test_exit_panel(self):
            panel = self.new_panel()
            request = dict(action="exit-start", mode="media", confirmed=True, job=0)
            panel.update(phase="running")
            with patch(__name__ + ".check_site") as probe, self.assertRaises(ValueError):
                panel.request(request)
            probe.assert_not_called()
            panel.update(phase="idle")
            request["job"] = self.submit(panel)["job"]
            for bad in (dict(job=0), dict(confirmed=False), dict(confirmed=1), dict(mode="other")):
                with self.assertRaises(ValueError):
                    panel.request(dict(request, **bad))
            ready = threading.Event()
            def probe(site, target):
                ready.wait(2)
                return dict(status="失败", detail="演示结果")
            with patch(__name__ + ".check_site", side_effect=probe):
                try:
                    self.assertTrue(panel.request(request)["runs"][0]["running"])
                    with self.assertRaises(ValueError):
                        self.submit(panel, loonOff=True)
                    with self.assertRaises(ValueError):
                        panel.request(request)
                finally:
                    ready.set()
                    panel.exit_thread.join(3)
            reply = panel.request(dict(request, action="exit-status"))
            self.assertFalse(reply["runs"][0]["running"])
            self.assertIn("演示结果", str(reply))
            self.assertNotIn("演示结果", str(panel.request(dict(request, action="result"))))
            self.submit(panel, loonOff=True)
            self.assertFalse(panel.exits)

        def test_mixed_input(self):
            blob = _b64("\n".join((hy2, hy2_alt)))
            for width in (10, 20, 30, 40, 50, 60, 64, len(blob)):
                rows = [blob[i:i+width] for i in range(0, len(blob), width)]
                links, raw = split_input([vless, feed, *rows, ss])
                self.assertEqual(links, [feed])
                nodes, stats = collect(raw, None)
                self.assertEqual((len(nodes), stats["invalid"]), (4, 0))
            _, raw = split_input([_b64(vless).rstrip("="), _b64(ss).rstrip("=")])
            self.assertEqual(len(collect(raw, None)[0]), 2)

        def test_mixed_paste_downloads(self):
            # 共 49 行，覆盖网页分隔符和含斜线的 Base64 身份段。下载与测量均为模拟。
            proxies = ["".join(("https", "://", sample_addr, "?tag=", str(i),
                                "&amp;security=tls&amp;sni=", sample_host)) for i in range(25)]
            for i in range(24):
                encoded = _b64(":".join((sample_user, "xx?" + str(i))))
                self.assertIn("/", encoded)
                proxies.append(sample_uri("https://", encoded))
            others = [sample_uri(scheme, sample_login) for scheme in
                      ("socks5://", r"http\://", r"https\://")]
            others.extend((hysteria, anytls, _b64(hy2)))
            source = "\r\n".join([*proxies, *others, "坏行", feed, feed])
            panel = self.new_panel()
            with patch(__name__ + ".fetch", return_value=(tuic, {})) as download, \
                    patch(__name__ + ".measure", return_value=_failed("超时")):
                state = self.submit(panel, source=source, remember=True)
            self.assertEqual(download.call_count, 1)
            self.assertEqual(download.call_args.args[0], feed)
            self.assertEqual(panel.request({"action": "saved"})["urls"], [feed])
            report = panel.request(dict(action="result", job=state["job"]))
            self.assertEqual(report["stats"], dict(recognized=56, invalid=1, filtered=0, duplicated=0))
            self.assertEqual((len(report["rows"]), state["skipped"]), (56, 4))
            self.assertEqual(report["warnings"], [])

        def test_node_markers_never_download(self):
            base = "".join(("https", "://", sample_addr))
            rows = [base + query for query in (
                "?x=1&amp;sni=" + sample_host, "?remark=HK", "?auth-str=" + sample_user,
                "?udp=true", "?security%3Dtls%26sni%3D" + sample_host,
                "?sNi=" + sample_host, "?%73ecurity=tls", "?auth_str=" + sample_user,
                "?username=" + sample_user, "#" + quote("香港"))]
            rows.extend("".join(("https", "://", sample_user, sep, sample_addr))
                        for sep in ("%40", "?pass@", "@"))
            with patch(__name__ + ".fetch", return_value=("", {})) as download, redirect_stdout(StringIO()):
                texts, _, warnings, urls = get_sources(self.new_panel().args, [], "\n".join(rows))
            self.assertEqual(download.call_count, 0)
            self.assertEqual((len(texts), warnings, urls), (len(rows), [], []))
            for row in rows:
                with self.assertRaises(ValueError):
                    safe_url(row)
            self.assertEqual(collect(texts, None)[1]["invalid"], 2)

        def test_proxy_query_and_aliases(self):
            # 网页分隔符与凭据内的转义字符不能混淆。
            password = "p&x=1"
            query = "".join(("?username=", sample_user, "&amp;password=", quote(password, safe=""),
                             "&amp;security=tls&amp;sni=", sample_host, "&amp;remark=", quote("香港")))
            node = parse_node("".join((r"http\://", sample_addr, query)))
            self.assertEqual((node["proto"], node["sni"], node["name"]), ("https", sample_host, "香港"))
            self.assertEqual((node["username"], node["password"]), (sample_user, password))
            socks = parse_node(sample_uri(r"socks\://", _b64(sample_login)))
            self.assertEqual((socks["proto"], socks["username"], socks["password"]), ("socks5", sample_user, "pass"))
            encoded = _b64(":".join((sample_user, "xx?")))
            proxy = sample_uri("https://", encoded)
            self.assertEqual(parse_node(proxy)["password"], "xx?")
            with self.assertRaises(ValueError):
                safe_url(proxy)
            self.assertTrue(is_subscription("".join(("https://", sample_host, "/repo@main/feed"))))
            for n in (node, socks, parse_node(sample_uri("http://", sample_login))):
                out = export_node(n, ip, "测试")
                self.assertFalse(out["errors"])
                self.assertEqual(parse_node(out["raw"])["password"], n["password"])
                self.assertEqual(out["clash"]["username"], sample_user)
                self.assertEqual(out["sing"]["server"], ip)
                self.assertIn(n["proto"].upper(), out["loon"])

        def test_ios_panel_page(self):
            page = panel_page(True)
            self.assertIn("confirmRemoval(", page)
            self.assertIn("visualViewport", page)
            self.assertIn("touchend", page)
            self.assertNotIn("confirmRemoval(", panel_page())
            self.assertNotIn("leaveHint", HTML)

        def test_fullscreen_ready(self):
            panel = self.new_panel()
            with patch(__name__ + "._MainUI") as ui, patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                ui.return_value.show.side_effect = lambda url: panel.fullscreen_ready.set()
                route = _present_panel(panel_url, None, panel)
                self.assertIs(route, ui.return_value)
                fallback.assert_not_called()
                _release_ui(route)
                ui.return_value.close.assert_called_once()

        def test_fullscreen_timeout(self):
            panel = self.new_panel()
            panel.fullscreen_ready.wait = panel.closed.wait = Mock(return_value=False)
            overlay, browser = Mock(), Mock()
            def open_browser(url, args):
                overlay.close.assert_called_once()
                panel.browser_ready.set()
            with patch(__name__ + "._MainUI", side_effect=[overlay, browser]), patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                fallback.side_effect = open_browser
                route = _present_panel(panel_url, None, panel)
                fallback.assert_called_once_with(panel_url, None)
                browser.hide_browser_bar.assert_called_once_with(panel_url)
                self.assertIs(route, browser)
                _release_ui(route)

        def test_fullscreen_no_runtime(self):
            panel = self.new_panel()
            with patch(__name__ + "._MainUI", side_effect=ImportError), patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                fallback.side_effect = lambda *_: panel.browser_ready.set()
                self.assertIsNone(_present_panel(panel_url, None, panel))
                fallback.assert_called_once_with(panel_url, None)

        def test_fullscreen_detached_during_startup(self):
            for ready in (True, False):
                panel = self.new_panel()
                panel.fullscreen_ready.wait = Mock(return_value=ready)
                with patch(__name__ + "._MainUI") as ui, patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()) as log:
                    ui.return_value.attached.return_value = None
                    self.assertIsNone(_present_panel(panel_url, None, panel))
                    self.assertTrue(panel.closed.is_set())
                    fallback.assert_not_called()
                    ui.return_value.close.assert_called_once()
                    self.assertNotIn("全屏 WKWebView", log.getvalue())

        def test_fallback_late_init(self):
            panel = self.new_panel()
            panel.browser_ready.wait = lambda _: panel.browser_ready.is_set()
            with patch(__name__ + "._MainUI") as ui, patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                fallback.side_effect = lambda *_: panel.fullscreen_ready.set()
                self.assertIsNone(_fallback_panel(panel_url, None, panel, "超时"))
                ui.assert_not_called()

        def test_browser_restore(self):
            for hidden, swipe in ((False, True), (True, True), (False, False), (True, False)):
                ui = BrowserUI()
                nav, web = ui.values["nav"], ui.values["web"]
                nav["isNavigationBarHidden"] = hidden
                web["allowsBackForwardNavigationGestures"] = swipe
                self.assertTrue(ui.hide_browser_bar(panel_url))
                self.assertTrue(nav["isNavigationBarHidden"])
                self.assertFalse(web["allowsBackForwardNavigationGestures"])
                ui.close()
                ui.close()
                self.assertEqual(nav["isNavigationBarHidden"], hidden)
                self.assertEqual(web["allowsBackForwardNavigationGestures"], swipe)
                self.assertEqual(len(ui.writes), 2 * (int(not hidden) + int(swipe)))
                self.assertTrue(all(obj in ("web", "nav") for obj, _, _ in ui.writes))

        def test_browser_scope(self):
            for obj, key, value in (
                ("web", "URL", None), ("web", "URL", panel_url + "#fullscreen"),
                ("web", "URL", panel_url + "?other"), ("web", "window", None),
                ("web", "isHidden", True), ("content", "alpha", 0),
                ("root", "presentedViewController", "other"), ("web", "nextResponder", None),
                ("nav", "visibleViewController", "other"), ("top", "viewIfLoaded", "other"),
            ):
                with self.subTest(obj=obj, key=key, value=value):
                    ui = BrowserUI()
                    ui.values[obj][key] = value
                    self.assertFalse(ui.hide_browser_bar(panel_url))
                    ui.close()
                    self.assertFalse(ui.writes)
                    ui = BrowserUI()
                    self.assertTrue(ui.hide_browser_bar(panel_url))
                    ui.writes.clear()
                    ui.values[obj][key] = value
                    ui.close()
                    self.assertFalse(ui.writes)

        def test_browser_replaced(self):
            for switch_window in (False, True):
                ui = BrowserUI()
                self.assertTrue(ui.hide_browser_bar(panel_url))
                ui.writes.clear()
                if switch_window:
                    ui.window.return_value = "different"
                else:
                    ui.values["new"] = ui.values["top"].copy()
                    ui.values["nav"].update(topViewController="new", visibleViewController="new")
                ui.close()
                self.assertFalse(ui.writes)

        def test_browser_rollback(self):
            panel, ui = self.new_panel(), BrowserUI()
            panel.closed.wait = Mock(return_value=False)
            def fail_after_write(obj, name, value, *args):
                BrowserUI.do(ui, obj, name, value, *args)
                if obj == "nav" and value:
                    raise RuntimeError("界面中断")
            ui.do = fail_after_write
            with patch(__name__ + "._MainUI", return_value=ui), patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                fallback.side_effect = lambda *_: panel.browser_ready.set()
                self.assertIsNone(_fallback_panel(panel_url, None, panel, "超时"))
            self.assertEqual(len(ui.writes), 4)
            self.assertFalse(ui.values["nav"]["isNavigationBarHidden"])
            self.assertTrue(ui.values["web"]["allowsBackForwardNavigationGestures"])
            self.assertFalse(ui.pool)

        def test_browser_switch_between_writes(self):
            ui = BrowserUI()
            def switch_page(*args):
                BrowserUI.do(ui, *args)
                ui.values["web"]["URL"] = panel_url + "-new"
            ui.do = switch_page
            self.assertFalse(ui.hide_browser_bar(panel_url))
            ui.close()
            self.assertEqual(ui.writes, [("web", "setAllowsBackForwardNavigationGestures:", False)])

        def test_browser_retry(self):
            panel = self.new_panel()
            panel.closed.wait = Mock(return_value=False)
            old, current = BrowserUI(), BrowserUI()
            old.values["web"]["URL"] = panel_url + "-old"
            with patch(__name__ + "._MainUI", side_effect=[old, current]), patch(__name__ + ".open_target") as fallback, redirect_stdout(StringIO()):
                fallback.side_effect = lambda *_: panel.browser_ready.set()
                ui = _fallback_panel(panel_url, None, panel, "加载失败")
            self.assertIs(ui, current)
            self.assertFalse(old.writes)
            self.assertFalse(old.pool)
            ui.close()
            self.assertFalse(current.values["nav"]["isNavigationBarHidden"])

        def test_panel_options(self):
            panel = self.new_panel()
            init = panel.request({"action": "init"})
            self.assertEqual((init["workers"], init["jitter"], init["timeout"], init["baseline"]),
                             (30, 150, 4, True))
            for bad in [dict(timeout=0), dict(workers=2.5), dict(jitter=-1), dict(source=" ")]:
                with self.assertRaises(ValueError):
                    self.submit(panel, **bad)
            self.assertIsNone(panel.thread)

        def test_panel_saved(self):
            panel = self.new_panel()
            with patch(__name__ + ".fetch", return_value=(hy2, {})):
                s = self.submit(panel, source=feed, remember=True)
            self.assertEqual(s["phase"], "done")
            self.assertEqual(panel.request({"action": "saved"})["urls"], [feed])
            self.assertNotIn(feed, json.dumps(panel.request({"action": "init"})))
            args = arguments(["--panel"])
            configure(args, read_dict(panel.settings))
            self.assertEqual((args.workers, args.jitter, args.timeout, args.baseline), (2, 90, 3.5, None))
            panel.request({"action": "forget"})
            self.assertEqual(panel.request({"action": "saved"})["urls"], [])

        def test_panel_failed_fetch(self):
            panel = self.new_panel()
            self.submit(panel)
            file = panel.args.data_dir / "report.html"
            before = file.read_bytes()
            with patch(__name__ + ".fetch", side_effect=URLError(TimeoutError())):
                s = self.submit(panel, source=feed)
            self.assertEqual(s["phase"], "error")
            self.assertIn("拉取失败", s["warnings"][0])
            self.assertEqual(file.read_bytes(), before)

        def test_panel_progress(self):
            panel = self.new_panel()
            with patch(__name__ + ".measure", return_value=_failed("超时")):
                s = self.submit(panel, source=ss + "\n坏数据")
            self.assertEqual((s["done"], s["total"], s["invalid"], s["reasons"]), (1, 1, 1, {"超时": 1}))
            report = panel.request(dict(action="result", job=s["job"]))
            self.assertEqual(report["reasons"], {"超时": 1, "解析失败": 1})
            with self.assertRaises(ValueError):
                panel.request(dict(action="result", job=s["job"]-1))

        def test_panel_cancel(self):
            panel = self.new_panel()
            cancel = threading.Event()
            cancel.set()
            results, _, interrupted = run_checks([parse_node(ss)], panel.args, {}, cancel=cancel)
            self.assertTrue(interrupted)
            self.assertEqual(results, [None])
            panel.update(phase="running")
            with self.assertRaises(ValueError):
                panel.request(dict(action="start"))
            panel.request(dict(action="cancel", job=0))
            self.assertTrue(panel.cancel.is_set())

        def test_panel_report_offline(self):
            panel = self.new_panel()
            s = self.submit(panel)
            self.assertEqual((s["phase"], s["skipped"], s["ok"]), ("done", 1, 0))
            html = (panel.args.data_dir / "report.html").read_text(encoding="utf-8")
            self.assertNotIn("connect-src", html)
            self.assertNotIn('id="editor"', html)
            self.assertIn("connect-src 'self'", panel_page())
            self.assertNotIn("@@DATA@@", panel_page())

        def test_panel_retry_empty(self):
            panel = self.new_panel()
            s = self.submit(panel, retry=True)
            self.assertEqual(s["phase"], "error")
            self.assertIn("待复活", s["message"])
            panel.request(dict(action="close"))
            self.assertTrue(panel.closed.is_set())

        def test_subscription(self):
            data = "\ufeff# 备注\n" + vless + "\n" + ss + "\n;ignore\n"
            encoded = _b64(data).rstrip("=")
            self.assertEqual(subscription_lines(encoded[:20] + "\n" + encoded[20:]), [vless, ss])
            self.assertEqual(subscription_lines(data), [vless, ss])
            self.assertTrue(is_subscription("https://example.com/feed"))
            self.assertFalse(is_subscription("https://example.com:1080"))
            self.assertFalse(is_subscription("https://example.com?type=ws"))
            self.assertFalse(is_subscription("http://example.com/feed"))

        def test_traffic(self):
            self.assertEqual(traffic_info("Total=10;download=3;upload=4;expire=1234"),
                             {"remaining": 3, "expire": 1234})
            self.assertIsNone(traffic_info("total=1024; expire=0")["remaining"])

        def test_region_and_filter(self):
            self.assertEqual(region_name("【HK-1】"), ("🇭🇰", "香港"))
            self.assertEqual(region_name("东京 · 低倍")[1], "日本")
            self.assertEqual(region_name("示例")[1], "未知")
            lines = [vless, vless.replace("HK01", "东京"), ss+" 2.5x", trojan+"剩余流量", "坏数据"]
            nodes, stats = collect(["\n".join(lines)], re.compile(DEFAULT_FILTER))
            self.assertEqual((len(nodes), stats), (1, dict(recognized=4, invalid=1, duplicated=1, filtered=2)))

        def test_bad_input(self):
            bad_ss = "".join(("ss://", "@@"))
            bad_trojan = sample_uri("trojan://", "user1", "", "")[:-len(str(sample_port))] + "0"
            bad_vless = sample_uri("vless://", "wrong", "", "")[:-len(str(sample_port))] + "3"
            for uri in ["bad", bad_ss, "vmess://e30=", bad_trojan,
                        bad_vless, trojan.replace("peer=", "peer=x&peer=")]:
                with self.assertRaises(ValueError):
                    parse_node(uri)

        def test_ss_legacy_ipv6(self):
            legacy = _b64(":".join(("aes-256-gcm", sample_user, "part")) + "@" + sample_host + ":" + str(sample_port))
            n = parse_node("".join(("ss://", legacy)))
            self.assertEqual((n["host"], n["password"]), (sample_host, "user1:part"))
            out = export_node(n, sample_host, "测试")
            self.assertEqual(parse_node(out["raw"])["host"], sample_host)
            self.assertEqual(out["sing"]["type"], "shadowsocks")

        def test_pin_ws(self):
            for uri in [vmess, vless]:
                n = parse_node(uri)
                out = export_node(n, ip, "香港 01")
                saved = parse_node(out["raw"])
                self.assertEqual((saved["host"], saved["name"], saved["sni"], saved["ws_host"]),
                                 (ip, "香港 01", n["host"], n["host"]))
                self.assertEqual(out["clash"]["ws-opts"]["headers"]["Host"], n["host"])
                self.assertEqual(out["sing"]["tls"]["server_name"], n["host"])
                self.assertIn("over-tls=true", out["loon"])

        def test_trojan(self):
            out = export_node(parse_node(trojan), ip, "JP")
            self.assertIn('Trojan,192.0.2.10,1080,"user1@pass"', out["loon"])
            self.assertEqual(out["clash"]["sni"], sample_host)
            self.assertEqual(parse_node(out["raw"])["password"], "user1@pass")
            proxy_uri = sample_uri("https://", sample_login)
            proxy = export_node(parse_node(proxy_uri), ip, "代理")
            self.assertIn("HTTPS,192.0.2.10,1080", proxy["loon"])
            self.assertEqual(proxy["clash"]["type"], "http")
            self.assertEqual(proxy["sing"]["type"], "http")

        def test_unrepresentable(self):
            out = export_node(parse_node(vless.replace("type=ws", "type=xhttp")), ip, "HK")
            self.assertEqual(set(out["errors"]), {"sing", "loon", "clash"})
            self.assertIn("type=xhttp", out["raw"])

        def test_udp_skip(self):
            for uri in (hy2, tuic,
                        vless.replace("type=ws", "type=quic")):
                self.assertEqual(measure(parse_node(uri), None, 1, 2, None, stop)["status"], "skip")

        def test_multi_ip(self):
            r = simulated([55, 10, 45, 20])
            self.assertEqual((r["ms"], r["ip"], r["delta"]), (15, "2001:db8::1", 10))

        def test_jitter(self):
            self.assertEqual(simulated([1, "连接拒绝", 100])["reason"], "抖动过大")
            self.assertEqual(simulated([10, 20, 130, 26])["ms"], 23)
            self.assertEqual(simulated([10, "连接拒绝", "超时"])["reason"], "超时")

        def test_failures(self):
            for exc, expected in [(socket.timeout(), "超时"), (ssl.SSLError(), "TLS 失败"),
                                  (socket.gaierror(), "DNS 失败"), (ConnectionRefusedError(), "连接拒绝")]:
                self.assertEqual(failure(exc, "tcp"), expected)

        def test_cache(self):
            n = parse_node(vless)
            args = SimpleNamespace(cache=30, timeout=1, jitter=80, retry=False, baseline=None)
            record = dict(simulated([10, 100, 20, 101]), at=time.time())
            self.assertTrue(valid_cache(record, time.time(), 30))
            self.assertFalse(valid_cache(record, time.time()+31, 30))
            result, _, _ = run_checks([n], args, {cache_key(n, args): record})
            self.assertTrue(result[0]["cached"])

        def test_cancelled_retry(self):
            nodes = list(map(parse_node, [vless, ss, trojan]))
            results = [_failed("超时"), {"status": "ok"}, None]
            self.assertEqual(retry_text(nodes, results, True).splitlines(), [vless, trojan])
            self.assertEqual(retry_text(nodes, results, False).splitlines(), [vless])

        def test_unmeasured_report_exports(self):
            alias = sample_uri("hysteria2://", sample_user, "?sni=" + sample_host, "#HK")
            raw = [hysteria, alias, anytls, tuic]
            source = "\n".join([*raw, alias, hy2 + "剩余流量", "坏行"])
            panel = self.new_panel()
            with patch(__name__ + ".fetch") as download, patch(__name__ + ".measure") as probe:
                state = self.submit(panel, source=source)
            download.assert_not_called()
            probe.assert_not_called()
            self.assertEqual((state["skipped"], state["ok"], state["done"]), (4, 0, 4))
            report = panel.request(dict(action="result", job=state["job"]))
            self.assertEqual(report["stats"], dict(recognized=6, invalid=1, filtered=1, duplicated=1))
            self.assertEqual(report["reasons"], {"解析失败": 1})
            self.assertEqual([r["proto"] for r in report["rows"]], ["hysteria", "hy2", "anytls", "tuic"])
            for row, uri in zip(report["rows"], raw):
                self.assertEqual(row["status"], "skip")
                self.assertNotIn("rank", row)
                self.assertNotIn("ip", row)
                self.assertEqual(row["out"]["raw"], _normalize_scheme(uri))
                self.assertEqual(set(row["out"]["errors"]), {"loon", "clash", "sing"})
            self.assertIn("AnyTLS", report["rows"][2]["reason"])
            self.assertFalse((panel.args.data_dir / "待复活.txt").read_bytes())
            self.assertEqual((panel.args.data_dir / "report.html").read_text(encoding="utf-8"), render(report))

        def test_report_cancelled_and_failed(self):
            nodes, stats = collect([vless, ss], None)
            report = make_report(nodes, [None, _failed("超时")], stats, {}, [], [], True)
            unfinished, failed = report["rows"]
            self.assertEqual(unfinished["out"]["raw"], vless)
            self.assertEqual(unfinished["out"]["clash"]["server"], sample_host)
            self.assertEqual(failed["raw"], ss)
            self.assertNotIn("out", failed)
            self.assertEqual(report["reasons"], {"超时": 1})

        def test_report(self):
            nodes, stats = collect([ss+"%3C%2Fscript%3E"], None)
            data = make_report(nodes, [simulated([40, 25, 42, 21])], stats, {"ms": 30}, [], [], False)
            self.assertEqual((data["rows"][0]["rank"], data["rows"][0]["net"]), (1, -7))
            html = render(data)
            self.assertEqual(html.count("</script>"), 2)
            self.assertIn(r"\u003c/script\u003e", html)

        def test_options(self):
            args = arguments(["--workers", "1", "--baseline", "off"])
            configure(args, {"workers": 4, "timeout": 2.5})
            self.assertEqual((args.workers, args.timeout, args.baseline), (1, 2.5, None))
            with self.assertRaises(ValueError):
                configure(arguments(["--filter", "["]), {})

    suite = unittest.defaultTestLoader.loadTestsFromTestCase(Offline)
    return int(not unittest.TextTestRunner(verbosity=2).run(suite).wasSuccessful())


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\n已停止。")
    except (OSError, ValueError, RuntimeError) as error:
        sys.exit(f"未完成：{error}")
