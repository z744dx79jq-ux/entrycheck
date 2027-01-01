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

VERSION = "2.2.0"
BATCH = 100
MAX_BYTES = 8 * 1024 * 1024
DEFAULT_BASE = "www.apple.com:443"
QUIC = "UDP/QUIC 未测"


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


def _uri_fields(proto: str, body: str):
    # 先分隔再解码。SS 兼容整串 Base64、SIP002 的 Base64URL 和明文转义形式。
    authority, _, query = body.partition("?")
    params = {}
    for part in query.split("&"):
        if part:
            key, _, value = part.partition("=")
            key = unquote(key, errors="strict")
            if key in params:
                raise ValueError("URI 参数重复")
            params[key] = unquote(value, errors="strict")
    legacy = proto == "ss" and "@" not in authority
    if legacy:
        authority = _base64_text(unquote(authority.rstrip("/"), errors="strict"))
    user, _, address = authority.rpartition("@")
    if not legacy:
        user = unquote(user, errors="strict")
    if proto == "ss" and ":" not in user:
        user = _base64_text(user)
    endpoint = urlsplit("//" + address)
    if not user or not endpoint.hostname or not endpoint.port or endpoint.path not in ("", "/"):
        raise ValueError("缺少身份信息、地址或端口")
    return params, user, endpoint.hostname, endpoint.port


def parse_node(raw: str) -> dict:
    """保留原 URI 与未消费的参数，以便导出和再次检测。"""
    raw = raw.strip()
    proto, sep, data = raw.partition("://")
    proto = proto.lower()
    if proto == "hysteria2":
        proto = "hy2"
    if not sep or proto not in {"vless", "vmess", "trojan", "ss", "hy2", "tuic"}:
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
    if not isinstance(host, str) or not isinstance(user, str) or not user.strip():
        raise ValueError("缺少主机名或身份信息")
    if not re.fullmatch(r"[0-9]{1,5}", str(port)) or not 1 <= int(port) <= 65535:
        raise ValueError("端口无效")
    host = _node_host(host)

    def option(*keys, default=""):
        for key in keys:
            if params.get(key) not in (None, ""):
                return str(params[key])
        return default

    uid = password = method = ""
    if proto in {"vmess", "vless"}:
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

    udp = proto in {"hy2", "tuic"}
    network = option("net" if vmess_json else "type", default="tcp").lower()
    network = "quic" if udp else "tcp" if network == "raw" else network
    default_security = "tls" if proto == "trojan" or udp else "none"
    security = option("tls", default="none") if vmess_json else option("security", "tls", default=default_security)
    security = {"1": "tls", "true": "tls", "0": "none", "false": "none"}.get(security.lower(), security.lower())
    if security not in {"none", "tls", "reality"}:
        raise ValueError("未知 TLS 类型")
    sni = option("sni", "serverName", "servername", "peer")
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
    insecure = option("allowInsecure", "insecure", "skip-cert-verify", "allow_insecure").lower() in {"true", "1", "yes"}
    alpn = [v.strip() for v in option("alpn").split(",") if v.strip()]
    if any(ord(c) < 32 or ord(c) == 127 for c in user + sni + ws_host + raw + "".join(map(str, params.values()))):
        raise ValueError("节点包含控制字符")
    if sni:
        sni = _node_host(sni)
    return dict(proto=proto, host=host, port=int(port), name=name or host, uuid=uid,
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
    else:
        user = n["raw"].split("://", 1)[1].split("#", 1)[0].split("?", 1)[0].rsplit("@", 1)[0]
    server = f"[{address}]" if ":" in address else address
    query = ("/?" if proto == "ss" else "?") + urlencode(p, quote_via=quote) if p else ""
    return f'{proto}://{user}@{server}:{n["port"]}{query}#{quote(name, safe="")}'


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
               "trojan": "Trojan"}[proto], server, str(n["port"])]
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
    data = {"type": "shadowsocks" if sing and proto == "ss" else proto, "server": server,
            "tag" if sing else "name": name, "server_port" if sing else "port": n["port"]}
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
    result = {"raw": _uri(n, address, name), "errors": {}}
    for fmt in ("loon", "clash", "sing"):
        try:
            if n["proto"] not in {"ss", "vmess", "vless", "trojan"} or n["network"] not in {"tcp", "ws", "grpc"}:
                raise ValueError("该传输仅提供 URI")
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


def untested(n):
    return (n["proto"] in {"hy2", "tuic"} or n["network"] in {"quic", "kcp", "mkcp", "udp"}
            or (n["tls"] and bool(n["alpn"]) and all(v.startswith("h3") for v in n["alpn"])))


def _failed(reason):
    return {"status": "fail", "reason": reason}


def measure(n, resolver, timeout, jitter, context, stop, probe=connect_ms):
    if untested(n):
        return {"status": "skip", "reason": QUIC}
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
            ms, error = probe(ip, n["port"], ctx, n["sni"] or n["host"], timeout)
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
    return f"{VERSION}:{args.timeout}:{args.jitter}:{node_key(node)}"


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
            results[idx] = {"status": "skip", "reason": QUIC}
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
    stop = cancel if cancel is not None else threading.Event()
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
                value = measure(nodes[i], resolver, args.timeout, args.jitter, context, stop)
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
        if stop.is_set():
            raise Cancelled
        if jobs or (hits and args.baseline):
            resolver = Resolver(max(1, min(len(jobs), args.workers)), stop)
            if args.baseline:
                if notify:
                    notify(stage="测量直连基准", done=done, total=total, ok=available, cached=hits,
                           skipped=initial_done-hits, reasons=dict(reasons))
                print("正在测直连基准…", flush=True)
                host, port = args.baseline
                target = dict(host=host, port=port, proto="https", tls=True, sni=host, network="tcp", alpn=[])
                baseline = measure(target, resolver, args.timeout, float("inf"), context, stop)
                print("直连基准", f'{baseline["ms"]:.1f} ms' if "ms" in baseline else baseline["reason"])
            if stop.is_set():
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
                if stop.is_set():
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
    parts = urlsplit(url)
    if parts.scheme != "https" or not parts.hostname or parts.username is not None or any(c.isspace() for c in url):
        raise ValueError("请提供 HTTPS 订阅链接")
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
    stats = {"filtered": 0, "duplicated": 0, "invalid": 0}
    for text in texts:
        for line in subscription_lines(text):
            try:
                if len(line) > 65536:
                    raise ValueError("行过长")
                n = parse_node(line)
            except (ValueError, OverflowError, UnicodeError):
                stats["invalid"] += 1
                continue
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
                separate = all(re.match(r"(?:vless|vmess|trojan|ss|hy2|hysteria2|tuic)://",
                                        _base64_text(item).lstrip(), re.I) for item in block)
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
        line = row.strip().lstrip("\ufeff")
        if not line or line.startswith(("#", ";", "//")):
            flush()
            continue
        if line.lower().startswith(("https://", "http://")):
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
    urls = list(args.url)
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
    elif not (urls or args.file or args.paste):
        urls = saved.copy()
        if urls:
            print(f"使用本地保存的 {len(urls)} 条订阅。更换来源可用 --paste。")
    if entries is None and (args.paste or not (urls or args.file)):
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
        msg = f"订阅 {index} 拉取失败（{error}）。关闭 Loon 后可能无法直连，可改为粘贴节点原文。"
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
        else:
            row["raw"] = n["raw"]
            if r["status"] == "fail":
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
.list-heading{font-size:21px;margin:0 2px 12px}
.filters{padding:14px 14px 4px}
.searchbox{position:relative}
.searchbox svg{position:absolute;left:12px;color:#758aa5;pointer-events:none}
#search{padding:11px 12px 11px 39px}
.tools{margin-top:10px;flex-wrap:wrap}
.tools select{flex:1;min-width:90px;padding:6px 7px;color:#304966}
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
  .tools{gap:5px}.tools select{min-width:78px;padding:4px;font-size:13px}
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
<div id="alerts" role="alert"></div>
<section class="sheet report-info" aria-label="检测详情">
  <div class="between" id="base"><span class="h"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 18a10 10 0 1 1 18 0M12 14l5-6M5 12h1m6-7v1m6 6h1"/><circle cx="12" cy="14" r="1.6"/></svg>直连基准</span><b id="direct">–</b></div>
  <div id="subs"></div>
  <details><summary id="brief">检测详情</summary><div id="breakdown"></div></details>
</section>
<p class="caption limits">TCP+TLS 通的是节点入口，不等于代理本身可用。结果只代表当前网络环境。明文入口仅测 TCP，HY2 / TUIC 等 UDP、QUIC 入口未测。</p>
<h2 class="list-heading">节点列表</h2>
<section class="card filters" aria-label="搜索与筛选">
  <label class="searchbox"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="10" cy="10" r="6.7"/><path d="m15 15 6 6"/></svg>
    <input id="search" type="search" autocomplete="off" placeholder="搜索地区、节点原名或主机" aria-label="搜索地区、节点原名或主机">
  </label>
  <div class="tools">
    <select id="proto" aria-label="筛选协议"><option value="">全部协议</option></select>
    <select id="sort" aria-label="组内排序"><option value="ms">延迟升序</option><option value="name">按名称</option><option value="proto">按协议</option></select>
    <label><input id="only" type="checkbox">只看可用</label>
  </div>
  <div id="bulk" class="between"><span id="shown"></span><div class="h"><button class="link" id="choose">仅选当前可用</button><button class="link" id="clear">清空</button></div></div>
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
function start(d) {
  closeOutput();
  for (const id of ["alerts","breakdown","subs","notice","clipHint"]) $(id).replaceChildren();
  $("proto").length = 1;
  $("only").checked = false;
  $("search").value = $("proto").value = "";
  $("sort").value = "ms";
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
  $("brief").textContent = "检测详情 · 未测 " + skipped + " · 过滤 " + s.filtered + " · 去重 " + s.duplicated;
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
  for (const value of [...new Set(rows.map(r=>r.proto))].sort()) {
    const option = el("option", value.toUpperCase());
    option.value = value;
    $("proto").append(option);
  }
  const selected = new Set(ok), expanded = new Set();
  let visible = [];
  function count() {
    const hidden = selected.size - visible.filter(r=>selected.has(r)).length;
    $("shown").textContent = "显示 " + visible.length + " / " + rows.length;
    $("count").textContent = "已选 " + selected.size + " 个可用" + (hidden ? "（含隐藏 " + hidden + "）" : "") +
      " · 失败名单 " + failed.length + " 个";
    $("copyOK").disabled = $("export").disabled = !selected.size;
    $("copyFail").disabled = !failed.length;
    $("choose").disabled = !visible.some(r=>r.status==="ok");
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
    cb.disabled = r.status !== "ok";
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
    const key = $("sort").value, proto = $("proto").value, query = $("search").value.trim().toLowerCase();
    visible = rows.filter(r => (!$("only").checked || r.status==="ok") && (!proto || r.proto===proto)
      && [r.name,r.original,r.host,r.region].join(" ").toLowerCase().includes(query));
    visible.sort((a,b) => key==="ms" ? (a.ms ?? Infinity) - (b.ms ?? Infinity) : a[key].localeCompare(b[key],"zh-CN",{numeric:true}));
    const groups = new Map(), frag = document.createDocumentFragment();
    for (const r of visible) {
      if (!groups.has(r.region)) groups.set(r.region, []);
      groups.get(r.region).push(r);
    }
    for (const [region, group] of groups) {
      const title = el("div",region,"region"), card = el("div",undefined,"group");
      title.append(el("small", group.length+" 个"));
      for (const r of group) card.append(item(r));
      frag.append(title, card);
    }
    if (!visible.length) frag.append(el("p",rows.length ? "没有匹配项，请调整筛选条件。" : "没有可列出的节点，请检查输入和过滤规则，或改为粘贴节点原文。","empty"));
    $("list").replaceChildren(frag);
    count();
  }
  $("search").oninput = draw;
  $("only").onchange = $("proto").onchange = $("sort").onchange = draw;
  function choose(items) {
    closeOutput();
    $("notice").textContent = "";
    selected.clear();
    for (const r of items) if (r.status==="ok") selected.add(r);
    draw();
  }
  $("choose").onclick = () => choose(visible);
  $("clear").onclick = () => choose([]);
  const chosen = () => ok.filter(r=>selected.has(r));
  $("copyOK").onclick = () => copy(formatRows(chosen(),"base64").text, "subscription.txt");
  $("copyFail").onclick = () => copy(failed.map(r=>r.raw).join("\n"), "待复活.txt");
  $("export").onclick = () => {
    const fmt = $("format").value, result = formatRows(chosen(),fmt);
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
            .replace("/* PANEL_STYLE */", PANEL_STYLE)
            .replace("<!-- PANEL_FORM -->", PANEL_FORM).replace("<!-- PANEL_END -->", "</div>")
            .replace("@@DATA@@", "").replace("<!-- PANEL_SCRIPT -->", script))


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
#resultsTop+#report{padding-top:10px}
#resultsTop .sub{color:var(--green);font-size:13px}
#back{gap:3px}
#back .icon{width:17px;height:17px}
#reportView #clip,#reportView #clipHint{display:none}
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
  #resultsTop .sub{font-size:12px}
  #panel #live{padding:21px 15px}
  #source{min-height:101px}
}
"""

PANEL_FORM = r"""
<main id="panel">
<header class="hero">
  <button id="exit" class="link" disabled>结束服务</button>
  <svg class="mark" viewBox="0 0 72 72" aria-hidden="true"><use href="#ec-mark"/></svg>
  <h1>EntryCheck</h1>
  <div class="service"><span id="heading" role="status" data-state="waiting">正在连接</span><small id="release"></small></div>
  <p class="subtitle">在本机检测节点入口，筛选并导出结果</p>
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
    <label class="switch"><span>直连基准 <small id="host"></small></span><input type="checkbox" role="switch" id="baseline"></label>
    <label class="switch"><span>使用缓存 <small>关闭后清空并重测</small></span><input type="checkbox" role="switch" id="cache"></label>
  </section>
  <div class="tip"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M12 7.5v5m0 3.5v.3" stroke-width="2.2"/></svg><p><strong>请先关闭 Loon。</strong>检测时保持 a-Shell 在前台，不要锁屏。结束后手动开回 Loon。</p></div>
  <button id="begin" class="primary"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="m10 8 6 4-6 4Z" fill="currentColor" stroke-width="1.3"/></svg>开始检测</button>
  <div class="sheet secondary">
    <button id="view" class="row-link" hidden><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><rect x="4" y="3" width="16" height="18" rx="3"/><path d="M8 8h8m-8 4h8m-8 4h5"/></svg>查看本次报告</span></button>
    <button id="retry" class="row-link"><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M4 5v5h5M4 10a8 8 0 1 1 1 7"/><path d="M12 8v5l3 2"/></svg>复测待复活名单</span></button>
    <button id="forget" class="row-link" hidden><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="M3 6h18M9 6V3h6v3M5 6l1 14a1 1 0 0 0 1 1h10a1 1 0 0 0 1-1l1-14M10 10v7m4-7v7"/></svg>删除常用</span></button>
    <details><summary><span><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><circle cx="12" cy="12" r="9.5"/><path d="M9 9a3 3 0 1 1 4.3 2.7c-1 .5-1.3 1.1-1.3 2.3m0 3v.2"/></svg>检测说明</span></summary>
      <div class="guide">
        <p>检测会复测第一轮连通的 IP，保留两轮延迟差不超过抖动阈值的结果。直连基准用于计算净开销。</p>
        <p>入口连通不代表代理可用。HY2、TUIC 等 UDP / QUIC 入口标为未测。切换网络后，建议关闭缓存重新检测。</p>
        <p>复测只读取上次失败的节点，忽略输入框。常用链接和报告可能含凭据，请勿转发。</p>
      </div>
    </details>
  </div>
  <p class="caption">仅检测入口连通性，结果只代表当前网络环境。</p>
</fieldset>
<noscript>请在 a-Shell 内置浏览器中允许 JavaScript。</noscript>
</main>
<div id="reportView" hidden>
<div id="resultsTop" class="between"><button class="link h" id="back"><svg class="icon" viewBox="0 0 24 24" aria-hidden="true"><path d="m15 4-8 8 8 8" stroke-width="2.4"/></svg>返回检测面板</button><span class="sub" id="outcome"></span></div>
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
  const timer = setTimeout(() => abort.abort(),15000);
  try {
    const res = await fetch(location.pathname, {method:"POST",cache:"no-store",signal:abort.signal,
      headers:{"Content-Type":"application/json"},body:JSON.stringify({action,job,...extra})});
    const result = await res.json();
    if (!res.ok) throw {userMessage:result.error};
    return result;
  } finally { clearTimeout(timer); }
}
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
async function track(s) {
  job = s.job;
  while (s.phase === "running") {
    progress(s);
    await new Promise(resolve=>setTimeout(resolve,350));
    s = await api("status");
  }
  if (s.phase === "done") {
    const d = await api("result");
    start(d);
    $("outcome").textContent = (s.interrupted ? "已取消" : "检测结束")+" · 可开回 Loon";
    $("view").hidden = false;
    $("remember").checked = false;
    $("forget").hidden = !s.saved;
    $("version").textContent = "EntryCheck " + d.version + " · 已保存静态报告";
    message(d.warnings.join(" "));
    showReport(true);
  } else if (s.phase === "error") {
    message([...s.warnings, s.message].join(" "));
  }
  busy(false);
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
      $("host").textContent = data.host;
      $("release").textContent = "v"+data.version;
      initialized = true;
    }
    $("forget").hidden = !data.saved;
    message("");
    stopping = $("cancel").disabled = false;
    busy(data.state.phase === "running" || data.state.phase === "done");
    await track(data.state);
  } catch (err) { problem(err); }
}
$("reconnect").onclick = init;
init();
</script>
"""


# 只加在 a-Shell 的交互面板中，Mac 和离线报告不加载这些手势或退出提示。
PANEL_MOBILE = r"""
<style>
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
      if (dock.offsetHeight && !dock.contains(a)) end = Math.min(end,dock.getBoundingClientRect().top);
      if (r.top < top+8 || r.bottom > end-8) a.scrollIntoView({block:"center",inline:"nearest"});
    },120);
  }
  addEventListener("focusin",reveal);
  addEventListener("resize",reveal);
  if (window.visualViewport) visualViewport.addEventListener("resize",reveal);
  // 单指明确横滑才切换现有面板和报告，避开编辑、勾选、导出和系统选区。
  let origin;
  const blocked = () => !$("askForget").hidden || !$("manual").hidden || !$("live").hidden ||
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
        args.baseline = self.baseline if data["baseline"] else "off"
        args.cache = (self.args.cache or 300) if data["cache"] else 0
        saved = configure(args, read_dict(self.settings))
        self.cancel = threading.Event()
        self.report = None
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
        with self.lock:
            self.last = time.monotonic()
            if self.closed.is_set():
                raise ValueError("面板已关闭。")
            if action == "init":
                args = self.args
                return dict(timeout=args.timeout, workers=args.workers, jitter=args.jitter,
                            baseline=bool(args.baseline), host=self.baseline, cache=bool(args.cache),
                            version=VERSION, state=self.state.copy(), saved=bool(read_dict(self.settings).get("urls")))
            if action in ("status", "cancel", "result") and data.get("job") != self.state["job"]:
                raise ValueError("另一页面已启动新检测，请刷新。")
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
                self.closed.set()
            elif action != "cancel":
                raise ValueError("当前没有可读取的检测结果。")
            return {"ok": True}


def serve_panel(args, baseline):
    from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
    from socketserver import TCPServer

    panel = Panel(args, baseline)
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
                    if panel.state["phase"] != "running" and time.monotonic() - panel.last > 900:
                        panel.closed.set()
        except KeyboardInterrupt:
            print("正在关闭面板并保存进度。")
        finally:
            with panel.lock:
                panel.closed.set()
                panel.cancel.set()
            _release_ui(ui)
            http.shutdown()
            server.join()
            if panel.thread:
                panel.thread.join()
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
    print(f"EntryCheck {VERSION} · 请先关闭 Loon，检测期间不要切出 a-Shell。Ctrl+C 可结束检测并保存进度。")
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
    config.update(urls=saved, workers=args.workers, timeout=args.timeout)
    if args.panel:
        config.update(jitter=args.jitter, baseline_enabled=bool(args.baseline))
    atomic_write(settings, json.dumps(config))
    nodes, stats = collect(texts, args.pattern)
    if notify:
        notify(stage="准备检测", total=len(nodes), invalid=stats["invalid"])
    print(f'共 {len(nodes)} 个入口 · 去重 {stats["duplicated"]} · 过滤 {stats["filtered"]} · 解析失败 {stats["invalid"]}')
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
    print("检测结束，可以手动开回 Loon。报告含凭据，请勿转发。")
    return report, interrupted


def self_test():
    """纯离线回归。只使用保留域名、文档地址和合成身份，不读取用户的设置。"""
    import unittest
    from contextlib import redirect_stdout
    from io import StringIO
    from types import SimpleNamespace
    from unittest.mock import Mock, patch

    uid = "00000000-0000-4000-8000-000000000001"
    vless = f"vless://{uid}@edge.test:443?type=ws&security=tls&path=%2Fdemo#HK01"
    trojan = "trojan://demo%40pass@edge.test:443?peer=sni.test#东京"
    ss = "ss://YWVzLTEyOC1nY206ZGVtbw@plain.test:3000#SG"
    vmess = "vmess://" + _b64(json.dumps(dict(v="2", ps="美国", add="vm.test", port="8443",
                                               id=uid, net="ws", tls="tls", aid=0, path="/a")))
    ip = "192.0.2.10"
    stop = threading.Event()
    panel_url = "http://127.0.0.1:12345/demo"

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
            values = dict(action="start", source="hy2://demo@one.test:443#香港", baseline=False,
                          remember=False, cache=True, retry=False, workers=2, timeout=3.5, jitter=90)
            with redirect_stdout(StringIO()):
                state = panel.request(dict(values, **changes))
                panel.thread.join(5)
            self.assertFalse(panel.thread.is_alive())
            return panel.request(dict(action="status", job=state["job"]))

        def test_mixed_input(self):
            blob = _b64("hy2://demo@one.test:443#HK\nhy2://demo@two.test:443#JP")
            for width in (10, 20, 30, 40, 50, 60, 64, len(blob)):
                rows = [blob[i:i+width] for i in range(0, len(blob), width)]
                links, raw = split_input([vless, "https://feed.test/a", *rows, ss])
                self.assertEqual(links, ["https://feed.test/a"])
                nodes, stats = collect(raw, None)
                self.assertEqual((len(nodes), stats["invalid"]), (4, 0))
            _, raw = split_input([_b64(vless).rstrip("="), _b64(ss).rstrip("=")])
            self.assertEqual(len(collect(raw, None)[0]), 2)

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
            link = "https://feed.test/demo"
            with patch(__name__ + ".fetch", return_value=("hy2://demo@a.test:443", {})):
                s = self.submit(panel, source=link, remember=True)
            self.assertEqual(s["phase"], "done")
            self.assertEqual(panel.request({"action": "saved"})["urls"], [link])
            self.assertNotIn(link, json.dumps(panel.request({"action": "init"})))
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
                s = self.submit(panel, source="https://feed.test/demo")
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
            self.assertEqual((len(nodes), stats), (1, dict(invalid=1, duplicated=1, filtered=2)))

        def test_bad_input(self):
            for uri in ["bad", "ss://@@", "vmess://e30=", "trojan://a@demo.test:0",
                        "vless://wrong@a.test:3", trojan.replace("peer=", "peer=x&peer=")]:
                with self.assertRaises(ValueError):
                    parse_node(uri)

        def test_ss_legacy_ipv6(self):
            n = parse_node("ss://" + _b64("aes-256-gcm:a:b@[2001:db8::2]:55"))
            self.assertEqual((n["host"], n["password"]), ("2001:db8::2", "a:b"))
            out = export_node(n, "2001:db8::3", "测试")
            self.assertEqual(parse_node(out["raw"])["host"], "2001:db8::3")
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
            self.assertIn('Trojan,192.0.2.10,443,"demo@pass"', out["loon"])
            self.assertEqual(out["clash"]["sni"], "sni.test")
            self.assertEqual(parse_node(out["raw"])["password"], "demo@pass")

        def test_unrepresentable(self):
            out = export_node(parse_node(vless.replace("type=ws", "type=xhttp")), ip, "HK")
            self.assertEqual(set(out["errors"]), {"sing", "loon", "clash"})
            self.assertIn("type=xhttp", out["raw"])

        def test_udp_skip(self):
            for uri in ("hy2://demo@demo.test:443", f"tuic://{uid}:demo@demo.test:443",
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
