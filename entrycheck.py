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

VERSION = "2.0.0"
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
:root{color-scheme:dark;--fg:#f4f6fc;--muted:#a2a9b8;--line:#30333d;--blue:#74b7ff;--green:#55e4af;--yellow:#ffd16b;--red:#ff827e;--card:#191c24}
*{box-sizing:border-box;-webkit-tap-highlight-color:transparent}
body{margin:0;background:#090b10;color:var(--fg);font:15px/1.5 -apple-system,BlinkMacSystemFont,"PingFang SC",sans-serif;font-variant-numeric:tabular-nums;overflow-wrap:anywhere}
main,.dock{width:min(100%,780px);margin:auto;padding:0 max(16px,env(safe-area-inset-right)) 0 max(16px,env(safe-area-inset-left))}
main{padding-top:calc(22px + env(safe-area-inset-top));padding-bottom:28px}
h1,h2,p{margin:0}h1{font-size:33px;letter-spacing:-1px;margin:7px 0 15px}h2{font-size:18px;margin:25px 0 11px}
.h,.between,.brand,.tools,.actions,.line{display:flex;align-items:center;gap:9px}.between{justify-content:space-between}
.brand{font-size:13px;font-weight:650;color:var(--green);letter-spacing:.6px}
small,.sub,.caption,time{color:var(--muted);font-size:13px}.caption{line-height:1.7;margin:12px 0}
.card,.summary,.group{background:var(--card);border-radius:20px;overflow:hidden}
.summary{background:linear-gradient(120deg,#14332f,#182435 80%);border:1px solid #27403f;padding:18px}
.stats{display:grid;grid-template-columns:repeat(3,1fr);margin:0 -8px 14px}
.stats div{display:flex;flex-direction:column;align-items:center;font-size:13px;color:#c3ccd8}
.stats div+div{border-left:1px solid #ffffff1f}
.stats b{font-size:clamp(25px,8.2vw,36px);line-height:1.25;color:white;letter-spacing:-1px}
.stats div:first-child b,.good{color:var(--green)}.mid{color:var(--yellow)}.bad{color:var(--red)}
#base{padding-top:12px;border-top:1px solid #ffffff20;font-size:14px}
summary,button,select,input[type=checkbox]{cursor:pointer}summary{padding:12px 0;color:var(--blue);font-size:14px}
#breakdown p,#subs p{font-size:13px;color:#c3cbd8;padding:3px 0}
#subs:not(:empty){margin:10px 0}
.warn,.empty{padding:14px;border-radius:14px;margin:10px 0;color:var(--yellow);background:#2d261b;font-size:14px}
.empty{color:#c5ccdc;background:var(--card);padding:30px 18px;text-align:center}
button,input,select,textarea{font:inherit;color:var(--fg);border:0;border-radius:12px;background:#252933;min-width:0}
input[type=search],textarea{width:100%;padding:12px;font-size:16px}
button,select{min-height:42px;padding:7px 12px;font-size:14px;font-weight:550}
button:active{opacity:.68}button:disabled{opacity:.42;cursor:default}
input[type=checkbox]{accent-color:var(--green);width:20px;height:20px;flex-shrink:0;margin:0}
.tools{margin-top:9px;flex-wrap:wrap}.tools select{flex:1}
label{display:flex;align-items:center;gap:6px;font-size:14px}
.link{color:var(--blue);background:none;padding:5px 1px}
#bulk{font-size:13px;color:var(--muted);flex-wrap:wrap;gap:3px;margin-top:4px}
#bulk .link{min-height:36px;font-size:13px}
.region{margin:17px 2px 7px;font-weight:650;font-size:15px;display:flex;align-items:center;justify-content:space-between}
article+article{border-top:1px solid var(--line)}
.line{gap:0;padding:0 14px 0 4px}.tick{width:40px;align-self:stretch;justify-content:center;flex-shrink:0}
.node{display:flex;flex:1;align-items:center;justify-content:space-between;text-align:left;background:none;gap:6px;padding:14px 0}
.node strong{font-size:16px}.meta{display:flex;flex-wrap:wrap;align-items:center;gap:5px;margin-top:6px}
.tag{color:#aecaff;background:#253854;border-radius:6px;padding:2px 6px;font-size:11px;letter-spacing:.25px;font-weight:600}
.rank{background:#143d34;color:var(--green)}.grey{background:#313540;color:#c3cad7}
.speed{text-align:right;font-size:17px;white-space:nowrap}.speed small{display:block;font-size:12px;font-weight:400;margin-top:3px}
.more{padding:0 16px 15px 16px;color:#c5ccdb;font-size:13px}.more p{padding:3px 0}.more button{width:100%;margin-top:9px}
footer{position:sticky;bottom:0;background:rgba(15,17,24,.97);border-top:1px solid var(--line);backdrop-filter:blur(16px);-webkit-backdrop-filter:blur(16px)}
.dock{padding-top:10px;padding-bottom:calc(10px + env(safe-area-inset-bottom))}
.actions{gap:7px}.actions>*{flex:1;padding:8px 5px;font-size:14px}.actions+.actions{margin-top:7px}
#copyOK{background:#51dcb0;color:#06261e}#export{background:#245b99;color:#fff}
#count{font-size:13px;margin-bottom:8px;color:#c3ccda}
#notice{font-size:14px;color:var(--yellow);max-height:19vh;overflow:auto}
#notice:not(:empty){padding-bottom:9px}
#manual{padding:12px;background:#1c2330;border-radius:14px;margin-bottom:8px}
#manual textarea{height:76px;margin-top:6px}#manual a{color:var(--blue);font-size:14px}
[hidden]{display:none!important}
@media(max-width:370px){.tools{gap:5px}.tools select{padding:5px;font-size:13px}button{font-size:13px}.actions>*{font-size:13px}.summary{padding:14px}.line{padding-right:9px}.tick{width:32px}.node strong{font-size:14px}.speed{font-size:15px}}
/* PANEL_STYLE */
</style>
</head>
<body>
<!-- PANEL_FORM -->
<main>
<div class="between"><div class="brand"><svg width="26" height="22" viewBox="0 0 26 22" aria-hidden="true"><path d="M1 12h6l4-9 5 16 4-10 2 3h3" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/></svg>EntryCheck</div><time id="date"></time></div>
<h1>节点检测报告</h1>
<div class="summary">
<div class="stats"><div><b id="ok">–</b>可用</div><div><b id="fail">–</b>已剔除</div><div><b id="total">–</b>总数</div></div>
<div class="between" id="base">直连基准 <b id="direct">–</b></div>
</div>
<div id="alerts" role="alert"></div>
<div id="subs"></div>
<details><summary id="brief">检测详情</summary><div id="breakdown"></div></details>
<div class="caption">TCP+TLS 通的是节点入口，不等于代理本身可用。结果只代表当前网络环境。明文入口仅测 TCP，HY2 / TUIC 等 UDP、QUIC 入口未测。</div>
<h2>节点列表</h2>
<input id="search" type="search" autocomplete="off" placeholder="搜索地区、节点原名或主机" aria-label="搜索地区、节点原名或主机">
<div class="tools">
<select id="proto" aria-label="筛选协议"><option value="">全部协议</option></select>
<select id="sort" aria-label="组内排序"><option value="ms">延迟升序</option><option value="name">按名称</option><option value="proto">按协议</option></select>
<label><input id="only" type="checkbox">只看可用</label>
</div>
<div id="bulk" class="between"><span id="shown"></span><div class="h"><button class="link" id="choose">仅选当前可用</button><button class="link" id="clear">清空</button></div></div>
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
<div class="actions"><button id="copyOK">复制可用订阅</button><button id="copyFail">复制失败名单</button></div>
<div class="actions"><select id="format" aria-label="导出格式"><option value="base64">Base64</option><option value="raw">节点原文</option><option value="loon">Loon</option><option value="clash">Clash YAML</option><option value="sing">sing-box</option></select><button id="export">导出勾选项</button></div>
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
def panel_page():
    return (HTML.replace("default-src 'none';", "default-src 'none'; connect-src 'self'; img-src data:;")
            .replace("<title>入口检测", '<link rel="icon" href="data:,"><title>节点检测')
            .replace("/* PANEL_STYLE */", PANEL_STYLE)
            .replace("<!-- PANEL_FORM -->", PANEL_FORM).replace("<!-- PANEL_END -->", "</div>")
            .replace("@@DATA@@", "").replace("<!-- PANEL_SCRIPT -->", PANEL_SCRIPT))


PANEL_STYLE = r"""
#panel{max-width:600px;padding-top:calc(12px + env(safe-area-inset-top));padding-bottom:calc(30px + env(safe-area-inset-bottom))}
#panel h1{margin:5px 0 18px;line-height:1.2}
#panel h2{font-size:17px;margin:0}
#panel .brand small{font-weight:500;letter-spacing:0}
#panel .card{padding:5px 16px 12px;margin-bottom:14px}
#panel .link{min-height:40px}
#panel fieldset{border:0;margin:0;padding:0;min-width:0}
#panel .between{flex-wrap:wrap}
#source{display:block;background:#101218;border-radius:13px;line-height:1.5;min-height:126px;height:18vh;max-height:310px;resize:vertical;margin:2px 0 10px}
#source::placeholder{color:#8c95a6;opacity:1}
#panel button,#panel input,#panel textarea{touch-action:manipulation}
#panel :focus-visible{outline:2px solid var(--green);outline-offset:1px}
#panel .actions button{display:flex;align-items:center;justify-content:center;gap:6px;background:#282e39;color:#b8d9ff}
#panel svg{flex:none}
#saveRow{margin-top:11px;gap:2px}
#saveRow label{min-height:32px;font-size:13px;color:#c6cbd8;gap:8px}
#saveRow .link{font-size:13px;color:var(--red);min-height:32px}
#panel .params{padding:14px 16px 6px}
#numbers{display:grid;grid-template-columns:repeat(3,minmax(0,1fr));gap:8px;margin:12px 0}
#numbers label{display:block;font-size:13px;color:#c0c7d6}
#numbers input{display:block;width:100%;text-align:center;font-weight:600;font-size:17px;min-height:44px;margin-top:6px;padding:7px 3px;background:#272c37;border-radius:10px}
#numbers input:invalid{box-shadow:inset 0 0 0 1px var(--red)}
#panel .switch{min-height:48px;border-top:1px solid var(--line);justify-content:space-between;flex-wrap:wrap}
#panel .switch small{margin-left:4px;font-size:12px}
.switch input{-webkit-appearance:none;appearance:none;width:46px;height:28px;border-radius:16px;background:#474c57;padding:3px}
.switch input:checked{background:#36bc91}
.switch input:before{content:"";display:block;border-radius:50%;width:22px;height:22px;background:white;box-shadow:0 1px 3px #0004}
.switch input:checked:before{transform:translateX(18px)}
#panel .tip{display:flex;gap:8px;align-items:flex-start;color:#c6cddc;font-size:13px;margin:15px 0}
.tip svg{color:var(--yellow);margin-top:1px}
#panel .primary,#cancel,#reconnect{width:100%;min-height:52px;border-radius:16px;font-size:17px;font-weight:650;background:#5ae1b4;color:#05291f}
#cancel{background:#42272d;color:#ff9d9b;margin-top:20px}
#panel .footlinks{justify-content:space-evenly;margin-top:5px}
#panel .footlinks button{font-size:14px}
#panel .caption{font-size:12px;text-align:center}
#live{margin:18px 0}
#live .stats{margin-top:18px}
#progress{height:7px;background:#ffffff1f;border-radius:8px;overflow:hidden;margin-top:18px}
#bar{width:0;height:100%;border-radius:8px;background:var(--green);transition:width .2s}
#failures{font-size:14px;margin-top:12px;color:#ffd8ae}
#resultsTop{padding:calc(8px + env(safe-area-inset-top)) max(16px,env(safe-area-inset-right)) 0 max(16px,env(safe-area-inset-left));margin:auto;max-width:780px}
#resultsTop+main{padding-top:8px}
#resultsTop .sub{color:var(--green)}
#reportView #clip,#reportView #clipHint{display:none}
@media(max-width:360px){#panel .card{padding-left:12px;padding-right:12px}#panel .actions button{font-size:13px}#numbers label{font-size:12px}.switch small{display:block;margin-left:0!important}}
"""

PANEL_FORM = r"""
<main id="panel">
<div class="between">
  <div class="brand"><svg width="26" height="22" viewBox="0 0 26 22" aria-hidden="true"><path d="M1 12h6l4-9 5 16 4-10 2 3h3" fill="none" stroke="currentColor" stroke-width="2.4" stroke-linejoin="round" stroke-linecap="round"/></svg>EntryCheck <small id="release"></small></div>
  <button id="exit" class="link" disabled>结束服务</button>
</div>
<h1 id="heading">节点检测</h1>
<div id="message" role="alert" class="warn" hidden></div>
<button id="reconnect" hidden>重新连接</button>
<div id="live" class="summary" hidden>
  <div class="between"><b id="stage" role="status">准备检测</b><small id="percent"></small></div>
  <div id="progress" role="progressbar" aria-label="检测进度" aria-valuemin="0" aria-valuemax="100"><div id="bar"></div></div>
  <div class="stats"><div><b id="available">0</b>可用</div><div><b id="tested">0</b>已测</div><div><b id="jobs">0</b>待测总数</div></div>
  <p id="counts" class="sub"></p><p id="failures"></p>
  <button id="cancel">取消并保留已测结果</button>
</div>
<p id="busyHint" class="caption" hidden>请保持 a-Shell 在前台，不要锁屏或切换网络。</p>
<fieldset id="editor" disabled>
  <section class="card">
    <div class="between"><h2><label for="source" style="font:inherit">订阅与节点</label></h2><button class="link" id="erase">清空</button></div>
    <textarea id="source" rows="5" spellcheck="false" autocapitalize="off" autocorrect="off" autocomplete="off" placeholder="粘贴 HTTPS 订阅链接、节点原文或 Base64 订阅&#10;每行一项，可以混合输入"></textarea>
    <div class="actions">
      <button id="paste"><svg width="17" height="18" viewBox="0 0 20 22" fill="none" stroke="currentColor" stroke-width="1.7" stroke-linejoin="round" aria-hidden="true"><rect x="6" y="2" width="8" height="5" rx="2"/><path d="M6 4H4a2 2 0 0 0-2 2v12a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V6a2 2 0 0 0-2-2h-2M6 12h8M6 16h5"/></svg>从剪贴板粘贴</button>
      <button id="saved"><svg width="16" height="18" viewBox="0 0 18 21" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linejoin="round" aria-hidden="true"><path d="M4 2h10a1 1 0 0 1 1 1v16l-6-4-6 4V3a1 1 0 0 1 1-1Z"/></svg>填入常用</button>
    </div>
    <div class="between" id="saveRow"><label><input type="checkbox" id="remember">明文保存并替换常用链接</label><button class="link" id="forget" hidden>删除常用</button></div>
  </section>
  <section class="card params">
    <div class="between"><h2>检测设置</h2><small>自动记住参数</small></div>
    <div id="numbers">
      <label>超时 / 秒<input type="number" inputmode="decimal" id="timeout" min="0.1" max="60" step="any" required></label>
      <label>并发数<input type="number" inputmode="numeric" id="workers" min="1" max="60" step="1" required></label>
      <label>抖动 / ms<input type="number" inputmode="decimal" id="jitter" min="0" max="60000" step="any" required></label>
    </div>
    <label class="switch"><span>直连基准 <small id="host"></small></span><input type="checkbox" role="switch" id="baseline"></label>
    <label class="switch"><span>使用缓存 <small>关闭后清空并重测</small></span><input type="checkbox" role="switch" id="cache"></label>
  </section>
  <div class="tip"><svg width="17" height="17" viewBox="0 0 18 18" fill="none" stroke="currentColor" stroke-width="1.6" aria-hidden="true"><circle cx="9" cy="9" r="8"/><path d="M9 4v6m0 2v2"/></svg>请先关闭 Loon。检测期间不要切出 a-Shell 或锁屏，结束后手动开回 Loon。</div>
  <button id="begin" class="primary">开始检测</button>
  <div class="between footlinks"><button id="retry" class="link">复测待复活名单</button><button id="view" class="link" hidden>查看本次报告</button></div>
  <p class="caption">仅检测入口连通性，结果只代表当前网络环境。</p>
</fieldset>
<noscript>请在 a-Shell 内置浏览器中允许 JavaScript。</noscript>
</main>
<div id="reportView" hidden>
<div id="resultsTop" class="between"><button class="link" id="back">‹ 返回检测面板</button><span class="sub" id="outcome"></span></div>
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
  $("heading").textContent = value ? "正在检测" : "节点检测";
}
function problem(err) {
  message(err.userMessage || "本机连接中断。请保持 a-Shell 在前台并重新连接。若已退出，请重新运行快捷指令。");
  $("reconnect").hidden = !!err.userMessage;
  if (err.userMessage) busy(false);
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
  if (!confirm("删除本机保存的常用订阅链接？输入框和报告会保留。")) return;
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
    $("heading").textContent = "服务已结束";
    message("可以关闭此页。再次检测请重新运行快捷指令。已生成的报告保存在本机。");
  } catch (err) { problem(err); }
};
async function init() {
  $("reconnect").hidden = true;
  message("正在连接本机面板…");
  try {
    const data = await api("init");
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


# 本机面板只接受当前随机路径的请求。检测在线程里运行，界面可随时读取快照和取消。
class Panel:
    def __init__(self, args, baseline):
        self.args = args
        self.baseline = baseline
        self.settings = args.data_dir / "settings.json"
        self.lock = threading.RLock()
        self.closed = threading.Event()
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
    path = "/" + secrets.token_urlsafe(24)

    class LocalServer(ThreadingHTTPServer):
        def server_bind(self):
            # 直接绑定回环地址，启动面板无需查询本机域名。
            TCPServer.server_bind(self)
            self.server_name, self.server_port = self.server_address

    class Handler(BaseHTTPRequestHandler):
        timeout = 10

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
            try:
                self.wfile.write(raw)
            except OSError:
                pass

        def allowed(self):
            return (self.path == path and self.headers.get("Host") == address and
                    self.headers.get("Origin", origin) == origin)

        def do_GET(self):
            if self.allowed():
                self.reply(panel_page(), html=True)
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

    # 浏览器与 Python 都留在 a-Shell 内。空闲退出后，静态报告仍可单独打开。
    with LocalServer(("127.0.0.1", 0), Handler) as http:
        http.daemon_threads = False
        address = f"127.0.0.1:{http.server_port}"
        origin = "http://" + address
        print(f"EntryCheck {VERSION} · 仅本机访问。面板空闲 15 分钟后退出，Ctrl+C 可结束。")
        # 先让服务响应，再打开内置浏览器，避免等待首屏加载时互相阻塞。
        server = threading.Thread(target=http.serve_forever, args=(.2,), daemon=True)
        server.start()
        try:
            open_target(origin + path, args)
            while not panel.closed.wait(.5):
                with panel.lock:
                    if panel.state["phase"] != "running" and time.monotonic() - panel.last > 900:
                        panel.closed.set()
        except KeyboardInterrupt:
            print("正在关闭面板并保存进度。")
        finally:
            with panel.lock:
                panel.closed.set()
                panel.cancel.set()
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
    parser.add_argument("--ashell", action="store_true", help="显式用 a-Shell 的 internalbrowser 打开")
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


def open_target(target, args):
    command = "internalbrowser " + shlex.quote(str(target))
    print("静态报告" if isinstance(target, Path) else "本机面板", target, flush=True)
    if args.no_open:
        return
    print("a-Shell 打开命令", command, flush=True)
    try:
        if args.ashell or sys.platform == "ios" or "/mobile/" in str(args.data_dir) or "SHORTCUTS" in os.environ:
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
    from unittest.mock import patch

    uid = "00000000-0000-4000-8000-000000000001"
    vless = f"vless://{uid}@edge.test:443?type=ws&security=tls&path=%2Fdemo#HK01"
    trojan = "trojan://demo%40pass@edge.test:443?peer=sni.test#东京"
    ss = "ss://YWVzLTEyOC1nY206ZGVtbw@plain.test:3000#SG"
    vmess = "vmess://" + _b64(json.dumps(dict(v="2", ps="美国", add="vm.test", port="8443",
                                               id=uid, net="ws", tls="tls", aid=0, path="/a")))
    ip = "192.0.2.10"
    stop = threading.Event()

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
