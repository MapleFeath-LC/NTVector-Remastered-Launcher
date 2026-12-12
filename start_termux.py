#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
NTVector-Remastered 启动器 - Termux / Android 版
- 支持外置存储 (/storage/emulated/0) 自动切换 tsu + /data/media/0 原生路径
- 清屏式 UI，操作后按回车返回主菜单
- Program 输出通过 shell 重定向到 program.log，Python 端实时 tail 显示
- Python 运行时定位**分平台**：
    Termux  → 用系统 Python（pkg install python），不设 PYTHONHOME，
              stdlib 由 CPython 按编译期 $PREFIX 自行定位；
    其他    → 用同目录自带的 python312/（Windows 部署包那种布局）。
  ⚠️ 千万不要在 Termux 上设 PYTHONHOME=<项目>/python312：那是 Windows 版 stdlib
  （C 扩展是 .pyd，lib/ 里没有 .so），必然报
  "Fatal Python error: Failed to import encodings module"。
- 启动前会校验 Program 的二进制格式：Termux 上必须是 ELF，是 PE 会直接报错拒绝。

Termux 依赖:
    pkg install python libsodium libffi openssl tsu
    pip install requests pycryptodome

注意：Program 需要在 Termux 里用 ./build-termux.sh 自行编译（Windows 版 .exe 无法运行）。
"""

import sys
import json
import base64
import hashlib
import os
import random
import uuid
import subprocess
import datetime
import time
import shutil
import shlex
import threading
from collections import OrderedDict
from typing import Dict, Any, Optional, Tuple

import requests
from Crypto.Cipher import AES

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# ==================== 常量 ====================
NETEASE_HTTP_KEY = [
    bytes([0x60, 0xF1, 0xE0, 0xD1, 0xFD, 0x63, 0x53, 0x62, 0x43, 0x07, 0x47, 0x21, 0x5C, 0xF1, 0xC2, 0xFF]),
    bytes([0xEA, 0x5B, 0x62, 0xD2, 0x7D, 0x03, 0x38, 0x37, 0x48, 0x52, 0xC4, 0xB9, 0x46, 0x9D, 0x7A, 0xC6]),
    bytes([0x17, 0x23, 0x8D, 0x55, 0x50, 0x1C, 0x5F, 0x02, 0x0B, 0x15, 0x5F, 0xB3, 0x30, 0x35, 0x91, 0xE6]),
    bytes([0x8C, 0x5C, 0xEA, 0xE0, 0xF4, 0x43, 0xE0, 0x06, 0xA0, 0x50, 0x26, 0x6F, 0x73, 0xAD, 0xD5, 0xB0]),
    bytes([0x1C, 0x02, 0xCE, 0x22, 0xFB, 0x22, 0xF0, 0xE7, 0x20, 0x60, 0x21, 0x74, 0x18, 0xF3, 0x51, 0xF3]),
    bytes([0x9A, 0x01, 0x77, 0x3F, 0xEB, 0xB0, 0xCF, 0xE0, 0xEB, 0xDB, 0xF3, 0x7F, 0x4D, 0x23, 0xC2, 0x7F]),
    bytes([0x43, 0xF3, 0x23, 0x00, 0xBF, 0x25, 0x2C, 0xC3, 0x20, 0xE2, 0x57, 0x2A, 0xCE, 0x76, 0x63, 0x67]),
    bytes([0x07, 0xF1, 0x61, 0x01, 0x1B, 0x31, 0x01, 0xF1, 0xED, 0x03, 0x01, 0x73, 0x56, 0x31, 0xE7, 0x34]),
    bytes([0x04, 0x54, 0xE7, 0x70, 0x7A, 0x5F, 0x37, 0x56, 0x56, 0x01, 0xE1, 0x00, 0x40, 0x60, 0x60, 0xAF]),
    bytes([0x64, 0x75, 0x54, 0xBA, 0xD3, 0x10, 0x0C, 0x43, 0xC1, 0x66, 0x60, 0xF0, 0x02, 0xCC, 0x10, 0xF3]),
    bytes([0xE1, 0x57, 0x21, 0x31, 0x70, 0xF8, 0x42, 0x38, 0x20, 0x32, 0x56, 0x42, 0x65, 0xB0, 0xB0, 0x43]),
    bytes([0x91, 0x4F, 0xC5, 0x93, 0x11, 0xB0, 0x41, 0x51, 0x39, 0x3E, 0xF6, 0x89, 0x6A, 0x84, 0x76, 0x36]),
    bytes([0x07, 0x10, 0xC0, 0x20, 0x5D, 0x22, 0x42, 0x37, 0x02, 0x53, 0x23, 0x26, 0x5C, 0x14, 0x5F, 0xA1]),
    bytes([0x05, 0x4E, 0x6F, 0x01, 0x16, 0x52, 0x67, 0x02, 0x5C, 0x31, 0x11, 0xF5, 0x62, 0xA9, 0x21, 0xE9]),
    bytes([0x72, 0x2D, 0x17, 0x89, 0xE7, 0x92, 0xE2, 0xCA, 0x0D, 0x53, 0x22, 0x21, 0x1F, 0xD0, 0xF5, 0xAE]),
    bytes([0x91, 0xF7, 0xC7, 0x51, 0xFC, 0xF6, 0x71, 0xF3, 0x49, 0x43, 0x43, 0x07, 0x72, 0x34, 0x17, 0x99]),
]

WEB_SERVER_URL = "https://g79apigatewayobt.minecraft.cn"
CORE_SERVER_URL = "https://g79obtapigtcoregray.minecraft.cn"
AUTH_SERVER_URL = "https://g79authobt.minecraft.cn"
AES_BLOCK_SIZE = 16

GAME_VERSION = "1.21.120"
PROTOCOL = "860"

_SESSION = requests.Session()
_SESSION.verify = False

# ==================== 平台判定 ====================
# Termux 的 PREFIX 形如 /data/data/com.termux/files/usr。用两个判据任一命中：
# ① PREFIX 环境变量存在且路径里含 com.termux；② termux 的 lib 目录真实存在。
# 不单看 PREFIX 非空：某些环境（如某些 CI/容器）也会设 PREFIX，会误判。
_TERMUX_ROOT = "/data/data/com.termux/files/usr"


def _is_termux() -> bool:
    pre = os.environ.get("PREFIX", "")
    if pre and "com.termux" in pre:
        return True
    return os.path.isdir(os.path.join(_TERMUX_ROOT, "lib"))


# ==================== 终端辅助 ====================
def clear_screen():
    if sys.stdout.isatty():
        sys.stdout.write("\033[2J\033[H")
        sys.stdout.flush()


def _to_root_path(path: str) -> str:
    for src, dst in (
        ("/storage/emulated/0", "/data/media/0"),
        ("/storage/self/primary", "/data/media/0"),
        ("/sdcard", "/data/media/0"),
    ):
        if path == src:
            return dst
        if path.startswith(src + "/"):
            return dst + path[len(src):]
    return path


def _is_external(path: str) -> bool:
    return any(
        path == p or path.startswith(p + "/")
        for p in ("/storage/emulated/0", "/storage/self/primary", "/sdcard")
    )


# ==================== 加密工具 ====================
def gen_uuid() -> str:
    try:
        with open('message.json', 'r') as f:
            data = json.load(f)
            seed = data.get('seed')
            if seed and isinstance(seed, str):
                template = seed[:-4] + 'z' * 4 if len(seed) >= 4 else 'z' * len(seed)
            else:
                return ''
    except Exception:
        return ''
    raw_hex = uuid.uuid4().hex
    idx = 0
    result_chars = []
    for ch in template:
        if ch == 'z':
            result_chars.append(raw_hex[idx])
            idx += 1
        else:
            result_chars.append(ch)
    return ''.join(result_chars)


def hex_to_b64(h: str) -> str:
    return base64.b64encode(bytes.fromhex(h)).decode()


def md5_16(data: str) -> str:
    return hashlib.md5(data.encode()).hexdigest()


def calc_token(path: str, content: str, token: str) -> str:
    salt = "0eGsBkhl"
    tm = hashlib.md5(token.encode()).hexdigest()
    path_trim = path[:-1] if path.endswith('?') else path
    payload = tm + content + salt + path_trim
    pm = hashlib.md5(payload.encode()).hexdigest()
    bits = ''.join(format(b, '08b') for b in pm.encode())
    bits = bits[6:] + bits[:6]
    arr = bytearray(pm.encode())
    for i in range(len(arr)):
        section = bits[i * 8:i * 8 + 8]
        rev = 0
        for j in range(8):
            if section[7 - j] == '1':
                rev |= 1 << j
        arr[i] = rev ^ arr[i]
    b64 = base64.b64encode(bytes(arr)).decode()
    return b64[:16].replace('+', 'm').replace('/', 'o') + '1'


def extract_json(text: str) -> str:
    start = text.find('{')
    if start == -1:
        raise ValueError("JSON 起始符缺失")
    depth = 0
    for i in range(start, len(text)):
        if text[i] == '{':
            depth += 1
        elif text[i] == '}':
            depth -= 1
            if depth == 0:
                return text[start:i + 1]
    raise ValueError("JSON 不完整")


def http_encrypt(plain: bytes) -> bytes:
    pad = ''.join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789",
                                 k=16)).encode()
    data = plain + pad
    pad_len = (AES_BLOCK_SIZE - (len(data) % AES_BLOCK_SIZE)) % AES_BLOCK_SIZE
    if pad_len:
        data += b'\x00' * pad_len
    idx = random.randint(0, 15)
    key = NETEASE_HTTP_KEY[idx]
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    return iv + cipher.encrypt(data) + bytes([(idx << 4) | 0x04])


def http_decrypt(enc: bytes) -> bytes:
    if len(enc) < 33 or len(enc) % 16 != 1:
        raise ValueError("密文长度异常")
    tail = enc[-1]
    idx = tail >> 4
    if idx >= 16:
        raise ValueError("密钥索引无效")
    iv, ct = enc[:16], enc[16:-1]
    key = NETEASE_HTTP_KEY[idx]
    cipher = AES.new(key, AES.MODE_CBC, iv)
    dec = cipher.decrypt(ct)
    pad_len = 0
    for i in range(len(dec) - 1, -1, -1):
        if dec[i] == 0:
            pad_len += 1
        else:
            break
        if pad_len > 16:
            break
    return dec[:len(dec) - pad_len][:-16]


class ApiError(ValueError):
    """接口错误：区分「无结果 / 被限速 / 业务错误 / 网络错误」。"""
    def __init__(self, message, code=0, retryable=False, retry_after=None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.retryable = retryable
        self.retry_after = retry_after


_RATE_HINTS = ('频繁', '过快', '限速', '限流', '稍后', '稍候',
               'too many', 'rate limit', 'throttl', 'try again later', 'busy')


def _resp_message(resp):
    for key in ('message', 'msg', 'errmsg', 'error', 'err_msg'):
        value = resp.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ''


def _resp_code(resp):
    raw = resp.get('code', 0)
    if raw is None or raw == '':
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1


def _looks_rate_limited(code, message):
    if code in (429, 503):
        return True
    text = (message or '').lower()
    return any(hint in text for hint in _RATE_HINTS)


def _api_error(action, resp, code=None):
    code = _resp_code(resp) if code is None else code
    message = _resp_message(resp)
    if _looks_rate_limited(code, message):
        return ApiError(f'{action}被服务器限速：{message or "HTTP %s" % code}，请稍后重试',
                        code=code, retryable=True)
    return ApiError(f'{action}失败：{message or "code=%s" % code}（code={code}）', code=code)


def _ensure_ok(resp, action):
    code = _resp_code(resp)
    if code != 0:
        raise _api_error(action, resp, code)


def _list_from(resp, action, *keys):
    """code==0 + 空列表 = 真没搜到；code!=0 或限速 message = 报错。"""
    _ensure_ok(resp, action)
    result = []
    for key in keys:
        if key not in resp:
            continue
        value = resp.get(key)
        if value is None:
            result = []
        elif isinstance(value, list):
            result = [item for item in value if isinstance(item, dict)]
        else:
            raise ApiError(f'{action}失败：响应字段 {key} 不是列表')
        break
    if not result and _looks_rate_limited(0, _resp_message(resp)):
        raise _api_error(action, resp, 0)
    return result


def _with_retry(call, retries=1):
    for attempt in range(retries + 1):
        try:
            return call()
        except ApiError as e:
            if not e.retryable or attempt >= retries:
                raise
            wait = e.retry_after if e.retry_after is not None else 2.0 * (attempt + 1)
            if wait > 8:
                raise
            time.sleep(wait)


def _post(session, url, data, headers=None):
    session.verify = False
    try:
        resp = session.post(url, data=data, headers=headers or {}, timeout=30)
    except requests.Timeout as e:
        raise ApiError(f'请求超时：{e}', retryable=True)
    except requests.RequestException as e:
        raise ApiError(f'网络请求失败：{e}', retryable=True)
    status = resp.status_code
    if status == 429 or status >= 500:
        retry_after = None
        try:
            retry_after = float(resp.headers.get('Retry-After'))
        except (TypeError, ValueError):
            pass
        raise ApiError(f'服务器限速/不可用：HTTP {status}，请稍后重试',
                       code=status, retryable=True, retry_after=retry_after)
    try:
        resp.raise_for_status()
    except requests.HTTPError as e:
        raise ApiError(f'HTTP {status}：{e}', code=status, retryable=status >= 500)
    return resp


def _request_json(url: str, body: str = "", headers: Optional[Dict] = None,
                  session: Optional[requests.Session] = None) -> Dict:
    session = session or _SESSION
    resp = _post(session, url, body, headers)
    try:
        data = resp.json()
    except ValueError:
        raise ApiError(f'服务器返回非 JSON（HTTP {resp.status_code}）', retryable=True)
    if not isinstance(data, dict):
        raise ApiError('服务器响应格式异常：顶层不是对象')
    return data


def _encrypted_request(url: str, data: Dict,
                       session: Optional[requests.Session] = None) -> Dict:
    session = session or _SESSION
    plain = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode()
    enc = http_encrypt(plain).hex()
    resp = _post(session, url, enc)
    try:
        dec = http_decrypt(bytes.fromhex(resp.text.strip()))
        json_str = extract_json(dec.decode(errors='ignore'))
        payload = json.loads(json_str)
    except (ValueError, TypeError) as e:
        raise ApiError(f'认证响应解析失败：{e}')
    return payload


# ==================== API ====================
def load_auth() -> Tuple[Dict, str]:
    try:
        with open('auth_template.json', 'r', encoding='utf-8') as f:
            tmpl = json.load(f)
        with open('sauth.json', 'r', encoding='utf-8') as f:
            sauth = json.load(f).get('sauth_json')
        if not sauth:
            raise ValueError("sauth_json 缺失")
        return tmpl, sauth
    except Exception:
        raise ValueError("文件缺失 (auth_template.json / sauth.json)")


def do_login(tmpl: Dict, sauth: str) -> Tuple[str, str]:
    ordered = OrderedDict([
        ("engine_version", tmpl["engine_version"]),
        ("extra_param", tmpl["extra_param"]),
        ("message", tmpl["message"]),
        ("patch_version", tmpl["patch_version"]),
        ("pay_channel", tmpl["pay_channel"]),
        ("sa_data", tmpl["sa_data"]),
        ("sauth_json", sauth),
        ("seed", gen_uuid()),
        ("sign", tmpl["sign"]),
    ])
    url = CORE_SERVER_URL.rstrip('/') + "/pe-authentication"
    resp = _encrypted_request(url, ordered)
    ent = resp.get('entity')
    if not ent:
        raise ValueError(resp.get('message') or "登录响应异常")
    eid = ent.get('entity_id')
    token = ent.get('token')
    if not eid or not token:
        raise ValueError(str(ent))
    return eid, token


def do_loginOut(user: str, token: str, session: requests.Session) -> bool:
    body = {"logout_type": 1}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = CORE_SERVER_URL + "/authentication/delete"
    dy = calc_token("/authentication/delete", body_str, token)
    headers = {'user-id': user, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    if resp.get('code', 10) != 0:
        raise ValueError(str(resp.get('message', '')))
    return True


def fetch_user(eid: str, token: str, session: requests.Session) -> str:
    url = CORE_SERVER_URL + "/pe-user-detail/get"
    dy = calc_token("/pe-user-detail/get", "{}", token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, "{}", headers, session)
    name = resp.get('entity', {}).get('name')
    if not name:
        raise ValueError("获取玩家名称失败")
    return name


def search_rental(eid: str, token: str, keyword: str, session: requests.Session) -> list:
    body = {"server_name": keyword, "offset": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/rental-server/query/search-by-name"
    dy = calc_token("/rental-server/query/search-by-name", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    return _list_from(resp, "搜索租赁服", 'entities', 'servers', 'list')


def enter_rental(eid: str, token: str, server_id: str, pwd: str,
                 session: requests.Session) -> Tuple[str, int]:
    body = {"server_id": server_id, "pwd": pwd}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/rental-server-world-enter/get"
    dy = calc_token("/rental-server-world-enter/get", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    ent = resp.get('entity')
    if not ent:
        raise ValueError(str(resp.get('message')))
    host = ent.get('mcserver_host')
    port = ent.get('mcserver_port')
    if not host or not port:
        raise ValueError("服务器地址缺失")
    return host, int(port)


def search_lobby(eid: str, token: str, keyword: str, session: requests.Session) -> list:
    body = {"length": 10, "version": GAME_VERSION, "res_id": "",
            "keyword": keyword, "offset": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room/query/search-by-name-v2"
    dy = calc_token("/online-lobby-room/query/search-by-name-v2", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    return _list_from(resp, "搜索联机大厅", 'entities', 'rooms', 'list')


def enter_lobby_room(eid: str, token: str, room_id: str, pwd: str,
                     session: requests.Session) -> None:
    body = {"password": pwd, "room_id": room_id,
            "lobby_manifest_version": "", "check_visibilily": 1}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room-enter"
    dy = calc_token("/online-lobby-room-enter", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    if resp.get('code') != 0:
        raise ValueError(f"进入房间失败: {resp.get('message')}")


def leave_lobby_room(eid: str, token: str, room_id: str,
                     session: requests.Session) -> None:
    body = {"room_id": room_id, "team_quit": False}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room-enter/leave-room"
    dy = calc_token("/online-lobby-room-enter/leave-room", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    if resp.get('code') != 0:
        raise ValueError(f"离开房间失败: {resp.get('message')}")


def get_lobby_game(eid: str, token: str, session: requests.Session) -> Tuple[str, int]:
    url = WEB_SERVER_URL + "/online-lobby-game-enter"
    body = "{}"
    dy = calc_token("/online-lobby-game-enter", body, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body, headers, session)
    ent = resp.get('entity')
    if not ent:
        raise ValueError("获取游戏服务器信息失败")
    host = (ent.get('server_host') or ent.get('cmcc_server_host')
            or ent.get('ctcc_server_host') or ent.get('cucc_server_host'))
    port = (ent.get('server_port') or ent.get('cmcc_server_port')
            or ent.get('ctcc_server_port') or ent.get('cucc_server_port'))
    if not host or not port:
        raise ValueError("服务器地址缺失")
    return host, int(port)


def get_item_detail(eid: str, token: str, res_id: str) -> Dict:
    url = WEB_SERVER_URL + "/pe-item-detail-v2"
    body = {"item_id": res_id, "channel_id": 5, "need_record": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    dy = calc_token("/pe-item-detail-v2", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers)
    return resp.get('entity', {})


def purchase_item(eid: str, token: str, res_id: str) -> str:
    url = WEB_SERVER_URL + "/pe-purchase-item"
    body = {
        "item_id": res_id,
        "expertcomment_info": {"expertcomment_id": "0",
                               "video_url": "0", "expert_id": "0"},
        "buy_path": f"首页-联机大厅-详情页:{res_id}",
        "coupon_ids": [],
        "cdk_code": ""
    }
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    dy = calc_token("/pe-purchase-item", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers)
    ent = resp.get('entity', {})
    order_id = ent.get('entity_id')
    if not order_id:
        raise ValueError("获取订单ID失败")
    return order_id


def poll_purchase_result(eid: str, token: str, order_id: str,
                         max_retries: int = 5) -> bool:
    for _ in range(max_retries):
        url = WEB_SERVER_URL + "/buy-item-result"
        body = {"orderid": order_id, "buy_type": 0}
        body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
        dy = calc_token("/buy-item-result", body_str, token)
        headers = {'user-id': eid, 'user-token': dy}
        resp = _request_json(url, body_str, headers)
        code = resp.get('code')
        if code == 0:
            return True
        elif code == 40:
            time.sleep(1)
            continue
        else:
            raise ValueError(f"购买结果查询返回错误码: {code}, 消息: {resp.get('message')}")
    raise ValueError("购买超时，请稍后查询")


# ==================== 启动器 ====================
def _build_program_args(tmpl, user_name, eid, token, server_id, host, port,
                        server_type, program_path, skin_img, skin_model):
    md5 = md5_16(token)
    spawn_token = hex_to_b64(md5)
    return [
        program_path,
        "--EngineVersion", tmpl["engine_version"],
        "--PatchVersion", tmpl["patch_version"],
        "--NeteaseServerID", f"{server_id}:{server_type}",
        "--AuthServerUrl", AUTH_SERVER_URL,
        "--skin_image_path", skin_img,
        "--skin_model_path", skin_model,
        "--ServerIP", host,
        "--ServerPort", str(port),
        "--Protocol", PROTOCOL,
        "--NeteaseVersion", GAME_VERSION,
        "--DisplayName", user_name,
        "--DisplayNameB64", base64.b64encode(user_name.encode()).decode(),
        "--UserID", eid,
        "--MD5Token", spawn_token,
        "--g79",
        "--logger",
    ]


def _find_root_runner():
    tsu_bin = shutil.which("tsu")
    if tsu_bin:
        return tsu_bin, "tsu"
    for p in ("su", "/system/bin/su", "/system/xbin/su", "/sbin/su"):
        b = shutil.which(p) if "/" not in p else (p if os.path.isfile(p) else None)
        if b:
            return b, "su"
    return None


def _find_python_home(script_dir: str) -> Optional[str]:
    """定位"应该拿给 PYTHONHOME 用的"Python 目录。

    ⚠️ Termux 上必须返回 None。

    Windows 部署包自带 python312/（含 Lib/ 和一个 lib/ 副本），那是 **Windows 版
    stdlib**：C 扩展是 .pyd/.dll，Termux 上一个都加载不了；lib/ 里也没有任何 .so。
    一旦把 PYTHONHOME 指向它，CPython 会去那里找 stdlib，导入 encodings 直接失败：

        Fatal Python error: Failed to import encodings module
        ModuleNotFoundError: No module named 'encodings'

    而且 PYTHONHOME 是**环境变量**，优先级高于程序内设置 —— 连 Vector 侧
    PythonRuntime.cpp 里"POSIX 不设 home、交给编译期 $PREFIX"的分平台修复都会被它覆盖。

    Termux 用的是系统 Python（pkg install python），stdlib 在 $PREFIX/lib/pythonX.Y，
    CPython 自己就能按编译期 prefix 找到，**不要设任何东西**。
    """
    if _is_termux():
        return None

    for cand in ("python312", "python3", "python", "py"):
        d = os.path.join(script_dir, cand)
        if os.path.isdir(os.path.join(d, "Lib")):
            return d
    # 也检查 script_dir/python3XX 这种通用形式
    try:
        for name in os.listdir(script_dir):
            full = os.path.join(script_dir, name)
            if os.path.isdir(full) and name.lower().startswith("python") \
                    and os.path.isdir(os.path.join(full, "Lib")):
                return full
    except Exception:
        pass
    return None


def _termux_stdlib() -> Optional[str]:
    """返回 Termux 上 CPython 的 stdlib 目录（$PREFIX/lib/pythonX.Y），用于自检显示。"""
    pre = os.environ.get("PREFIX") or _TERMUX_ROOT
    libdir = os.path.join(pre, "lib")
    try:
        names = sorted(n for n in os.listdir(libdir)
                       if n.startswith("python3") and n[7:8].isdigit())
    except Exception:
        return None
    # 取最高版本（python3.12 > python3.11）
    for n in reversed(names):
        d = os.path.join(libdir, n)
        if os.path.isdir(os.path.join(d, "encodings")):
            return d
    return None


def _check_termux_python() -> Optional[str]:
    """Termux 环境下自检：系统 Python 的 stdlib 是否可用。返回警告文本或 None。"""
    if not _is_termux():
        return None
    std = _termux_stdlib()
    if std is None:
        return ("未找到 Termux 的 Python stdlib（$PREFIX/lib/python3.X/encodings）。\n"
                "请先执行: pkg install python")
    return None


def launch_game(tmpl, user_name, eid, token, server_id, host, port,
                server_type: str = "RentalGame"):
    """
    启动 Program，将其 stdout/stderr 通过 shell 重定向写入 program.log。
    Termux 下不设 PYTHONHOME/PYTHONPATH（用系统 Python，交给 CPython 自己定位）；
    非 Termux 的自带 python312 部署才设。
    返回 (proc, log_path, log_file_handle_or_None)。
    """
    script_dir = os.path.dirname(os.path.abspath(__file__))
    program_path = os.path.join(script_dir, "Program")
    log_path = os.path.join(script_dir, "program.log")

    if not os.path.isfile(program_path):
        raise FileNotFoundError(f"未找到 Program: {program_path}")

    py_root = _find_python_home(script_dir)

    # 清空旧日志
    try:
        with open(log_path, 'wb') as f:
            pass
    except Exception:
        pass

    if _is_external(script_dir):
        runner = _find_root_runner()
        if not runner:
            raise RuntimeError(
                "当前目录位于外置存储，需要 root 权限执行 Program。\n"
                "请安装 tsu (pkg install tsu) 或确保 su 可用。"
            )
        bin_path, style = runner

        root_dir = _to_root_path(script_dir)
        root_prog = _to_root_path(program_path)
        skin_img = _to_root_path(os.path.join(script_dir, "steve.png"))
        skin_model = _to_root_path(os.path.join(script_dir, "model.json"))
        root_log = _to_root_path(log_path)

        # 环境变量前缀。
        # Termux 上 py_root 恒为 None（见 _find_python_home），所以这里只会给出
        # PYTHONUTF8/PYTHONIOENCODING —— 日志是 'wb' 打开的，不设它就没有 UTF-8
        # 自动写入模式；Termux 的 LC_ALL 常为 C.UTF-8/空，Program 侧打印非 ASCII 会炸。
        env_prefix = ""
        if py_root:
            root_py = _to_root_path(py_root)
            root_pylib = _to_root_path(os.path.join(py_root, "Lib"))
            root_pydyn = _to_root_path(os.path.join(py_root, "lib"))
            env_prefix = (
                f"PYTHONHOME={shlex.quote(root_py)} "
                f"PYTHONPATH={shlex.quote(root_pylib)} "
                f"LD_LIBRARY_PATH={shlex.quote(root_pydyn)}:$LD_LIBRARY_PATH "
            )
            print(f"\033[2m[root] PYTHONHOME={root_py}\033[0m")
        elif _is_termux():
            print(f"\033[2m[root] 使用系统 Python stdlib: {_termux_stdlib() or '未找到'}\033[0m")
        else:
            print("\033[1;33m[警告] 未找到 python312/Lib，Program 可能报 encodings 错误\033[0m")

        env_prefix += (
            "PYTHONUTF8=1 PYTHONIOENCODING=utf-8 "
            "PYTHONDONTWRITEBYTECODE=1 "
        )

        args = _build_program_args(tmpl, user_name, eid, token, server_id,
                                   host, port, server_type,
                                   root_prog, skin_img, skin_model)
        inner = " ".join(shlex.quote(a) for a in args)
        # shell 层重定向 + 环境变量前缀
        shell_cmd = (
            f"chmod +x {shlex.quote(root_prog)} 2>/dev/null; "
            f"cd {shlex.quote(root_dir)} && "
            f"{env_prefix}{inner} > {shlex.quote(root_log)} 2>&1"
        )

        print(f"\033[2m[root] 使用 {os.path.basename(bin_path)} 通过原生路径 /data/media/0 启动\033[0m")
        print(f"\033[2m[root] 输出重定向到: {log_path}\033[0m")

        if style == "tsu":
            cmd = [bin_path, "sh", "-c", shell_cmd]
        else:
            cmd = [bin_path, "-c", shell_cmd]

        proc = subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        return proc, log_path, None

    # ---------------- 内部存储 ----------------
    try:
        os.chmod(program_path, 0o755)
    except Exception:
        pass

    skin_img = os.path.join(script_dir, "steve.png")
    skin_model = os.path.join(script_dir, "model.json")
    args = _build_program_args(tmpl, user_name, eid, token, server_id,
                               host, port, server_type,
                               program_path, skin_img, skin_model)

    env = os.environ.copy()
    if py_root:
        env["PYTHONHOME"] = py_root
        env["PYTHONPATH"] = os.path.join(py_root, "Lib")
        env["LD_LIBRARY_PATH"] = os.path.join(py_root, "lib") + ":" + env.get("LD_LIBRARY_PATH", "")
        print(f"\033[2m[python] PYTHONHOME={py_root}\033[0m")
    elif _is_termux():
        # Termux：什么都不设，CPython 按编译期 $PREFIX 找 stdlib。
        # 把可能残留的宿主环境变量清掉，避免继承到错误的 home。
        for k in ("PYTHONHOME", "PYTHONSTARTUP"):
            env.pop(k, None)
        print(f"\033[2m[python] 使用系统 stdlib: {_termux_stdlib() or '未找到'}\033[0m")
    else:
        print("\033[1;33m[警告] 未找到 python312/Lib，Program 可能报 encodings 错误\033[0m")

    # 日志以 'wb' 打开 -> 没有 UTF-8 自动写入模式。显式打开，避免 Program 侧
    # 经 Python 打印非 ASCII 时 UnicodeEncodeError（Termux 的 LC_ALL 常为 C/空）。
    env["PYTHONUTF8"] = "1"
    env["PYTHONIOENCODING"] = "utf-8"
    # 只读挂载（/sdcard 或 Termux 的 usr 目录）写 __pycache__ 会报错刷屏，禁掉。
    env["PYTHONDONTWRITEBYTECODE"] = "1"

    f = open(log_path, 'wb')
    proc = subprocess.Popen(
        args,
        cwd=script_dir,
        stdin=subprocess.DEVNULL,
        stdout=f,
        stderr=subprocess.STDOUT,
        env=env,
    )
    return proc, log_path, f


# ==================== CLI ====================
class MinecraftCLI:
    def __init__(self):
        self.entity_id: Optional[str] = None
        self.token: Optional[str] = None
        self.user_name: Optional[str] = None
        self.template: Optional[Dict] = None
        self.mode = "rental"
        self.results: list = []
        self.last_pwd = ""
        self.last_proc: Optional[subprocess.Popen] = None
        self.session = _SESSION

    def log(self, msg: str):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        print(f"[{ts}] {msg}")

    def ask(self, prompt: str) -> Optional[str]:
        try:
            return input(prompt)
        except (EOFError, KeyboardInterrupt):
            print()
            return None

    def _pause(self):
        try:
            input("\n\033[2m按回车键返回主菜单...\033[0m")
        except (EOFError, KeyboardInterrupt):
            raise KeyboardInterrupt

    def run(self):
        try:
            while True:
                clear_screen()
                self._render_menu()
                choice = self.ask("\033[1;36m> \033[0m")
                if choice is None:
                    print("已退出")
                    break
                choice = choice.strip()

                if choice == "1":
                    self.login_or_logout()
                elif choice == "2":
                    self.switch_mode()
                elif choice == "3":
                    self.do_search()
                elif choice == "4":
                    self.do_launch()
                elif choice == "5":
                    self.show_info()
                elif choice in ("0", "q", "Q"):
                    print("已退出")
                    break
                else:
                    continue

                self._pause()
        except KeyboardInterrupt:
            print("\n已退出")
        except EOFError:
            print("\n已退出")

    def _render_menu(self):
        status = f"\033[1;32m{self.user_name}\033[0m" if self.entity_id else "\033[1;33m未登录\033[0m"
        mode_txt = "\033[1;35m租赁服\033[0m" if self.mode == "rental" else "\033[1;35m联机大厅\033[0m"

        print("\033[1;36m╔" + "═" * 50 + "╗\033[0m")
        print("\033[1;36m║\033[0m  \033[1mNTVector-Remastered 启动器\033[0m" + " " * 22 + "\033[1;36m║\033[0m")
        print("\033[1;36m╚" + "═" * 50 + "╝\033[0m")
        print(f"  玩家: {status}    模式: {mode_txt}    结果: {len(self.results)}")

        if self.last_proc is not None:
            if self.last_proc.poll() is None:
                print(f"  \033[1;32m●\033[0m 游戏运行中 (PID: {self.last_proc.pid})")
            else:
                print(f"  \033[2m○\033[0m 上次游戏已退出 (返回码: {self.last_proc.returncode})")

        print("\033[2m" + "─" * 52 + "\033[0m")
        print("  \033[1;33m1\033[0m  登录 / 登出")
        print("  \033[1;33m2\033[0m  切换模式 (租赁服 ↔ 联机大厅)")
        print("  \033[1;33m3\033[0m  搜索房间")
        print("  \033[1;33m4\033[0m  启动房间")
        print("  \033[1;33m5\033[0m  查看当前信息")
        print("  \033[1;33m0\033[0m  退出")
        print("\033[2m" + "─" * 52 + "\033[0m")

    def login_or_logout(self):
        if self.entity_id and self.token:
            try:
                do_loginOut(self.entity_id, self.token, self.session)
                self.log("已登出")
            except Exception as e:
                self.log(f"登出失败: {e}")
            self.entity_id = self.token = self.user_name = self.template = None
            self.results = []
            return

        self.log("正在登录...")
        try:
            tmpl, sauth = load_auth()
            eid, token = do_login(tmpl, sauth)
            name = fetch_user(eid, token, self.session)
            self.template = tmpl
            self.entity_id = eid
            self.token = token
            self.user_name = name
            self.log(f"登录成功: {name}")
        except Exception as e:
            self.log(f"登录失败: {e}")

    def switch_mode(self):
        self.mode = "lobby" if self.mode == "rental" else "rental"
        self.results = []
        mode_txt = "租赁服" if self.mode == "rental" else "联机大厅"
        self.log(f"已切换到: {mode_txt}")

    def do_search(self):
        if not self.entity_id:
            self.log("请先登录")
            return
        kw = self.ask("请输入房间号/关键词 > ")
        if kw is None:
            return
        kw = kw.strip()
        if not kw:
            self.log("关键词为空")
            return

        self.log("搜索中...")
        def _query():
            if self.mode == "rental":
                return search_rental(self.entity_id, self.token, kw, self.session)
            return search_lobby(self.entity_id, self.token, kw, self.session)
        try:
            # 限速会退避重试一次；仍失败时直接显示「被限速」，不再误报成没搜到。
            entities = _with_retry(_query, retries=1)
        except Exception as e:
            self.log(f"搜索失败: {e}")
            return

        self.results = entities
        self._render_results()

    def _render_results(self):
        if not self.results:
            print("\n未找到任何房间")
            return

        print(f"\n找到 \033[1;32m{len(self.results)}\033[0m 个房间:")
        print("\033[2m" + "─" * 60 + "\033[0m")
        for i, ent in enumerate(self.results, 1):
            if self.mode == "rental":
                name = ent.get('server_name') or '未设置'
                owner = ent.get('owner_id', '')
                ver = ent.get('mc_version', '')
                cur = ent.get('player_count', 0)
                cap = ent.get('capacity', 0)
                has_pwd = ent.get('has_pwd', '0')
            else:
                name = ent.get('res_name') or '未设置'
                owner = ent.get('owner_id', '')
                ver = ent.get('version', '')
                cur = ent.get('cur_num', 0)
                cap = ent.get('max_count', 0)
                has_pwd = str(ent.get('password', '0'))
            pwd_txt = "\033[1;31m有\033[0m" if has_pwd == "1" else "\033[2m无\033[0m"
            print(f"  \033[1;33m[{i:>2}]\033[0m {name}")
            print(f"       房主:{owner}  版本:{ver}  在线:{cur}/{cap}  密码:{pwd_txt}")
        print("\033[2m" + "─" * 60 + "\033[0m")

    def do_launch(self):
        if not self.entity_id:
            self.log("请先登录")
            return
        if not self.results:
            self.log("请先搜索房间 (选项 3)")
            return

        s = self.ask(f"选择房间编号 (1-{len(self.results)}) > ")
        if s is None:
            return
        try:
            idx = int(s.strip()) - 1
            if idx < 0 or idx >= len(self.results):
                raise ValueError
        except ValueError:
            self.log("无效的编号")
            return

        self._launch_entity(self.results[idx])

    def _launch_entity(self, ent, skip_pwd: bool = False, is_retry: bool = False):
        mode = self.mode
        has_pwd = ((ent.get('has_pwd') == "1") if mode == "rental"
                   else (str(ent.get('password', '0')) == "1"))

        pwd = ""
        if has_pwd:
            if skip_pwd and self.last_pwd:
                pwd = self.last_pwd
            else:
                p = self.ask("请输入房间密码 > ")
                if p is None:
                    return
                p = p.strip()
                if not p:
                    self.log("密码为空")
                    return
                pwd = p
                self.last_pwd = pwd

        server_id = ent.get('entity_id')
        if not server_id:
            self.log("房间ID缺失")
            return
        res_id = ent.get('res_id', '') if mode == "lobby" else ''

        self.log("正在启动...")
        try:
            if mode == "rental":
                host, port = enter_rental(self.entity_id, self.token, server_id,
                                          pwd, self.session)
                srv_type = "RentalGame"
            else:
                try:
                    enter_lobby_room(self.entity_id, self.token, server_id,
                                     pwd, self.session)
                except Exception as e:
                    err_msg = str(e)
                    if "物品还未获得" in err_msg or "not obtained" in err_msg:
                        if is_retry:
                            self.log("购买可能尚未生效，请稍后重试")
                            return
                        r = self.ask("该房间需要购买资源才能进入，是否购买? (y/n) > ")
                        if r is None or r.strip().lower() != "y":
                            self.log("已取消购买")
                            return
                        if self._try_purchase(res_id):
                            time.sleep(1)
                            self._launch_entity(ent, skip_pwd=True, is_retry=True)
                        return
                    raise
                host, port = get_lobby_game(self.entity_id, self.token, self.session)
                try:
                    leave_lobby_room(self.entity_id, self.token, server_id, self.session)
                except Exception as e:
                    print(f"\033[2m[警告] 离开房间失败: {e}\033[0m")
                srv_type = "LobbyGame"

            proc, log_path, log_handle = launch_game(
                self.template, self.user_name, self.entity_id,
                self.token, server_id, host, port, srv_type)
            if proc is not None:
                self.last_proc = proc
                self._run_program_fg(proc, log_path, log_handle, host, port)
        except FileNotFoundError as e:
            self.log(f"启动失败: {e}")
        except RuntimeError as e:
            self.log(f"启动失败: {e}")
        except Exception as e:
            self.log(f"启动失败: {e}")

    def _run_program_fg(self, proc: subprocess.Popen, log_path: str,
                        log_handle, host: str, port: int):
        """
        tail program.log 实时显示，同时等 Program 结束。Ctrl+C 终止。
        """
        clear_screen()
        bar = "\033[1;36m" + "═" * 58 + "\033[0m"
        print(bar)
        print("\033[1;36m  Program 运行中\033[0m")
        print(f"  \033[2mPID\033[0m     : {proc.pid}")
        print(f"  \033[2m服务器\033[0m  : {host}:{port}")
        print(f"  \033[2m日志\033[0m    : {log_path}")
        print("  \033[2m提示\033[0m    : \033[1;33mCtrl+C\033[0m 终止程序并返回菜单")
        print(bar)
        print()
        sys.stdout.flush()

        stop = threading.Event()

        def _tail():
            # 等文件出现
            for _ in range(50):
                if os.path.exists(log_path):
                    break
                time.sleep(0.1)

            try:
                f = open(log_path, 'rb')
            except Exception:
                return

            try:
                while not stop.is_set():
                    try:
                        chunk = f.read(4096)
                    except Exception:
                        break
                    if chunk:
                        try:
                            sys.stdout.buffer.write(chunk)
                            sys.stdout.buffer.flush()
                        except Exception:
                            pass
                    else:
                        if proc.poll() is not None:
                            time.sleep(0.1)
                            try:
                                tail = f.read()
                            except Exception:
                                tail = b""
                            if tail:
                                try:
                                    sys.stdout.buffer.write(tail)
                                    sys.stdout.buffer.flush()
                                except Exception:
                                    pass
                            break
                        time.sleep(0.15)
            finally:
                try:
                    f.close()
                except Exception:
                    pass

        t = threading.Thread(target=_tail, daemon=True)
        t.start()

        try:
            proc.wait()
            t.join(timeout=3)
            print()
            print(bar)
            print(f"\033[2m  Program 已退出，返回码: {proc.returncode}\033[0m")
            try:
                size = os.path.getsize(log_path)
                print(f"\033[2m  日志: {log_path} ({size} 字节)\033[0m")
                if size == 0:
                    print("\033[1;33m  ⚠ 日志为空 — Program 没有向 stdout/stderr 输出\033[0m")
            except Exception:
                pass
            print(bar)
        except KeyboardInterrupt:
            print()
            print("\033[1;33m  收到 Ctrl+C，正在终止 Program...\033[0m")
            stop.set()
            try:
                proc.terminate()
                proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                print("\033[1;33m  5 秒未退出，强制 kill...\033[0m")
                proc.kill()
                try:
                    proc.wait(timeout=3)
                except Exception:
                    pass
            except Exception:
                pass
            t.join(timeout=2)
            print("\033[2m  Program 已终止\033[0m")
        finally:
            stop.set()
            if log_handle is not None:
                try:
                    log_handle.close()
                except Exception:
                    pass

    def _try_purchase(self, res_id: str) -> bool:
        if not res_id:
            self.log("资源ID缺失，无法购买")
            return False
        try:
            detail = get_item_detail(self.entity_id, self.token, res_id)
            points = detail.get('points', 0)
            diamond = detail.get('diamond', 0)
            total = points + diamond
            if total == 0:
                print("资源免费，正在购买...")
            else:
                parts = []
                if points:
                    parts.append(f"{points} 绿宝石")
                if diamond:
                    parts.append(f"{diamond} 钻石")
                print(f"价格: {' + '.join(parts)}")
                r = self.ask("确认购买? (y/n) > ")
                if r is None or r.strip().lower() != "y":
                    self.log("已取消")
                    return False
            order_id = purchase_item(self.entity_id, self.token, res_id)
            print("等待购买结果...")
            ok = poll_purchase_result(self.entity_id, self.token, order_id)
            if ok:
                self.log("购买成功")
                return True
            self.log("购买失败")
            return False
        except Exception as e:
            self.log(f"购买出错: {e}")
            return False

    def show_info(self):
        print()
        print("\033[1;36m─ 当前信息 ─\033[0m")
        if self.entity_id:
            print(f"  玩家名称 : \033[1;32m{self.user_name}\033[0m")
            print(f"  玩家 ID  : {self.entity_id}")
            print(f"  Token    : {self.token[:24]}...")
        else:
            print("  登录状态 : \033[1;33m未登录\033[0m")
        print(f"  当前模式 : {'租赁服' if self.mode == 'rental' else '联机大厅'}")
        print(f"  搜索结果 : {len(self.results)} 条")
        print(f"  游戏版本 : {GAME_VERSION}")
        print(f"  Protocol : {PROTOCOL}")

        script_dir = os.path.dirname(os.path.abspath(__file__))
        program_path = os.path.join(script_dir, "Program")
        log_path = os.path.join(script_dir, "program.log")
        py_root = _find_python_home(script_dir)

        print()
        print("\033[1;36m─ 环境检查 ─\033[0m")
        print(f"  脚本目录 : {script_dir}")
        print(f"  平台     : {'\033[1;32mTermux / Android\033[0m' if _is_termux() else '非 Termux'}")
        if _is_external(script_dir):
            runner = _find_root_runner()
            print(f"  存储类型 : \033[1;33m外置存储 (需 root)\033[0m")
            print(f"  原生路径 : {_to_root_path(program_path)}")
            if runner:
                print(f"  root 执行: \033[1;32m{runner[0]} ({runner[1]})\033[0m")
            else:
                print(f"  root 执行: \033[1;31m未找到 tsu 或 su\033[0m")
        else:
            print(f"  存储类型 : \033[1;32m内部存储 (直接执行)\033[0m")

        if _is_termux():
            std = _termux_stdlib()
            if std:
                print(f"  Python   : \033[1;32m系统 Python (stdlib={std})\033[0m")
                print(f"  PYTHONHOME: \033[2m不设置（交给 CPython 自行定位）\033[0m")
            else:
                print(f"  Python   : \033[1;31m未找到系统 stdlib — 请执行 pkg install python\033[0m")
        elif py_root:
            print(f"  Python   : \033[1;32m{py_root}\033[0m")
            print(f"  PYTHONLIB: {os.path.join(py_root, 'Lib')}")
        else:
            print(f"  Python   : \033[1;31m未找到 python312/Lib\033[0m")

        # 检查 Program 是否是本机可执行格式（Termux 上必须是 ELF）
        if _is_termux() and os.path.isfile(program_path):
            try:
                with open(program_path, 'rb') as pf:
                    magic = pf.read(4)
                if magic == b'\x7fELF':
                    print(f"  Program  : \033[1;32mELF (Android 可执行)\033[0m")
                elif magic[:2] == b'MZ':
                    print(f"  Program  : \033[1;31mWindows PE — 无法在 Termux 运行！\033[0m")
                    print(f"             \033[2m请在 Termux 里用 ./build-termux.sh 重新编译\033[0m")
                else:
                    print(f"  Program  : \033[1;33m未知格式 ({magic.hex()})\033[0m")
            except Exception:
                pass

        exists = os.path.isfile(program_path)
        print(f"  Program  : {'\033[1;32m已找到\033[0m' if exists else '\033[1;31m未找到\033[0m'}")
        if os.path.isfile(log_path):
            size = os.path.getsize(log_path)
            print(f"  日志文件 : {log_path} ({size} 字节)")
        else:
            print(f"  日志文件 : \033[2m暂无\033[0m")

        if self.last_proc is not None:
            alive = self.last_proc.poll() is None
            print()
            print("\033[1;36m─ 进程状态 ─\033[0m")
            print(f"  PID      : {self.last_proc.pid}")
            if alive:
                print(f"  状态     : \033[1;32m运行中\033[0m")
            else:
                print(f"  状态     : \033[2m已退出 (返回码: {self.last_proc.returncode})\033[0m")


# ==================== 入口 ====================
def main():
    missing = [f for f in ("auth_template.json", "sauth.json")
               if not os.path.exists(f)]
    if missing:
        print(f"\033[1;33m[警告] 缺少文件: {', '.join(missing)}\033[0m")

    # Termux 环境预检
    if _is_termux():
        warn = _check_termux_python()
        if warn:
            print(f"\033[1;31m[错误] {warn}\033[0m")

    script_dir = os.path.dirname(os.path.abspath(__file__))
    program_path = os.path.join(script_dir, "Program")
    if not os.path.isfile(program_path):
        print(f"\033[1;33m[警告] 未找到 Program: {program_path}\033[0m")
        if _is_termux():
            print("\033[2m        请在 Termux 里执行 ./build-termux.sh 编译出 Program\033[0m")
    else:
        # Termux 上必须确认是 ELF，否则一定 Exec format error
        if _is_termux():
            try:
                with open(program_path, 'rb') as pf:
                    magic = pf.read(4)
                if magic[:2] == b'MZ':
                    print(f"\033[1;31m[错误] Program 是 Windows PE，无法在 Termux 运行！\033[0m")
                    print("\033[2m        这个目录是从 Windows 部署包拷来的。\033[0m")
                    print("\033[2m        Android 需要 ELF：在 Termux 里 ./build-termux.sh 重新编译。\033[0m")
            except Exception:
                pass

        if not _is_external(script_dir):
            try:
                os.chmod(program_path, 0o755)
            except Exception:
                pass

    cli = MinecraftCLI()
    try:
        cli.run()
    except Exception as e:
        print(f"\n\033[1;31m[致命错误] {e}\033[0m")
        sys.exit(1)


if __name__ == "__main__":
    main()