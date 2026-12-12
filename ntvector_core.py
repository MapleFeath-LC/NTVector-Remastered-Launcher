#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""NTVector 启动器共享底层。

GUI 版（start.py）与 Termux 版（start_termux.py）共用这里的常量、加密、
令牌、接口错误分类、HTTP 封装、账号 / 房间 / 购买接口。两边只保留各自的
界面与平台逻辑，避免同一段协议代码维护两份、改一处漏一处。
"""

import base64
import hashlib
import json
import os
import random
import time
import uuid
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

import requests
import urllib3
from Crypto.Cipher import AES

urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

# 数据文件（message.json / auth_template.json / sauth.json）所在目录。
# 由使用方在启动时调用 set_base_dir() 指定，默认取本模块所在目录。
BASE_DIR = os.path.dirname(os.path.abspath(__file__))


def set_base_dir(path: str):
    global BASE_DIR
    BASE_DIR = path


def _base_path(name: str) -> str:
    return os.path.join(BASE_DIR, name)


def set_client_version(game_version: str, protocol: str = None):
    """Termux 与桌面版的版本号不同，搜索房间时要按各自版本发请求。"""
    global GAME_VERSION, PROTOCOL
    GAME_VERSION = game_version
    if protocol is not None:
        PROTOCOL = protocol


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
# 本地联机（Tan Lobby）：查房与传输服列表（原来在 C++ TanLobby.cpp 里）
TAN_TRANSFER_URL = "https://g79mcltransfer.minecraft.cn"
TAN_UPDATE_URL = "https://g79.update.netease.com"
AES_BLOCK_SIZE = 16

GAME_VERSION = "1.21.130"
PROTOCOL = "898"

def gen_uuid() -> str:
    try:
        with open(_base_path('message.json'), 'r', encoding='utf-8') as f:
            data = json.load(f)
            seed = data.get('seed')
            if seed and isinstance(seed, str):
                template = seed[:-4] + 'z' * 4 if len(seed) >= 4 else 'z' * len(seed)
            else:
                return ''
    except (OSError, ValueError):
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
        section = bits[i*8:i*8+8]
        rev = 0
        for j in range(8):
            if section[7-j] == '1':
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
                return text[start:i+1]
    raise ValueError("JSON 不完整")

def http_encrypt(plain: bytes) -> bytes:
    pad = ''.join(random.choices("ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789", k=16)).encode()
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
    for i in range(len(dec)-1, -1, -1):
        if dec[i] == 0:
            pad_len += 1
        else:
            break
        if pad_len > 16:
            break
    return dec[:len(dec)-pad_len][:-16]

# ==================== 接口错误与响应解析 ====================
class ApiError(ValueError):
    """接口层错误。

    把「真的没搜到」「被限速」「凭证/参数错误」「网络/服务端错误」分开：
    * code == 0 且列表为空  -> 调用方按「无结果」展示；
    * code != 0             -> 服务器明确报错，不能当成「没搜到」；
    * retryable             -> 限速 / 5xx / 超时，可原样重试。
    """
    def __init__(self, message: str, code: int = 0,
                 retryable: bool = False, retry_after: Optional[float] = None):
        super().__init__(message)
        self.message = message
        self.code = code
        self.retryable = retryable
        self.retry_after = retry_after


_RATE_LIMIT_HINTS = (
    '频繁', '过快', '限速', '限流', '稍后', '稍候',
    'too many', 'rate limit', 'throttl', 'try again later', 'busy',
)
_RETRYABLE_CODES = {408, 425, 429, 500, 502, 503, 504}


def _resp_message(resp: Dict) -> str:
    for key in ('message', 'msg', 'errmsg', 'error', 'err_msg'):
        value = resp.get(key)
        if isinstance(value, str) and value.strip():
            return value.strip()
    return ''


def _resp_code(resp: Dict) -> int:
    """code 可能是 int / "0" / "RATE_LIMIT"；非数字的未知码按 -1 处理，
    绝不能因为解析失败就当成成功（那正是「限速被显示成没搜到」的根因）。"""
    raw = resp.get('code', 0)
    if raw is None or raw == '':
        return 0
    try:
        return int(raw)
    except (TypeError, ValueError):
        return -1


def _retry_after_seconds(resp: Dict) -> Optional[float]:
    for key in ('retry_after', 'retry-after', 'wait', 'interval'):
        try:
            value = float(resp.get(key))
        except (TypeError, ValueError):
            continue
        if value > 0:
            return value
    return None


def _looks_rate_limited(code: int, message: str) -> bool:
    if code in (429, 503):
        return True
    text = (message or '').lower()
    return any(hint in text for hint in _RATE_LIMIT_HINTS)


def _api_error(action: str, resp: Dict, code: Optional[int] = None) -> ApiError:
    code = _resp_code(resp) if code is None else code
    message = _resp_message(resp)
    if _looks_rate_limited(code, message):
        detail = message or f'HTTP {code}'
        return ApiError(
            f'{action}被服务器限速：{detail}，请稍后重试',
            code=code, retryable=True, retry_after=_retry_after_seconds(resp))
    detail = message or f'code={code}'
    return ApiError(f'{action}失败：{detail}（code={code}）', code=code)


def _ensure_ok(resp: Dict, action: str):
    """统一检查业务码：code 缺失或为 0 才算成功。"""
    code = _resp_code(resp)
    if code != 0:
        raise _api_error(action, resp, code)


def _list_from(resp: Dict, action: str, *keys: str) -> list:
    """从响应里取列表；先校验 code，再区分「列表缺失/为空」和「真错误」。

    空列表是合法结果（确实没搜到），不再当成异常抛给界面。
    但有些网关会把限速写成 code=0 + 空列表 + message=「请求过于频繁」，
    这种必须按限速处理，否则又会被界面误报成「未找到」。
    """
    _ensure_ok(resp, action)
    result = None
    for key in keys:
        if key not in resp:
            continue
        value = resp.get(key)
        if value is None:
            result = []
        elif isinstance(value, list):
            result = [item for item in value if isinstance(item, dict)]
        else:
            raise ApiError(f'{action}失败：响应字段 {key} 不是列表', code=0)
        break
    if result is None:
        result = []
    if not result:
        message = _resp_message(resp)
        if _looks_rate_limited(0, message):
            raise _api_error(action, resp, 0)
    return result


def _with_retry(call, retries: int = 1):
    """对可重试错误（限速/5xx/超时）做有限重试；Retry-After 太长时直接上抛。"""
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


def _request(session: requests.Session, method: str, url: str, data=None,
             headers: Optional[Dict] = None):
    """统一处理网络/HTTP 层错误，并保留服务端给出的限速线索。"""
    session.verify = False          # 绕过 SSL 证书验证
    try:
        resp = session.request(method, url, data=data,
                               headers=headers or {}, timeout=30)
    except requests.Timeout as e:
        raise ApiError(f'请求超时：{e}', retryable=True)
    except requests.RequestException as e:
        raise ApiError(f'网络请求失败：{e}', retryable=True)

    status = resp.status_code
    if status == 429 or status >= 500:
        body = {}
        try:
            body = resp.json()
        except ValueError:
            pass
        retry_after = None
        try:
            retry_after = float(resp.headers.get('Retry-After'))
        except (TypeError, ValueError):
            pass
        detail = _resp_message(body) or f'HTTP {status}'
        raise ApiError(f'服务器限速/不可用：{detail}，请稍后重试',
                       code=status, retryable=True, retry_after=retry_after)
    try:
        resp.raise_for_status()
    except requests.HTTPError as e:
        raise ApiError(f'HTTP {status}：{e}', code=status,
                       retryable=status in _RETRYABLE_CODES)
    return resp


def _post(session: requests.Session, url: str, data, headers: Optional[Dict] = None):
    return _request(session, 'POST', url, data, headers)


# ==================== 修改点：添加 verify=False ====================
def _request_json(url: str, body: str = "", headers: Optional[Dict] = None,
                  session: Optional[requests.Session] = None) -> Dict:
    session = session or requests.Session()
    resp = _post(session, url, body, headers)
    try:
        data = resp.json()
    except ValueError:
        # 网关维护页 / 空响应 / HTML 错误页：给出可读原因，不当成「没搜到」。
        raise ApiError(f'服务器返回非 JSON（HTTP {resp.status_code}）', retryable=True)
    if not isinstance(data, dict):
        raise ApiError('服务器响应格式异常：顶层不是对象')
    return data

def _get_json(url: str, session: Optional[requests.Session] = None,
              headers: Optional[Dict] = None) -> Any:
    session = session or requests.Session()
    resp = _request(session, 'GET', url, None, headers)
    try:
        return resp.json()
    except ValueError:
        raise ApiError(f'服务器返回非 JSON（HTTP {resp.status_code}）', retryable=True)

def _encrypted_request(url: str, data: Dict, session: Optional[requests.Session] = None) -> Dict:
    session = session or requests.Session()
    plain = json.dumps(data, ensure_ascii=False, separators=(',', ':')).encode()
    enc = http_encrypt(plain).hex()
    resp = _post(session, url, enc)
    try:
        dec = http_decrypt(bytes.fromhex(resp.text.strip()))
        json_str = extract_json(dec.decode(errors='ignore'))
        payload = json.loads(json_str)
    except (ValueError, TypeError) as e:
        raise ApiError(f'认证响应解析失败：{e}')
    if not isinstance(payload, dict):
        raise ApiError('认证响应格式异常：顶层不是对象')
    return payload

# ==================== API 函数 ====================
def load_auth() -> Tuple[Dict, str]:
    tmpl_path = _base_path('auth_template.json')
    sauth_path = _base_path('sauth.json')
    try:
        with open(tmpl_path, 'r', encoding='utf-8') as f:
            tmpl = json.load(f)
        with open(sauth_path, 'r', encoding='utf-8') as f:
            sauth = json.load(f).get('sauth_json')
    except (OSError, ValueError) as e:
        raise ValueError(f"读取登录资料失败（{tmpl_path} / {sauth_path}）：{e}")
    if not sauth:
        raise ValueError(f"sauth.json 里缺少 sauth_json（{sauth_path}）")
    return tmpl, sauth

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
        message = resp.get('message')
        raise ValueError(message)
    eid = ent.get('entity_id')
    token = ent.get('token')
    if not eid or not token:
        raise ValueError(ent)
    return eid, token

def read_client_auth(max_age: Optional[float] = None):
    """读取客户端回传的最新凭据 -> (eid, token)；没有 / 损坏 / 过期返回 None。

    客户端（Program.exe）每次 /authentication/update 成功后会写一份
    client_auth.json（原始 token + entity_id，见 Core/OnlineReport.cpp 的
    PublishCredentials）。游戏运行期间启动器如果要继续调接口，应该用这里的
    token —— 客户端每 5 分钟轮换一次，登录时拿到的旧 token 会失效。

    max_age 给定时，文件超过这么多秒视为过期（None = 不限制）。
    """
    path = os.path.join(APP_DIR, 'client_auth.json')
    try:
        with open(path, 'r', encoding='utf-8') as f:
            data = json.load(f)
    except (OSError, ValueError):
        return None
    if not isinstance(data, dict):
        return None
    eid = str(data.get('entity_id') or '')
    token = str(data.get('token') or '')
    if not eid or not token:
        return None
    if max_age is not None:
        try:
            age = time.time() - float(data.get('updated_at') or 0)
        except (TypeError, ValueError):
            return None
        if age > max_age:
            return None
    return eid, token


def do_loginOut(user: str, token: str, session: requests.Session) -> bool:
    body = {"logout_type": 1}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = CORE_SERVER_URL + "/authentication/delete"
    dy = calc_token("/authentication/delete", body_str, token)
    headers = {'user-id': user, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    _ensure_ok(resp, "退出登录")
    return True

def fetch_user(eid: str, token: str, session: requests.Session) -> str:
    url = CORE_SERVER_URL + "/pe-user-detail/get"
    dy = calc_token("/pe-user-detail/get", "{}", token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, "{}", headers, session)
    _ensure_ok(resp, "获取玩家信息")
    name = resp.get('entity', {}).get('name')
    if not name:
        raise ApiError(f"获取玩家名称失败：{_resp_message(resp) or '响应缺少 entity.name'}")
    return name

def search_rental(eid: str, token: str, keyword: str, session: requests.Session) -> list:
    body = {"server_name": keyword, "offset": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/rental-server/query/search-by-name"
    dy = calc_token("/rental-server/query/search-by-name", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    return _list_from(resp, "搜索租赁服", 'entities', 'servers', 'list')

def enter_rental(eid: str, token: str, server_id: str, pwd: str, session: requests.Session) -> Tuple[str, int]:
    body = {"server_id": server_id, "pwd": pwd}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/rental-server-world-enter/get"
    dy = calc_token("/rental-server-world-enter/get", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    _ensure_ok(resp, "进入租赁服")
    ent = resp.get('entity')
    if not ent:
        raise ApiError(f"进入租赁服失败：{_resp_message(resp) or '响应缺少 entity'}")
    host = ent.get('mcserver_host')
    port = ent.get('mcserver_port')
    if not host or not port:
        raise ApiError("进入租赁服失败：服务器地址缺失")
    return host, int(port)

def search_lobby(eid: str, token: str, keyword: str, session: requests.Session) -> list:
    body = {"length": 10, "version": GAME_VERSION, "res_id": "", "keyword": keyword, "offset": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room/query/search-by-name-v2"
    dy = calc_token("/online-lobby-room/query/search-by-name-v2", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    return _list_from(resp, "搜索联机大厅", 'entities', 'rooms', 'list')

def enter_lobby_room(eid: str, token: str, room_id: str, pwd: str, session: requests.Session) -> None:
    body = {"password": pwd, "room_id": room_id, "lobby_manifest_version": "", "check_visibilily": 1}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room-enter"
    dy = calc_token("/online-lobby-room-enter", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    _ensure_ok(resp, "进入联机大厅房间")

def leave_lobby_room(eid: str, token: str, room_id: str, session: requests.Session) -> None:
    body = {"room_id": room_id, "team_quit": False}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    url = WEB_SERVER_URL + "/online-lobby-room-enter/leave-room"
    dy = calc_token("/online-lobby-room-enter/leave-room", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, session)
    _ensure_ok(resp, "离开联机大厅房间")

def get_lobby_game(eid: str, token: str, session: requests.Session) -> Tuple[str, int]:
    url = WEB_SERVER_URL + "/online-lobby-game-enter"
    body = "{}"
    dy = calc_token("/online-lobby-game-enter", body, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body, headers, session)
    _ensure_ok(resp, "获取游戏服务器信息")
    ent = resp.get('entity')
    if not ent:
        raise ApiError(f"获取游戏服务器信息失败：{_resp_message(resp) or '响应缺少 entity'}")
    host = ent.get('server_host') or ent.get('cmcc_server_host') or ent.get('ctcc_server_host') or ent.get('cucc_server_host')
    port = ent.get('server_port') or ent.get('cmcc_server_port') or ent.get('ctcc_server_port') or ent.get('cucc_server_port')
    if not host or not port:
        raise ApiError("获取游戏服务器信息失败：服务器地址缺失")
    return host, int(port)
def get_item_detail(eid: str, token: str, res_id: str) -> Dict:
    url = WEB_SERVER_URL + "/pe-item-detail-v2"
    body = {"item_id": res_id, "channel_id": 5, "need_record": 0}
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    dy = calc_token("/pe-item-detail-v2", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, requests.Session())
    return resp.get('entity', {})

def purchase_item(eid: str, token: str, res_id: str) -> str:
    url = WEB_SERVER_URL + "/pe-purchase-item"
    body = {
        "item_id": res_id,
        "expertcomment_info": {"expertcomment_id": "0", "video_url": "0", "expert_id": "0"},
        "buy_path": f"首页-联机大厅-详情页:{res_id}",
        "coupon_ids": [],
        "cdk_code": ""
    }
    body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
    dy = calc_token("/pe-purchase-item", body_str, token)
    headers = {'user-id': eid, 'user-token': dy}
    resp = _request_json(url, body_str, headers, requests.Session())
    ent = resp.get('entity', {})
    order_id = ent.get('entity_id')
    if not order_id:
        raise ValueError("获取订单ID失败")
    return order_id

def poll_purchase_result(eid: str, token: str, order_id: str, max_retries: int = 3) -> bool:
    for _ in range(max_retries):
        url = WEB_SERVER_URL + "/buy-item-result"
        body = {"orderid": order_id, "buy_type": 0}
        body_str = json.dumps(body, ensure_ascii=False, separators=(',', ':'))
        dy = calc_token("/buy-item-result", body_str, token)
        headers = {'user-id': eid, 'user-token': dy}
        resp = _request_json(url, body_str, headers, requests.Session())
        code = resp.get('code')
        if code == 0:
            return True
        elif code == 40:
            time.sleep(1)
            continue
        else:
            raise ValueError(f"购买结果查询返回错误码: {code}, 消息: {resp.get('message')}")
    raise ValueError("购买超时，请稍后查询")
