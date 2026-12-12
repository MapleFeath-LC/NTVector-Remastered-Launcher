#!/usr/bin/env python3
# -*- coding: utf-8 -*-

import sys
import json
import base64
import hashlib
import os
import random
import secrets
import uuid
import subprocess
import datetime
import time
from collections import OrderedDict
from typing import Dict, Any, Optional, Tuple

import requests
from Crypto.Cipher import AES

from PySide6.QtWidgets import (
    QApplication, QMainWindow, QWidget, QVBoxLayout, QHBoxLayout,
    QLabel, QLineEdit, QPushButton, QTableWidget, QTableWidgetItem,
    QHeaderView, QMessageBox, QInputDialog, QComboBox, QPlainTextEdit,
    QDialog, QFormLayout, QSpinBox, QDialogButtonBox, QCheckBox, QAbstractItemView
)
from PySide6.QtCore import Qt, QThread, Signal, QCoreApplication, QTimer
from PySide6.QtGui import QFont

# ==================== 路径与本地联机现场文件 ====================
# 启动器依赖的 json / 皮肤 / Program.exe 都在自己所在目录（即部署目录）。
# 不能用 APP_DIR：从快捷方式、别的目录的终端或计划任务启动时，cwd 可能
# 不是启动器目录，会读不到 sauth.json、也拉不起 Program.exe。
if getattr(sys, 'frozen', False):
    APP_DIR = os.path.dirname(os.path.abspath(sys.executable))
else:
    APP_DIR = os.path.dirname(os.path.abspath(__file__))

PROGRAM_EXE = os.path.join(APP_DIR, 'Program.exe')


def _app_path(name: str) -> str:
    return os.path.join(APP_DIR, name)


def _host_file(name: str) -> str:
    return _app_path(name)


def _write_text_atomic(path: str, text: str):
    """纯文本现场文件（stop / quit / status）同样先写 .tmp 再替换。"""
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        f.write(text)
    os.replace(tmp, path)


def _write_json_atomic(path: str, payload: dict):
    """先写同目录 .tmp 再 os.replace：C++ 侧每 50ms 轮询这些现场文件，
    直接覆盖目标文件可能让它读到半截 JSON。"""
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=True, separators=(',', ':'))
    os.replace(tmp, path)


def read_player_targets() -> dict:
    """读取每玩家转服配置 {nid: {'host':..., 'port':...}}。"""
    try:
        with open(_host_file('tan_host_players.json'), 'r', encoding='utf-8') as f:
            return dict(json.load(f).get('players') or {})
    except Exception:
        return {}


def write_player_targets(players: dict):
    try:
        _write_json_atomic(_host_file('tan_host_players.json'), {'players': players})
    except OSError:
        pass


def read_online_guests():
    """读取房主写的在线玩家 [(nid, player_id)]。"""
    try:
        with open(_host_file('tan_host.guests'), 'r', encoding='utf-8') as f:
            return [(str(p.get('nid') or ''), int(p.get('player') or 0))
                    for p in (json.load(f).get('players') or []) if p.get('nid')]
    except Exception:
        return []


def read_online_guest_rows():
    """读取在线玩家的完整记录（含桥接模式的目标服务器状态）。"""
    try:
        with open(_host_file('tan_host.guests'), 'r', encoding='utf-8') as f:
            return [dict(p) for p in (json.load(f).get('players') or []) if p.get('nid')]
    except Exception:
        return []


# 桥接模式下客人到目标服务器的会话状态（C++ 写进 tan_host.guests）。
_TARGET_STATE_TEXT = {
    'ready': '已就绪',
    'login': '登录中',
    'detached': '已断开（房间内）',
    'lost': '已断开',
    'none': '未连接',
}


def write_host_control(name: str, payload: dict):
    """原子写入一条房主控制指令（启动器 -> Program.exe 的 tan_host.* 文件）。

    先写 .tmp 再 os.replace：房主进程每 50ms 轮询一次，直接写目标文件可能让它
    读到半截 JSON。
    """
    path = _host_file(name)
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f:
        json.dump(payload, f, ensure_ascii=True, separators=(',', ':'))
    os.replace(tmp, path)

# ---------- 新增：禁用 SSL 警告 ----------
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
# 本地联机（Tan Lobby）：查房与传输服列表（原来在 C++ TanLobby.cpp 里）
TAN_TRANSFER_URL = "https://g79mcltransfer.minecraft.cn"
TAN_UPDATE_URL = "https://g79.update.netease.com"
AES_BLOCK_SIZE = 16

GAME_VERSION = "1.21.130"
PROTOCOL = "898"

# ==================== 工具函数 ====================
def gen_uuid() -> str:
    try:
        with open(_app_path('message.json'), 'r', encoding='utf-8') as f:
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
    tmpl_path = _app_path('auth_template.json')
    sauth_path = _app_path('sauth.json')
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


def do_loginOut(user: str, token: str, session: requests.Session) -> str:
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

def launch_game(tmpl: Dict, user_name: str, eid: str, token: str, server_id: str,
                host: str, port: int, server_type: str = "RentalGame") -> subprocess.Popen:
    md5 = md5_16(token)
    spawn_token = hex_to_b64(md5)
    cmd = [
        PROGRAM_EXE,
        "--EngineVersion", tmpl["engine_version"],
        "--PatchVersion", tmpl["patch_version"],
        "--NeteaseServerID", f"{server_id}:{server_type}",
        "--AuthServerUrl", AUTH_SERVER_URL,
        "--skin_image_path", _app_path("steve.png"),
        "--skin_model_path", _app_path("model.json"),
        "--ServerIP", host,
        "--ServerPort", str(port),
        "--protocol", PROTOCOL,
        "--NeteaseVersion", GAME_VERSION,
        "--DisplayName", user_name,
        "--DisplayNameB64", base64.b64encode(user_name.encode()).decode(),
        "--UserID", eid,
        "--MD5Token", spawn_token,
        "--g79"
    ]
    return subprocess.Popen(cmd, cwd=APP_DIR,
                            creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)

def _tan_status(stage: str, detail: str) -> None:
    """把本地联机「当前阶段」写到工作目录的 tan_lobby.status。

    C++ Program 启动后会覆盖这个文件；这里写的是启动器侧（查房/选服）的失败现场。
    """
    try:
        _write_text_atomic(_app_path('tan_lobby.status'),
                           f'stage={stage}\ndetail={detail}\n')
    except OSError:
        pass


def query_tan_rooms(eid: str, keyword: str, session: requests.Session) -> list:
    """POST /room-with-name，返回本地联机房间列表。

    「本地联机」模式的搜索和启动前的查房都走这里，保证表里展示的
    rid / hid / need_password / srv 与真正启动时使用的是同一份数据。
    """
    _tan_status('query-room', str(keyword))
    body = json.dumps(
        {"name": str(keyword), "uid": int(eid)},
        ensure_ascii=False, separators=(',', ':'))
    headers = {
        'user-id': str(eid),
        'User-Agent': 'libhttpclient/1.0.0.0',
        'Content-Type': 'application/json',
    }
    resp = _request_json(TAN_TRANSFER_URL + "/room-with-name", body, headers, session)
    # code != 0 = 服务器明确报错（含限速）；code == 0 + 空列表 = 真的没搜到。
    return _list_from(resp, "查询本地联机房间", 'list', 'rooms', 'entities')


def fetch_tan_room_info(eid: str, token: str, room_id: str, session: requests.Session) -> Dict:
    """查询本地联机房间信息（等价于 C++ 里原来的 /room-with-name 请求）。"""
    rooms = query_tan_rooms(eid, room_id, session)
    if not rooms:
        raise ApiError(f'房间不存在或不可见：{room_id}')

    target = None
    for item in rooms:
        if str(item.get('room_unique_id')) == str(room_id) or str(item.get('rid')) == str(room_id):
            target = item
            break
    if target is None:
        target = rooms[0]

    # RoomID：与参考实现一致，优先用用户输入（uint32）；输入不是数字时退回 rid。
    room_id32 = 0
    try:
        v = int(str(room_id))
        if 0 < v <= 0xFFFFFFFF:
            room_id32 = v
    except Exception:
        pass
    if room_id32 == 0:
        for key in ('rid', 'room_unique_id'):
            try:
                v = int(target.get(key) or 0)
            except Exception:
                v = 0
            if 0 < v <= 0xFFFFFFFF:
                room_id32 = v
                break
    if room_id32 == 0:
        raise ValueError(f"房间 ID 无法转成 uint32: {room_id}")

    room_owner_id = int(target.get('hid') or target.get('owner_id') or 0)
    if room_owner_id <= 0:
        raise ValueError("房间信息缺少房主 ID（hid/owner_id）")

    players = target.get('cnt')
    if players is None:
        players = target.get('cur_num')
    if players is None:
        players = target.get('player_count')
    try:
        players = int(players or 0)
    except Exception:
        players = 0

    need_password = bool(target.get('need_password')) or str(target.get('password', '0')) == '1'

    # 完整打印房间条目，便于对不上时直接看出字段名/房主/人数/节点批次。
    print("[tan] room target:", json.dumps(target, ensure_ascii=False, separators=(',', ':')))

    return {
        'room_owner_id': room_owner_id,
        'room_id': room_id32,
        'srv': int(target.get('srv') or 0),
        'players': players,
        'need_password': need_password,
        'room_name': target.get('name') or '',
    }


def _parse_room_tips_version(tips) -> str:
    """从 RoomTips 二进制串里取出 GameVersion。

    官方结构：u16(LevelID 长度)+LevelID+u8(GameType)+u16("test" 长度)+"test"
              +i16(Vioce)+u8(ProtocolID)+u16(GameVersion 长度)+GameVersion
    """
    if isinstance(tips, str):
        raw = tips.encode('utf-8', 'ignore')
    elif isinstance(tips, (bytes, bytearray)):
        raw = bytes(tips)
    else:
        return ''
    if len(raw) < 2:
        return ''
    try:
        p = 2 + int.from_bytes(raw[0:2], 'big')
        if p >= len(raw):
            return ''
        p += 1                                   # GameType
        if p + 2 > len(raw):
            return ''
        p += 2 + int.from_bytes(raw[p:p + 2], 'big')   # ConstantTestString
        p += 2                                   # Vioce
        p += 1                                   # ProtocolID
        if p + 2 > len(raw):
            return ''
        n = int.from_bytes(raw[p:p + 2], 'big')
        p += 2
        if p + n > len(raw) or n <= 0:
            return ''
        return raw[p:p + n].decode('utf-8', 'ignore')
    except Exception:
        return ''


def tan_room_version(ent: Dict) -> str:
    """房间的真实游戏版本：优先 RoomTips 的 GameVersion，其次条目字段。

    列表里展示真实版本，用户才能看出「与房主游戏版本不同」是哪个版本差。
    注意本地联机条目的顶层 version 是房间信息版本（如 48），不是游戏版本。
    """
    tips = ent.get('tips') or ent.get('room_tips')
    ver = _parse_room_tips_version(tips)
    if ver:
        return ver
    if isinstance(tips, str):
        try:
            tips = json.loads(tips)
        except Exception:
            tips = None
    if isinstance(tips, dict):
        for key in ('GameVersion', 'game_version'):
            v = tips.get(key)
            if v:
                return str(v)
    for key in ('game_version', 'GameVersion', 'mc_version', 'version'):
        v = ent.get(key)
        if v and '.' in str(v):
            return str(v)
    return GAME_VERSION + '.0'


def _tan_server_group(entry: Dict) -> str:
    """传输服节点所属批次：优先 ServerType，缺失时按首个 RakNet 端口推断。

    线上列表里 dockerA 的端口是 10000-10007，dockerB 是 10008-10015，
    两批是独立的服务进程，房主只会响应自己那一批节点上的 NewGuest。
    """
    server_type = str(entry.get('ServerType') or '').strip()
    if server_type:
        return server_type
    ports = entry.get('ports') or []
    try:
        first = int(ports[0])
    except Exception:
        return ''
    return 'low' if first < 10008 else 'high'


TAN_ATLAS_URL = "https://impression.update.netease.com/lighten/atlas_g79_hangzhou-{tag}.txt"
TAN_WHOAMI_URL = "https://whoami.nie.netease.com/v6"

# 进房策略由启动器下发，C++ 只按参数执行、不做业务判定。
TAN_POLICY = {
    'ready_wait_ms': 5000,          # 等 TanNotifyServerReady 的时长
    'overall_timeout_ms': 180000,   # 整个进房流程总预算
}

_TAN_OUTCOME_TEXT = {
    'wrong_password': '房间密码错误，请重新输入密码',
    'room_full': '房间人数已满，请等待空位或换一个房间',
    'kicked': '房主拒绝了本次进入',
    'not_found': '房间节点未登记该房间：房间可能已关闭或房主已离开',
    'no_ready': '已进入房间，但房主客户端没有下发就绪：请确认房主仍在房间内且已进入世界',
    'network': '无法连接传输服（网络异常或节点不可达）',
    'bad_params': '本地联机参数无效',
}

# 建房（Tan Host）结果文案。C++ 只回传 outcome，面向用户的话术在启动器。
_TAN_HOST_OUTCOME_TEXT = {
    'bad_params': '建房参数无效',
    'need_vip': '当前账号不是 VIP，无法自定义房间名：请把房间名留空后重试',
    'create_failed': '创建房间失败：节点不可达或账号状态异常',
    'signaling': '信令连接失败：请检查网络后重试',
    'network': 'Tan 连接已断开：房间已关闭',
    'kicked': '建房会话被踢出（账号可能在别处登录）',
    'stopped': '房间已关闭',
}


def _tan_isp_tag(session: requests.Session) -> str:
    """按 whoami 的运营商名称选择 atlas 文件后缀（联通 cucc / 电信 ctcc / 移动 cmcc）。"""
    try:
        resp = session.get(TAN_WHOAMI_URL, timeout=8, verify=False)
        payload = json.loads(base64.b64decode(resp.json()['payload']).decode('utf-8'))
        name = str((payload.get('isp') or {}).get('names', {}).get('zh_CN') or '')
    except Exception:
        name = ''
    return {'联通': 'cucc', '电信': 'ctcc', '移动': 'cmcc'}.get(name, 'cucc')


def fetch_tan_speed_hosts(session: requests.Session) -> Dict[str, str]:
    """拉取运营商加速地址映射 origin_ip -> speed_ip。

    官方客户端（jingfu 抓包）并不直连 transferserver 列表里的 origin IP：
    它先用 atlas_g79_hangzhou-cucc.txt 把节点 IP 换成同城加速地址，RakNet 连
    加速地址、信令 WS 仍连 origin（抓包里 WS 就是 42.186.32.129:8900）。
    只连 origin 时 EnterRoom 虽然返回成功，但房主会话挂在加速节点上，
    永远等不到 TanNotifyServerReady —— 这正是我们卡住的原因。
    """
    tag = _tan_isp_tag(session)
    tags = [tag] + [t for t in ('cucc', 'ctcc', 'cmcc') if t != tag]
    for t in tags:
        try:
            resp = session.get(TAN_ATLAS_URL.format(tag=t), timeout=12, verify=False)
            resp.raise_for_status()
            lines = resp.text.splitlines()
        except Exception:
            continue
        mapping = {}
        for line in lines:
            parts = line.split()
            if len(parts) < 3:
                continue
            origin = parts[0].split(':')[0].strip()
            speed = parts[2].split(':')[0].strip()
            if origin and speed and origin != speed:
                mapping[origin] = speed
        if mapping:
            print(f"[tan] atlas tag={t} mapped={len(mapping)}")
            return mapping
    print("[tan] atlas 不可用，RakNet 直接用 origin IP")
    return {}


def fetch_tan_transfer_servers(srv: int, session: requests.Session) -> Tuple[list, str]:
    """只取房间 srv 节点的第一个 RakNet 端口（不做多节点/多端口重试）。

    RakNet 连运营商加速地址（atlas），信令仍连列表里的 origin IP + SignalWebPort。
    密码错误 / 人数已满 / 房间未登记等判定都由服务端 enter 响应给出。
    """
    _tan_status('transfer-server', f'srv={srv}')
    resp_entries = _get_json(TAN_UPDATE_URL + "/transferserver_obt_new.list", session)
    entries = resp_entries.get('list') if isinstance(resp_entries, dict) else resp_entries
    if not isinstance(entries, list) or not entries:
        raise ApiError("Tan 传输服列表为空（节点暂不可用或请求被限速）", retryable=True)

    primary = None
    for entry in entries:
        try:
            if int(entry.get('id') or 0) == srv:
                primary = entry
                break
        except Exception:
            continue
    if primary is None:
        primary = entries[0]

    ip = str(primary.get('ip') or '')
    ports = primary.get('ports') or []
    try:
        raknet_port = int(ports[0])
        signal_port = int(primary.get('SignalWebPort') or 0)
        node_id = int(primary.get('id') or 0)
    except Exception:
        raise ValueError(f"Tan 传输服字段无效（srv={srv}）")
    if not ip or not (0 < raknet_port <= 65535 and 0 < signal_port <= 65535):
        raise ValueError(f"找不到可用的 Tan 传输服（srv={srv}）")

    group = _tan_server_group(primary)
    raknet_ip = fetch_tan_speed_hosts(session).get(ip, ip)
    candidate = {
        'ip': ip,
        'raknet_ip': raknet_ip,
        'raknet_port': raknet_port,
        'signal_port': signal_port,
        'id': node_id,
        'group': group,
    }
    print(f"[tan] srv={srv} node={node_id} group={group or '?'} "
          f"raknet={raknet_ip}:{raknet_port} origin={ip} signal={signal_port}")
    return [candidate], group


def build_tan_join_info(eid: str, token: str, player_name: str,
                        room_id: str, room_pass: str,
                        session: requests.Session) -> Dict:
    """启动器侧完成查房/选服/密钥派生，生成给 C++ 的 --TanJoinInfo JSON。

    与 FunAuth TanLobbyLogin 完全一致：
      md5_token = MD5(原始 token)            -> 16 字节 RakNet AES key
      raknet_rand = 16 字节随机数
      aes_rand = AES-ECB(md5_token, raknet_rand)
      enc_key = md5_token + raknet_rand      -> 32 字节 ChaCha8 key
      dec_key = raknet_rand + md5_token      -> 32 字节 ChaCha8 key
    """
    room = fetch_tan_room_info(eid, token, room_id, session)
    if room['need_password'] and not str(room_pass or '').strip():
        raise ValueError("该房间需要密码，请先输入房间密码再启动")
    candidates, server_group = fetch_tan_transfer_servers(room['srv'], session)

    try:
        uid = int(eid)
    except Exception:
        raise ValueError(f"UserID 不是数字: {eid}")

    self_owner = (uid == room['room_owner_id'])
    print(f"[tan] eid={uid} owner={room['room_owner_id']} self_owner={int(self_owner)} "
          f"need_password={int(room['need_password'])} cnt={room['players']}")
    if self_owner:
        print("[tan] 注意：机器人账号与房主 hid 相同；登录机器人会顶掉房主客户端，"
              "房间随之注销，进房会得到 TanEnterRoom ErrorCode=1（未登记该房间）")

    md5_token = hashlib.md5(token.encode('utf-8')).digest()
    raknet_rand = os.urandom(16)
    aes_rand = AES.new(md5_token, AES.MODE_ECB).encrypt(raknet_rand)
    enc_key = md5_token + raknet_rand
    dec_key = raknet_rand + md5_token
    # NetherNetID 与原生客户端 TanLobbyGameCtx::GetRandomData 一致：int64 正区间。
    # 超过 int64 上限的值在房主/信令侧会被当成负数或非法值。
    client_nid = str(secrets.randbelow(9223372036854775806) or 1)

    _tan_status('join-info-ready',
                f"room={room['room_id']} owner={room['room_owner_id']} "
                f"self_owner={int(self_owner)} srv={room['srv']} type={server_group} "
                f"servers={len(candidates)}")
    return {
        'servers': candidates,
        'room_owner_id': room['room_owner_id'],
        'room_id': room['room_id'],
        'srv': room['srv'],
        'server_type': server_group,
        'players': room['players'],
        'need_password': room['need_password'],
        'self_owner': self_owner,
        'user_unique_id': uid,
        'policy': dict(TAN_POLICY),
        'player_name': str(player_name or room['room_name'] or ''),
        'room_pass': str(room_pass or ''),
        'client_nethernet_id': client_nid,
        'raknet_rand': base64.b64encode(raknet_rand).decode(),
        'aes_rand': base64.b64encode(aes_rand).decode(),
        'enc_key': base64.b64encode(enc_key).decode(),
        'dec_key': base64.b64encode(dec_key).decode(),
    }


def tan_signaling_pair(token: str) -> Tuple[str, str]:
    """按官方 Tan Lobby 流程算信令 seed/ticket（标准 Base64）。

    seed = 16 字节随机数；ticket = AES-ECB(PKCS7(seed), key=原始 token)。
    PKCS#7 会把 16 字节的 seed 补成 32 字节，所以 ticket 是 32 字节 ——
    必须与 FunAuth 返回的 signaling_ticket 同长，少截断会让信令校验失败。
    C++ 侧只负责收这两个值，不再保存原始 token。
    """
    seed = os.urandom(16)
    key = token.encode('utf-8')
    if len(key) not in (16, 24, 32):
        raise ValueError('账号 token 长度不是 AES 的 16/24/32 字节，无法计算 Tan 信令 ticket')
    padded = seed + bytes([16]) * 16   # PKCS#7 对整块明文再补一整块
    ticket = AES.new(key, AES.MODE_ECB).encrypt(padded)
    return base64.b64encode(seed).decode(), base64.b64encode(ticket).decode()


def fetch_tan_host_transfer_server(session: requests.Session) -> Dict:
    """建房用：从传输服列表里挑第一个可用节点（建房不依赖已存在的房间 srv）。

    与进房一样，RakNet 连运营商加速地址（atlas），信令连列表里的 origin + SignalWebPort。
    """
    _tan_status('transfer-server', 'host')
    resp_entries = _get_json(TAN_UPDATE_URL + "/transferserver_obt_new.list", session)
    entries = resp_entries.get('list') if isinstance(resp_entries, dict) else resp_entries
    if not isinstance(entries, list) or not entries:
        raise ApiError("Tan 传输服列表为空（节点暂不可用或请求被限速）", retryable=True)

    speed_hosts = fetch_tan_speed_hosts(session)
    for entry in entries:
        ip = str(entry.get('ip') or '')
        ports = entry.get('ports') or []
        try:
            signal_port = int(entry.get('SignalWebPort') or 0)
            raknet_port = int(ports[0]) if ports else 0
            node_id = int(entry.get('id') or 0)
        except Exception:
            continue
        if not ip or not (0 < raknet_port <= 65535 and 0 < signal_port <= 65535):
            continue
        raknet_ip = speed_hosts.get(ip, ip)
        group = _tan_server_group(entry)
        candidate = {
            'ip': ip,
            'raknet_ip': raknet_ip,
            'raknet_port': raknet_port,
            'signal_port': signal_port,
            'id': node_id,
            'group': group,
        }
        print(f"[tan-host] node={node_id} group={group or '?'} "
              f"raknet={raknet_ip}:{raknet_port} origin={ip} signal={signal_port}")
        return candidate
    raise ValueError("没有可用的 Tan 传输服节点")


def build_tan_host_info(eid: str, token: str, player_name: str,
                        room_name: str, room_password: str, capacity: int,
                        game_version: str,
                        session: requests.Session,
                        bridge_host: str = '', bridge_port: int = 0,
                        forward_delay_seconds: int = 3,
                        forward_mode: str = 'auto') -> Dict:
    """启动器侧算好建房参数（--TanHostInfo），C++ 只做 RakNet 建房与信令监听。

    密钥派生与进房完全一致：
      md5_token = MD5(原始 token) -> 16 字节 RakNet AES key
      raknet_rand = 16 字节随机数；aes_rand = AES-ECB(md5_token, raknet_rand)
      enc_key = md5_token + raknet_rand；dec_key = raknet_rand + md5_token
    信令 ticket 走 tan_signaling_pair（AES-ECB + PKCS#7，32 字节）。
    """
    try:
        uid = int(eid)
    except Exception:
        raise ValueError(f"UserID 不是数字: {eid}")

    # 转服目标不在此处填写：由「转服」面板随时配置（tan_host_target.json）。

    try:
        capacity = int(capacity)
    except Exception:
        raise ValueError("人数上限不是数字")
    if not (2 <= capacity <= 255):
        raise ValueError("人数上限需在 2..255（房主自己也占一个位置）")

    # 桥接模式（可选）：非空 = C++ 把所有客人数据包原样转发到该 Bedrock 服务器
    #（局域网 Geyser/BDS）。留空 = 普通模式（房间最小会话 + Transfer 转服）。
    bridge_host = str(bridge_host or '').strip()
    if bridge_host:
        try:
            bridge_port = int(bridge_port)
        except Exception:
            raise ValueError("桥接端口不是数字")
        if not (1 <= bridge_port <= 65535):
            raise ValueError("桥接端口需在 1..65535")

    # 官方客户端（1.21.130）建房抓包里的 RoomTips 是:
    #   StringUTF(LevelID) + u8(GameType) + StringUTF("test") + i16(0)
    #   + u8(ProtocolID=43) + StringUTF("1.21.130.0")
    # 所以版本默认用四段；用户若明确填三段则原样保留（逐字比较）。
    game_version = str(game_version or '').strip()
    if not game_version:
        game_version = GAME_VERSION + '.0'
    parts = game_version.split('.')
    if not (len(parts) in (3, 4) and all(p.isdigit() for p in parts)):
        raise ValueError("房主版本格式应为 1.21.130.0（或 1.21.130）")

    # ProtocolID 随版本走：1.21.120 -> 42，1.21.130 -> 43（官方抓包实测）。
    if game_version.startswith('1.21.120'):
        protocol_id = 42
    else:
        protocol_id = 43

    candidate = fetch_tan_host_transfer_server(session)

    md5_token = hashlib.md5(token.encode('utf-8')).digest()
    raknet_rand = os.urandom(16)
    aes_rand = AES.new(md5_token, AES.MODE_ECB).encrypt(raknet_rand)
    enc_key = md5_token + raknet_rand
    dec_key = raknet_rand + md5_token
    seed_b64, ticket_b64 = tan_signaling_pair(token)
    # 与原生客户端 GetRandomData 一致：int64 正区间。
    host_nid = str(secrets.randbelow(9223372036854775806) or 1)

    _tan_status('host-info-ready',
                f"room_name={room_name} "
                f"signaling={candidate['ip']}:{candidate['signal_port']}")
    return {
        'user_unique_id': uid,
        'player_name': str(player_name or ''),
        'raknet_ip': candidate['raknet_ip'],
        'raknet_port': candidate['raknet_port'],
        'signaling_ip': candidate['ip'],
        'signaling_port': candidate['signal_port'],
        'raknet_rand': base64.b64encode(raknet_rand).decode(),
        'aes_rand': base64.b64encode(aes_rand).decode(),
        'enc_key': base64.b64encode(enc_key).decode(),
        'dec_key': base64.b64encode(dec_key).decode(),
        'signaling_seed_b64': seed_b64,
        'signaling_ticket_b64': ticket_b64,
        'room_name': str(room_name or '').strip(),
        'room_password': str(room_password or ''),
        'capacity': capacity,
        'host_nethernet_id': host_nid,
        'game_version': game_version,
        'protocol_id': protocol_id,
        'game_type': 1,
        # RoomTips.LevelID：官方是 12 字符 base64 的世界/游戏 ID；房主工具没有真实世界，
        # 继续用 Tan 本地联机约定的 "World"（此前已验证能建房成功）。
        'level_id': 'World',
        'pvp': True,
        'player_auth': 1,
        # C++ 侧：bridge_host 非空即进入桥接模式；为空保持普通会话 + Transfer。
        'bridge_host': bridge_host,
        'bridge_port': int(bridge_port) if bridge_host else 0,
        # 桥接模式进入节奏：auto = StartGame 后等待 N 秒自动转发；manual = 等启动器开始转发。
        'fake_world_seconds': max(0, min(int(forward_delay_seconds or 0), 30)),
        'forward_delay_seconds': max(0, min(int(forward_delay_seconds or 0), 30)),
        'forward_mode': 'manual' if str(forward_mode) == 'manual' else 'auto',
    }


# ---------------- 启动器本地配置（实时保存） ----------------
LAUNCHER_CFG_PATH = os.path.join(APP_DIR, 'launcher_cfg.json')


def load_launcher_cfg() -> Dict:
    try:
        with open(LAUNCHER_CFG_PATH, 'r', encoding='utf-8') as f:
            cfg = json.load(f)
        return cfg if isinstance(cfg, dict) else {}
    except Exception:
        return {}


def save_launcher_cfg(patch: Dict):
    """合并写入；每次控件变化都会调用，文件很小，直接覆盖写。"""
    cfg = load_launcher_cfg()
    cfg.update(patch)
    tmp = LAUNCHER_CFG_PATH + '.tmp'
    try:
        with open(tmp, 'w', encoding='utf-8') as f:
            json.dump(cfg, f, ensure_ascii=False, indent=2)
        os.replace(tmp, LAUNCHER_CFG_PATH)
    except OSError:
        pass


def launch_tan_host(host_info: Dict) -> subprocess.Popen:
    """启动 Program.exe 的房主模式（--tan_host）：建房 + NetherNet 监听。

    host_info 里的 bridge_host 非空 = 桥接模式：C++ 把每个客人的数据包原样
    转发到该局域网 Bedrock 服务器，启动器不再参与转服；为空 = 普通模式，
    转服仍由启动器的「转服」面板手动触发。
    """
    info_path = _app_path('tan_host_info.json')
    _write_json_atomic(info_path, host_info)
    for name in ('tan_host.result', 'tan_host.status', 'tan_host.stop', 'tan_host.transfer',
                 'tan_host.guests', 'tan_host.auto_transfer', 'tan_host.kick',
                 # 玩家连接控制（上次残留的指令不能在新房间里执行）。
                 'tan_host.disconnect', 'tan_host.disconnect_all',
                 'tan_host.send', 'tan_host.text', 'tan_host.broadcast',
                 'tan_host.fake_world', 'tan_host.forward_delay',
                 'tan_host.forward_mode', 'tan_host.start_forward',
                 # 玩家与目标服务器的连接控制。
                 'tan_host.target_disconnect', 'tan_host.target_reconnect',
                 'tan_host.target_send',
                 # 桥接目标以本次 tan_host_info.json 为准，清掉手工遗留的桥接配置文件，
                 # 避免「关闭桥接模式后又被动走桥接」。
                 'tan_host_bridge.json'):
        try:
            os.remove(os.path.join(APP_DIR, name))
        except Exception:
            pass
    cmd = [
        PROGRAM_EXE,
        "--tan_host",
        "--TanHostInfoFile", info_path,
        "--no-ui",
        "--logger",
    ]
    return subprocess.Popen(cmd, cwd=APP_DIR,
                            creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)


# 本地联机转服插件是内置 C++ 插件：写在 application/Plugins/*.cpp，随 Program 编译。

def launch_tan_game(tmpl: Dict, user_name: str, eid: str, token: str,
                    join_info: Dict,
                    seed_b64: str, ticket_b64: str) -> subprocess.Popen:
    """启动 Program.exe 的本地联机模式（Tan Lobby -> NetherNet）。

    查房/选服/RakNet 密钥派生已在 build_tan_join_info 完成，
    这里只把结果 JSON 通过 --TanJoinInfo 交给 C++ 做 RakNet 登录/进房。
    """
    # 候选展开后 JSON 远超 Windows 命令行 32KB 限制（会报「文件名或扩展名太长」），
    # 写到工作目录的固定文件名，用 --TanJoinInfoFile 传给 Program.exe。
    info_path = _app_path('tan_join_info.json')
    _write_json_atomic(info_path, join_info)
    # 清理上一次的结构化结果，避免进程异常退出时读到旧结果。
    try:
        os.remove(os.path.join(APP_DIR, 'tan_lobby.result'))
    except Exception:
        pass
    cmd = [
        PROGRAM_EXE,
        "--tan_lobby",
        "--TanJoinInfoFile", info_path,
        "--SignalingSeedB64", seed_b64,
        "--SignalingTicketB64", ticket_b64,
        "--EngineVersion", tmpl["engine_version"],
        "--PatchVersion", tmpl["patch_version"],
        "--NeteaseServerID", f"{join_info['room_id']}:TanLobby",
        "--skin_image_path", _app_path("steve.png"),
        "--skin_model_path", _app_path("model.json"),
        "--protocol", PROTOCOL,
        "--NeteaseVersion", GAME_VERSION,
        "--DisplayName", user_name,
        "--DisplayNameB64", base64.b64encode(user_name.encode()).decode(),
        "--UserID", eid,
        "--MD5Token", hex_to_b64(md5_16(token)),
        "--g79",
        "--logger"
    ]
    return subprocess.Popen(cmd, cwd=APP_DIR,
                            creationflags=subprocess.CREATE_NEW_CONSOLE, close_fds=True)

# ==================== 购买相关 API ====================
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

# ==================== 工作线程 ====================
class LoginWorker(QThread):
    finished = Signal(dict)
    error = Signal(str)
    def run(self):
        try:
            tmpl, sauth = load_auth()
            eid, token = do_login(tmpl, sauth)
            name = fetch_user(eid, token, requests.Session())
            self.finished.emit({'template': tmpl, 'entity_id': eid, 'token': token, 'user_name': name})
        except Exception as e:
            self.error.emit(str(e))

class LoginOutWorker(QThread):
    finished = Signal(bool)
    error = Signal(str)
    def __init__(self, user, token):
        super().__init__()
        self.user, self.token = user, token
    def run(self):
        try:
            back = do_loginOut(self.user, self.token, requests.Session())
            self.finished.emit(bool(back))
        except Exception as e:
            self.error.emit(str(e))

class SearchWorker(QThread):
    finished = Signal(list)
    error = Signal(str)
    def __init__(self, eid, token, keyword, mode):
        super().__init__()
        self.eid, self.token, self.keyword, self.mode = eid, token, keyword, mode
    def run(self):
        try:
            sess = requests.Session()

            def _query():
                if self.mode == "rental":
                    return search_rental(self.eid, self.token, self.keyword, sess)
                return search_lobby(self.eid, self.token, self.keyword, sess)

            # 限速/5xx/超时会先按 Retry-After 或 2s 退避重试一次；
            # 仍失败才把「被限速」原样报给界面，不再显示成「未找到」。
            res = _with_retry(_query, retries=1)
            self.finished.emit(res)
        except Exception as e:
            self.error.emit(str(e))

class LaunchWorker(QThread):
    finished = Signal(str, int, str)  # host, port, server_type
    error = Signal(str)

    def __init__(self, eid, token, server_id, pwd, mode, tmpl, user_name, res_id=""):
        super().__init__()
        self.eid = eid
        self.token = token
        self.server_id = server_id
        self.pwd = pwd
        self.mode = mode
        self.tmpl = tmpl
        self.user_name = user_name
        self.res_id = res_id

    def run(self):
        try:
            sess = requests.Session()
            if self.mode == "rental":
                host, port = enter_rental(self.eid, self.token, self.server_id, self.pwd, sess)
                srv_type = "RentalGame"
            else:  # lobby
                try:
                    enter_lobby_room(self.eid, self.token, self.server_id, self.pwd, sess)
                except Exception as e:
                    err_msg = str(e)
                    if "物品还未获得" in err_msg or "not obtained" in err_msg:
                        self.error.emit(f"NEED_PURCHASE|{self.res_id}")
                        return
                    else:
                        raise
                host, port = get_lobby_game(self.eid, self.token, sess)
                try:
                    leave_lobby_room(self.eid, self.token, self.server_id, sess)
                except Exception as e:
                    raise
                srv_type = "LobbyGame"
            self.finished.emit(host, port, srv_type)
        except Exception as e:
            self.error.emit(str(e))

class PriceCheckWorker(QThread):
    price_ready = Signal(str, int, int)  # res_id, points, diamond
    error = Signal(str)

    def __init__(self, eid, token, res_id):
        super().__init__()
        self.eid = eid
        self.token = token
        self.res_id = res_id

    def run(self):
        try:
            detail = get_item_detail(self.eid, self.token, self.res_id)
            points = detail.get('points', 0)
            diamond = detail.get('diamond', 0)
            self.price_ready.emit(self.res_id, points, diamond)
        except Exception as e:
            self.error.emit(str(e))

class PurchaseWorker(QThread):
    finished = Signal(bool, str)  # success, message
    error = Signal(str)

    def __init__(self, eid, token, res_id):
        super().__init__()
        self.eid = eid
        self.token = token
        self.res_id = res_id

    def run(self):
        try:
            order_id = purchase_item(self.eid, self.token, self.res_id)
            success = poll_purchase_result(self.eid, self.token, order_id)
            if success:
                self.finished.emit(True, "购买成功")
            else:
                self.finished.emit(False, "购买失败")
        except Exception as e:
            self.error.emit(str(e))

# ==================== 本地联机工作线程 ====================
class TanJoinWorker(QThread):
    """查房/选传输服/派生 RakNet 密钥（HTTP 与 AES 都在启动器侧完成）。

    放到线程里执行，避免查房请求阻塞 UI；完成后由主线程启动 Program.exe。
    """
    finished = Signal(dict, str, str)   # join_info, seed_b64, ticket_b64
    error = Signal(str)

    def __init__(self, eid, token, user_name, room_id, room_pass):
        super().__init__()
        self.eid = eid
        self.token = token
        self.user_name = user_name
        self.room_id = room_id
        self.room_pass = room_pass

    def run(self):
        try:
            session = requests.Session()
            session.verify = False
            join_info = _with_retry(
                lambda: build_tan_join_info(
                    self.eid, self.token, self.user_name,
                    self.room_id, self.room_pass, session), retries=1)
            seed_b64, ticket_b64 = tan_signaling_pair(self.token)
            self.finished.emit(join_info, seed_b64, ticket_b64)
        except Exception as e:
            self.error.emit(str(e))


class TanSearchWorker(QThread):
    """「本地联机」模式的搜索：直接查 /room-with-name，拿到 rid/hid/need_password。"""
    finished = Signal(list)
    error = Signal(str)

    def __init__(self, eid, token, keyword):
        super().__init__()
        self.eid = eid
        self.token = token
        self.keyword = keyword

    def run(self):
        try:
            session = requests.Session()
            session.verify = False
            self.finished.emit(_with_retry(
                lambda: query_tan_rooms(self.eid, self.keyword, session), retries=1))
        except Exception as e:
            self.error.emit(str(e))


class TanHostWorker(QThread):
    """建房：选传输服 + 派生 RakNet/信令密钥，产出 --TanHostInfo JSON。

    HTTP 与 AES 都在启动器侧完成（避免 C++ 再实现一套 HTTP 加密）；
    取列表/派生密钥可能耗时，放线程里不阻塞 UI。
    """
    finished = Signal(dict)
    error = Signal(str)

    def __init__(self, eid, token, user_name, room_name, room_password,
                 capacity, game_version, bridge_host='', bridge_port=0,
                 forward_delay_seconds=3, forward_mode='auto'):
        super().__init__()
        self.eid = eid
        self.token = token
        self.user_name = user_name
        self.room_name = room_name
        self.room_password = room_password
        self.capacity = capacity
        self.game_version = game_version
        self.bridge_host = bridge_host
        self.bridge_port = bridge_port
        self.forward_delay_seconds = forward_delay_seconds
        self.forward_mode = forward_mode

    def run(self):
        try:
            session = requests.Session()
            session.verify = False
            info = build_tan_host_info(
                self.eid, self.token, self.user_name,
                self.room_name, self.room_password, self.capacity,
                self.game_version, session,
                bridge_host=self.bridge_host, bridge_port=self.bridge_port,
                forward_delay_seconds=self.forward_delay_seconds,
                forward_mode=self.forward_mode)
            self.finished.emit(info)
        except Exception as e:
            self.error.emit(str(e))


HOST_MODE_NORMAL = "普通模式（转服）"
HOST_MODE_BRIDGE = "桥接模式（原样转发）"


class TanHostDialog(QDialog):
    """建房表单：房间名/密码/人数/版本 + 会话模式（普通转服 / 桥接转发）。"""

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("创建本地联机房间")
        self.setMinimumWidth(440)
        self.values = None
        cfg = (load_launcher_cfg().get('host') or {})

        self.form = QFormLayout(self)
        form = self.form
        self.edit_name = QLineEdit()
        self.edit_name.setPlaceholderText("留空使用内置名称（自定义名称需要 VIP）")
        self.edit_name.setText(str(cfg.get('room_name') or ''))
        form.addRow("房间名", self.edit_name)

        self.edit_pass = QLineEdit()
        self.edit_pass.setPlaceholderText("可留空")
        self.edit_pass.setText(str(cfg.get('room_password') or ''))
        form.addRow("房间密码", self.edit_pass)

        self.spin_cap = QSpinBox()
        self.spin_cap.setRange(2, 10)
        try:
            cap = int(cfg.get('capacity') or 10)
        except Exception:
            cap = 10
        self.spin_cap.setValue(min(max(cap, 2), 10))
        form.addRow("人数上限", self.spin_cap)

        # RoomTips 还带一个随版本走的 ProtocolID（1.21.120=42 / 1.21.130=43）。
        # 官方 1.21.130 客户端的房间版本是四段 "1.21.130.0"，默认按这个填。
        self.cmb_version = QComboBox()
        self.cmb_version.setEditable(True)
        self.cmb_version.addItems(["1.21.130.0", "1.21.120.0"])
        default_ver = GAME_VERSION + '.0'
        if self.cmb_version.findText(default_ver) < 0:
            self.cmb_version.addItem(default_ver)
        self.cmb_version.setCurrentText(default_ver)
        saved_ver = str(cfg.get('game_version') or '').strip()
        if saved_ver:
            if self.cmb_version.findText(saved_ver) < 0:
                self.cmb_version.addItem(saved_ver)
            self.cmb_version.setCurrentText(saved_ver)
        self.cmb_version.setToolTip(
            "官方客户端的房间版本是 1.21.130.0（四段）；ProtocolID 会按版本自动选择 42/43")
        form.addRow("房主版本", self.cmb_version)

        # 会话模式：
        #   普通模式 = 原来的「房间最小会话 + Transfer 转服」；
        #   桥接模式 = 每个客人单独接一条 RakNet 到局域网 Bedrock 服务器，
        #             两个方向的包原样搬运（由 C++ 完成，启动器只下发目标地址）。
        self.cmb_host_mode = QComboBox()
        self.cmb_host_mode.addItems([HOST_MODE_NORMAL, HOST_MODE_BRIDGE])
        saved_host_mode = str(cfg.get('mode') or HOST_MODE_NORMAL)
        idx = self.cmb_host_mode.findText(saved_host_mode)
        if idx >= 0:
            self.cmb_host_mode.setCurrentIndex(idx)
        self.cmb_host_mode.setToolTip(
            "普通模式：玩家进房后可选下发 Transfer 转服；\n"
            "桥接模式：玩家进房后所有数据包原样转发到局域网服务器（不做任何处理）")
        form.addRow("模式", self.cmb_host_mode)

        self.edit_bridge_host = QLineEdit()
        self.edit_bridge_host.setPlaceholderText("局域网 Bedrock 服务器地址，如 127.0.0.1")
        self.edit_bridge_host.setText(str(cfg.get('bridge_host') or '127.0.0.1'))
        form.addRow("桥接地址", self.edit_bridge_host)

        self.spin_bridge_port = QSpinBox()
        self.spin_bridge_port.setRange(1, 65535)
        try:
            bp = int(cfg.get('bridge_port') or 25565)
        except Exception:
            bp = 25565
        self.spin_bridge_port.setValue(min(max(bp, 1), 65535))
        self.spin_bridge_port.setToolTip(
            "目标服务器的 Bedrock UDP 端口（Geyser 的 bedrock 端口），不是 Java TCP 端口")
        form.addRow("桥接端口", self.spin_bridge_port)

        # 桥接模式的进入节奏：先进世界，然后自动等待 N 秒 / 等启动器手动开始转发。
        self.cmb_forward_mode = QComboBox()
        self.cmb_forward_mode.addItems(["自动转发（等待 N 秒）", "手动开始转发"])
        self.cmb_forward_mode.setToolTip(
            "自动：玩家进入世界后等待 N 秒自动转发后续数据；\n"
            "手动：玩家进入世界后挂起，等启动器点「开始转发」再继续。")
        form.addRow("进入节奏", self.cmb_forward_mode)

        self.spin_fake_seconds = QSpinBox()
        self.spin_fake_seconds.setRange(0, 30)
        self.spin_fake_seconds.setSuffix(" 秒")
        self.spin_fake_seconds.setSpecialValueText("立即")
        form.addRow("自动等待", self.spin_fake_seconds)

        try:
            fw = int(cfg.get('forward_delay_seconds',
                             cfg.get('fake_world_seconds', 3)))
        except Exception:
            fw = 3
        fw = max(0, min(fw, 30))
        self.cmb_forward_mode.setCurrentIndex(
            1 if str(cfg.get('forward_mode') or 'auto') == 'manual' else 0)
        self.spin_fake_seconds.setValue(fw)

        buttons = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        buttons.accepted.connect(self._on_ok)
        buttons.rejected.connect(self.reject)
        form.addRow(buttons)

        # 任意控件变化即时保存，下次打开自动带出上次填写的值。
        self.edit_name.textChanged.connect(self._persist)
        self.edit_pass.textChanged.connect(self._persist)
        self.spin_cap.valueChanged.connect(self._persist)
        self.cmb_version.currentTextChanged.connect(self._persist)
        self.cmb_host_mode.currentTextChanged.connect(self._on_host_mode_changed)
        self.edit_bridge_host.textChanged.connect(self._persist)
        self.spin_bridge_port.valueChanged.connect(self._persist)
        self.cmb_forward_mode.currentIndexChanged.connect(self._on_host_mode_changed)
        self.spin_fake_seconds.valueChanged.connect(self._persist)
        self._on_host_mode_changed()

    def _on_host_mode_changed(self, *_):
        bridge = self.cmb_host_mode.currentText() == HOST_MODE_BRIDGE
        for w in (self.edit_bridge_host, self.spin_bridge_port):
            w.setVisible(bridge)
            w.setEnabled(bridge)
            lbl = self.form.labelForField(w)
            if lbl is not None:
                lbl.setVisible(bridge)
        # 进入节奏只用于桥接模式；自动模式才显示等待秒数。
        for w in (self.cmb_forward_mode,):
            w.setVisible(bridge)
            w.setEnabled(bridge)
            lbl = self.form.labelForField(w)
            if lbl is not None:
                lbl.setVisible(bridge)
        auto = self.cmb_forward_mode.currentIndex() == 0
        show_seconds = bridge and auto
        self.spin_fake_seconds.setVisible(show_seconds)
        lbl = self.form.labelForField(self.spin_fake_seconds)
        if lbl is not None:
            lbl.setVisible(show_seconds)
        self._persist()

    def _persist(self, *_):
        auto = self.cmb_forward_mode.currentIndex() == 0
        seconds = self.spin_fake_seconds.value() if auto else 0
        save_launcher_cfg({'host': {
            'room_name': self.edit_name.text().strip(),
            'room_password': self.edit_pass.text(),
            'capacity': self.spin_cap.value(),
            'game_version': self.cmb_version.currentText().strip(),
            'mode': self.cmb_host_mode.currentText(),
            'bridge_host': self.edit_bridge_host.text().strip(),
            'bridge_port': self.spin_bridge_port.value(),
            'forward_mode': 'auto' if auto else 'manual',
            'forward_delay_seconds': seconds,
            'fake_world_seconds': seconds,
        }})


    def _on_ok(self):
        # 保持用户输入，不做 ".0" 补全：客户端是逐字比较版本的。
        ver = self.cmb_version.currentText().strip()
        parts = ver.split('.')
        if not (len(parts) in (3, 4) and all(p.isdigit() for p in parts)):
            QMessageBox.warning(self, "建房", "房主版本格式应为 1.21.130（或 1.21.130.0）")
            return

        bridge = self.cmb_host_mode.currentText() == HOST_MODE_BRIDGE
        bridge_host = self.edit_bridge_host.text().strip() if bridge else ''
        if bridge and not bridge_host:
            QMessageBox.warning(self, "建房", "桥接模式需要填写局域网服务器地址")
            return

        auto = self.cmb_forward_mode.currentIndex() == 0
        seconds = self.spin_fake_seconds.value() if auto else 0
        self.values = {
            'room_name': self.edit_name.text().strip(),
            'room_password': self.edit_pass.text(),
            'capacity': self.spin_cap.value(),
            'game_version': ver,
            'bridge_host': bridge_host,
            'bridge_port': self.spin_bridge_port.value() if bridge else 0,
            'forward_mode': ('auto' if auto else 'manual') if bridge else 'auto',
            'forward_delay_seconds': seconds if bridge else 0,
            'fake_world_seconds': seconds if bridge else 0,
        }
        self.accept()


class PlayerTransferDialog(QDialog):
    """为每个在线玩家配置独立的转服目标（按 NetherNetID）。

    读取 tan_host.guests（房主写的在线玩家列表）与 tan_host_players.json（已保存配置），
    保存后由 C++ 在「主动转服」时按 NID 匹配；未配置的玩家回退到全局目标（tan_host_target.json）。
    """

    def __init__(self, default_host, default_port, parent=None):
        super().__init__(parent)
        self.setWindowTitle("转服面板")
        self.setMinimumWidth(600)
        self._default_host, self._default_port = self._load_target(
            str(default_host or ''), int(default_port or 19132))

        layout = QVBoxLayout(self)
        tip = QLabel("只列出当前在房间里的玩家；自动转服开启后玩家发出数据包即转服。"
                     "插件给出的目标优先于本面板配置。")
        tip.setStyleSheet("color:#666;font-size:11px;")
        layout.addWidget(tip)

        self.chk_auto = QCheckBox("自动转服（玩家发出数据包后转服）")
        self.chk_auto.setToolTip(
            "开启后：新玩家进服后自动转服；已在房间的玩家在下一次发出数据包时转服")
        self.chk_auto.setChecked(
            os.path.exists(os.path.join(APP_DIR, 'tan_host.auto_transfer')))
        self.chk_auto.toggled.connect(self._on_auto_toggled)
        layout.addWidget(self.chk_auto)

        # 启动时可填、运行中可随时改的全局转服目标。
        target_row = QHBoxLayout()
        target_row.addWidget(QLabel("全局转服目标"))
        self.edit_global_host = QLineEdit(self._default_host)
        self.edit_global_host.setPlaceholderText("例如 play.example.com")
        target_row.addWidget(self.edit_global_host, stretch=1)
        self.spin_global_port = QSpinBox()
        self.spin_global_port.setRange(1, 65535)
        self.spin_global_port.setValue(self._default_port)
        target_row.addWidget(self.spin_global_port)
        layout.addLayout(target_row)

        self.table = QTableWidget(0, 4)
        self.table.setHorizontalHeaderLabels(["玩家ID", "NetherNetID", "转服地址", "端口"])
        for col in range(self.table.columnCount()):
            self.table.horizontalHeaderItem(col).setTextAlignment(Qt.AlignCenter)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 130)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.Stretch)
        header.setSectionResizeMode(3, QHeaderView.Fixed)
        self.table.setColumnWidth(3, 80)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        layout.addWidget(self.table)

        row_btns = QHBoxLayout()
        self.btn_del = QPushButton("清除配置")
        self.btn_del.setToolTip("清除选中玩家的专属目标，恢复为全局目标")
        self.btn_send = QPushButton("转服选中")
        self.btn_send.setToolTip("按该行地址/端口立即给选中的玩家下发转服（开关关闭时用）")
        self.btn_kick = QPushButton("踢出选中")
        self.btn_kick.setToolTip("向选中的玩家下发 Disconnect 数据包并让其离开房间")
        row_btns.addWidget(self.btn_del)
        row_btns.addWidget(self.btn_send)
        row_btns.addWidget(self.btn_kick)
        row_btns.addStretch()
        layout.addLayout(row_btns)

        box = QDialogButtonBox(QDialogButtonBox.Close)
        box.rejected.connect(self.accept)
        layout.addWidget(box)

        self.btn_del.clicked.connect(self._del_row)
        self.btn_send.clicked.connect(self._send_selected)
        self.btn_kick.clicked.connect(self._kick_selected)
        # 所有配置实时落盘，不需要「保存」按钮。
        self.edit_global_host.textChanged.connect(self._persist_target)
        self.spin_global_port.valueChanged.connect(self._persist_target)
        self.table.itemChanged.connect(self._persist_players)
        self._loading = True
        self._load()
        self._loading = False

        # 列表只反映当前在线玩家：定时刷新，玩家进出房间自动同步。
        self._refresh_timer = QTimer(self)
        self._refresh_timer.setInterval(2000)
        self._refresh_timer.timeout.connect(self._auto_refresh)
        self._refresh_timer.start()

    @staticmethod
    def _load_target(default_host, default_port):
        """优先用当前全局目标文件（运行中改过的值），否则用建房时的目标。"""
        try:
            with open(os.path.join(APP_DIR, 'tan_host_target.json'),
                      'r', encoding='utf-8') as f:
                d = json.load(f)
            host = str(d.get('host') or '')
            port = int(d.get('port') or 0)
            if host and 0 < port <= 65535:
                return host, port
        except Exception:
            pass
        return default_host, default_port

    def _load(self):
        saved = read_player_targets()
        # 只展示当前在房间里的玩家；已离线的配置保留在文件里，等其回归时继续生效。
        for nid, player_id in read_online_guests():
            cfg = saved.get(nid) or {}
            host = str(cfg.get('host') or self._default_host)
            port = cfg.get('port') or self._default_port
            self._append_row(player_id, nid, host, port)

    def _reload(self):
        self._loading = True
        self.table.setRowCount(0)
        self._load()
        self._loading = False

    def _auto_refresh(self):
        """定时刷新在线玩家列表；用户正在表格里操作时跳过，避免打断编辑。"""
        if self.table.state() == QAbstractItemView.EditingState or self.table.hasFocus():
            return
        self._reload()

    def _append_row(self, player_id, nid, host, port):
        row = self.table.rowCount()
        self.table.insertRow(row)
        player_text = str(player_id) if player_id else "未知"
        values = (player_text, str(nid), str(host), str(port))
        for col, text in enumerate(values):
            item = QTableWidgetItem(text)
            if col == 0:
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
            item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(row, col, item)

    def _del_row(self):
        """清除选中玩家的专属转服配置（玩家仍在房间里时回退到全局目标）。"""
        nids = {self._cell(i.row(), 1) for i in self.table.selectedItems()} - {''}
        if not nids:
            return
        players = read_player_targets()
        for nid in nids:
            players.pop(nid, None)
        write_player_targets(players)
        self._reload()

    def _on_auto_toggled(self, checked):
        """自动转服开关：写/删 tan_host.auto_transfer，房主进程据此自动转服。"""
        path = os.path.join(APP_DIR, 'tan_host.auto_transfer')
        try:
            if checked:
                with open(path, 'w', encoding='utf-8') as f:
                    f.write('on')
            else:
                try:
                    os.remove(path)
                except Exception:
                    pass
        except Exception as e:
            QMessageBox.warning(self, "转服配置", f"写入自动转服开关失败：{e}")

    def _cell(self, row, col):
        item = self.table.item(row, col)
        return item.text().strip() if item else ''

    def _row_target(self, row):
        """返回 (nid, host, port)；host 为空表示走全局目标，端口非法抛 ValueError。"""
        nid = self._cell(row, 1)
        host = self._cell(row, 2)
        if not nid or not host:
            return nid, '', 0
        port = int(self._cell(row, 3))
        if not (0 < port <= 65535):
            raise ValueError("端口需在 1..65535")
        return nid, host, port

    def _send_selected(self):
        """只转选中的这个玩家：写 tan_host.transfer 的 JSON 指令。"""
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "转服配置", "请先选中一个玩家")
            return
        try:
            nid, host, port = self._row_target(row)
        except Exception:
            QMessageBox.warning(self, "转服配置", "该行端口不是数字或超出范围")
            return
        if not nid:
            QMessageBox.warning(self, "转服配置", "该行缺少玩家 NetherNetID")
            return
        payload = {'nid': nid}
        if host:
            payload['host'] = host
            payload['port'] = port
        try:
            _write_json_atomic(_app_path('tan_host.transfer'), payload)
        except OSError as e:
            QMessageBox.warning(self, "转服配置", f"下发失败：{e}")
            return
        QMessageBox.information(self, "转服配置", f"已请求转服玩家 {nid}")

    def _kick_selected(self):
        """踢出选中的玩家：写 tan_host.kick 的 JSON 指令。"""
        row = self.table.currentRow()
        if row < 0:
            QMessageBox.information(self, "踢出玩家", "请先选中一个玩家")
            return
        nid = self._cell(row, 1)
        if not nid:
            QMessageBox.warning(self, "踢出玩家", "该行缺少玩家 NetherNetID")
            return
        if QMessageBox.question(self, "踢出玩家", f"确定踢出玩家 {nid}？") != QMessageBox.Yes:
            return
        try:
            _write_json_atomic(_app_path('tan_host.kick'), {'nid': nid})
        except OSError as e:
            QMessageBox.warning(self, "踢出玩家", f"下发失败：{e}")
            return
        QMessageBox.information(self, "踢出玩家", f"已请求踢出玩家 {nid}")

    def _persist_target(self, *_):
        """全局转服目标实时落盘（地址非法时暂不写，避免打断输入）。"""
        host = self.edit_global_host.text().strip()
        if not host or any(c.isspace() for c in host):
            return
        try:
            _write_json_atomic(_app_path('tan_host_target.json'),
                               {'host': host, 'port': self.spin_global_port.value()})
        except OSError:
            pass

    def _persist_players(self, item=None):
        """只落盘被编辑的那一行；保留其它（含离线玩家）的已保存配置。"""
        if getattr(self, '_loading', False) or item is None:
            return
        try:
            nid, host, port = self._row_target(item.row())
        except Exception:
            return      # 端口非法：等用户改好再写
        players = read_player_targets()
        if not nid:
            return
        if host:
            players[nid] = {'host': host, 'port': port}
        else:
            players.pop(nid, None)
        write_player_targets(players)


class SendPacketDialog(QDialog):
    """发送一个原始 MC 数据包（负载用十六进制填写）。"""

    def __init__(self, parent=None, broadcast=False, allow_broadcast=True):
        super().__init__(parent)
        self.setWindowTitle("发送数据包")
        self.setMinimumWidth(460)
        form = QFormLayout(self)
        self.edit_id = QLineEdit("9")
        self.edit_id.setPlaceholderText("包 ID，例如 9=聊天、2=PlayStatus、5=Disconnect")
        form.addRow("包 ID", self.edit_id)
        self.edit_payload = QPlainTextEdit()
        self.edit_payload.setPlaceholderText("负载（十六进制），例如 01 00 00 00；留空 = 无负载")
        self.edit_payload.setFixedHeight(90)
        form.addRow("负载 hex", self.edit_payload)
        self.chk_all = QCheckBox("发送给全体在线玩家")
        self.chk_all.setChecked(broadcast)
        if allow_broadcast:
            form.addRow("", self.chk_all)
        else:
            self.chk_all.setVisible(False)
        box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        form.addRow(box)

    def values(self):
        """返回 (packet_id, payload_hex, 是否全体)；非法输入抛 ValueError。"""
        pid = int(self.edit_id.text().strip())
        if not (0 < pid <= 0xFFFFFFFF):
            raise ValueError("包 ID 需在 1..4294967295")
        # 去掉空白/逗号/0x 前缀，房主侧同一套解析规则。
        raw = self.edit_payload.toPlainText().lower().replace('0x', '')
        payload = ''.join(c for c in raw if c not in ' \t\r\n,')
        if payload and any(c not in '0123456789abcdef' for c in payload):
            raise ValueError("负载只能包含十六进制字符")
        if len(payload) % 2 != 0:
            raise ValueError("负载 hex 长度必须是偶数（每字节两位）")
        return pid, payload, self.chk_all.isChecked()


class TargetReconnectDialog(QDialog):
    """重连目标服务器：可修改目标地址/端口（留空 = 用建房时的桥接目标）。"""

    def __init__(self, parent=None, host='', port=0):
        super().__init__(parent)
        self.setWindowTitle("重连目标服务器")
        self.setMinimumWidth(380)
        form = QFormLayout(self)
        self.edit_host = QLineEdit(str(host or ''))
        self.edit_host.setPlaceholderText("留空 = 使用建房时的桥接目标")
        form.addRow("目标地址", self.edit_host)
        self.spin_port = QSpinBox()
        self.spin_port.setRange(0, 65535)
        self.spin_port.setValue(int(port) if port else 0)
        self.spin_port.setSpecialValueText("默认")
        form.addRow("端口", self.spin_port)
        box = QDialogButtonBox(QDialogButtonBox.Ok | QDialogButtonBox.Cancel)
        box.accepted.connect(self.accept)
        box.rejected.connect(self.reject)
        form.addRow(box)

    def values(self):
        return self.edit_host.text().strip(), int(self.spin_port.value())


class PlayerControlDialog(QDialog):
    """在线玩家控制：玩家连接 + 玩家与目标服务器的桥接连接。

    所有操作都写成 tan_host.* 控制文件，由房主进程在 50ms 内执行：
      tan_host.disconnect / disconnect_all / text / send
      tan_host.target_disconnect / target_reconnect / target_send
    """

    def __init__(self, parent=None, bridge_target='', forward_delay_seconds=3,
                 forward_manual=False):
        super().__init__(parent)
        self.setWindowTitle("玩家控制")
        self.setMinimumWidth(790)

        self._bridge_host, self._bridge_port = self._parse_target(bridge_target)

        layout = QVBoxLayout(self)
        tip = QLabel("只列出当前在房间里的玩家。「断开目标连接」只拆玩家到目标服务器的桥接会话，"
                     "玩家仍留在房间里，可随时重连（可换目标地址）。")
        tip.setWordWrap(True)
        tip.setStyleSheet("color:#666;font-size:11px;")
        layout.addWidget(tip)

        # 进入节奏：自动等待 N 秒，或等这里点「开始转发」（运行期可改）。
        mode_row = QHBoxLayout()
        self.cmb_forward_mode = QComboBox()
        self.cmb_forward_mode.addItems(["自动转发（等待 N 秒）", "手动开始转发"])
        self.cmb_forward_mode.setToolTip(
            "自动：玩家进入世界后等待 N 秒自动转发后续数据；\n"
            "手动：玩家进入世界后挂起，点「开始转发」才继续。")
        self.spin_fake_seconds = QSpinBox()
        self.spin_fake_seconds.setRange(0, 30)
        self.spin_fake_seconds.setSuffix(" 秒")
        self.spin_fake_seconds.setSpecialValueText("立即")
        self.btn_apply_mode = QPushButton("应用模式")
        self.btn_apply_mode.setToolTip("把进入节奏立即下发到房主进程（对新进入的玩家生效）")
        mode_row.addWidget(QLabel("进入节奏"))
        mode_row.addWidget(self.cmb_forward_mode)
        mode_row.addWidget(self.spin_fake_seconds)
        mode_row.addWidget(self.btn_apply_mode)
        mode_row.addWidget(QLabel("（对之后进入的玩家生效）"))
        mode_row.addStretch()
        layout.addLayout(mode_row)

        self.cmb_forward_mode.setCurrentIndex(1 if forward_manual else 0)
        self.spin_fake_seconds.setValue(max(0, min(int(forward_delay_seconds or 0), 30)))
        # 进入节奏只属于桥接模式。
        for w in (self.cmb_forward_mode, self.spin_fake_seconds, self.btn_apply_mode):
            w.setEnabled(bool(bridge_target))
        self.cmb_forward_mode.currentIndexChanged.connect(self._sync_mode_widgets)
        self._sync_mode_widgets()

        self.table = QTableWidget(0, 3)
        self.table.setHorizontalHeaderLabels(["玩家ID", "NetherNetID", "目标服务器"])
        for col in range(3):
            self.table.horizontalHeaderItem(col).setTextAlignment(Qt.AlignCenter)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 110)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        header.setSectionResizeMode(2, QHeaderView.Fixed)
        self.table.setColumnWidth(2, 140)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        layout.addWidget(self.table)

        # 第 1 行：玩家与目标服务器（桥接）的连接控制。
        target_row = QHBoxLayout()
        self.btn_target_dc = QPushButton("断开目标连接")
        self.btn_target_dc.setToolTip("只断开选中玩家到目标服务器的桥接会话，玩家保留在房间里")
        self.btn_target_rc = QPushButton("重连目标")
        self.btn_target_rc.setToolTip("为选中玩家重新登录目标服务器（可修改目标地址）")
        self.btn_target_send = QPushButton("向目标发包")
        self.btn_target_send.setToolTip("以选中玩家的身份向目标服务器发送一个原始 MC 包")
        self.btn_start_forward = QPushButton("开始转发")
        self.btn_start_forward.setToolTip("手动模式下，立即把挂起的后续数据包放给选中玩家（未选中=全体）")
        for b in (self.btn_target_dc, self.btn_target_rc, self.btn_target_send,
                  self.btn_start_forward):
            target_row.addWidget(b)
            b.setEnabled(bool(bridge_target))
        target_row.addWidget(QLabel("仅桥接模式" if not bridge_target else bridge_target))
        target_row.addStretch()
        layout.addLayout(target_row)

        # 第 2 行：玩家与房间的连接控制。
        row = QHBoxLayout()
        self.btn_disconnect = QPushButton("断开玩家")
        self.btn_disconnect.setToolTip("向选中玩家下发 Disconnect 并关闭其连接（可填写提示文字）")
        self.btn_text = QPushButton("发送消息")
        self.btn_text.setToolTip("给选中玩家发送一条聊天消息")
        self.btn_packet = QPushButton("玩家发包")
        self.btn_packet.setToolTip("给选中玩家（或全体）发送原始 MC 数据包")
        self.btn_all = QPushButton("断开全部")
        self.btn_all.setToolTip("断开房间里所有玩家")
        self.btn_broadcast = QPushButton("全体消息")
        self.btn_broadcast.setToolTip("向房间里所有在线玩家发送一条聊天消息")
        self.btn_refresh = QPushButton("刷新")
        for b in (self.btn_disconnect, self.btn_text, self.btn_packet,
                  self.btn_all, self.btn_broadcast, self.btn_refresh):
            row.addWidget(b)
        row.addStretch()
        layout.addLayout(row)

        box = QDialogButtonBox(QDialogButtonBox.Close)
        box.rejected.connect(self.accept)
        layout.addWidget(box)

        self.btn_disconnect.clicked.connect(self._disconnect_selected)
        self.btn_text.clicked.connect(self._send_text)
        self.btn_packet.clicked.connect(self._send_packet)
        self.btn_all.clicked.connect(self._disconnect_all)
        self.btn_refresh.clicked.connect(self._reload)
        self.btn_broadcast.clicked.connect(self._send_broadcast)
        self.btn_apply_mode.clicked.connect(self._apply_forward_mode)
        self.btn_start_forward.clicked.connect(self._start_forward)
        self.btn_target_dc.clicked.connect(self._target_disconnect)
        self.btn_target_rc.clicked.connect(self._target_reconnect)
        self.btn_target_send.clicked.connect(self._target_send)
        self._reload()

        self._timer = QTimer(self)
        self._timer.setInterval(2000)
        self._timer.timeout.connect(self._auto_refresh)
        self._timer.start()

    @staticmethod
    def _parse_target(bridge_target):
        """把 "host:port" 拆成 (host, port)；无桥接目标时返回 ('', 0)。"""
        text = str(bridge_target or '').strip()
        if not text:
            return '', 0
        host, _, port_text = text.rpartition(':')
        if not host:
            return text, 0
        try:
            return host, int(port_text)
        except Exception:
            return text, 0

    def _reload(self):
        self.table.setRowCount(0)
        for info in read_online_guest_rows():
            nid = str(info.get('nid') or '')
            player_id = int(info.get('player') or 0)
            state = _TARGET_STATE_TEXT.get(str(info.get('target') or ''), '-')
            row = self.table.rowCount()
            self.table.insertRow(row)
            for col, text in enumerate((str(player_id) if player_id else "未知",
                                        nid, state)):
                item = QTableWidgetItem(text)
                item.setTextAlignment(Qt.AlignCenter)
                item.setFlags(item.flags() & ~Qt.ItemIsEditable)
                self.table.setItem(row, col, item)

    def _auto_refresh(self):
        if self.table.hasFocus() or self.table.state() == QAbstractItemView.EditingState:
            return
        self._reload()

    def _selected_nid(self) -> str:
        row = self.table.currentRow()
        if row < 0:
            return ''
        item = self.table.item(row, 1)
        return item.text().strip() if item else ''

    def _target_disconnect(self):
        """只断开选中玩家到目标服务器的桥接连接（玩家仍留在房间），可先发提示。"""
        nid = self._selected_nid()
        if not nid:
            QMessageBox.information(self, "目标连接", "请先在列表里选中一个玩家")
            return
        message, ok = QInputDialog.getText(
            self, "断开目标连接", f"发送给 {nid} 的提示：",
            text="已断开与目标服务器的连接，请等待房主重连")
        if not ok:
            return
        message = message.strip() or "已断开与目标服务器的连接，请等待房主重连"
        if QMessageBox.question(
                self, "断开目标连接",
                f"断开玩家 {nid} 与目标服务器的连接？（玩家会留在房间里）"
        ) != QMessageBox.Yes:
            return
        try:
            write_host_control('tan_host.target_disconnect',
                               {'nid': nid, 'message': message})
        except Exception as e:
            QMessageBox.warning(self, "目标连接", f"下发失败：{e}")
            return
        QMessageBox.information(self, "目标连接",
                                f"已请求断开 {nid} 的目标服务器连接（并发送提示）")

    def _target_reconnect(self):
        """为选中玩家重新建立到目标服务器的会话，可修改目标地址。"""
        nid = self._selected_nid()
        if not nid:
            QMessageBox.information(self, "目标连接", "请先在列表里选中一个玩家")
            return
        dlg = TargetReconnectDialog(self, self._bridge_host, self._bridge_port)
        if dlg.exec() != QDialog.Accepted:
            return
        host, port = dlg.values()
        try:
            write_host_control('tan_host.target_reconnect',
                               {'nid': nid, 'host': host, 'port': port})
        except Exception as e:
            QMessageBox.warning(self, "目标连接", f"下发失败：{e}")
            return
        QMessageBox.information(self, "目标连接",
                                f"已请求重连 {nid} 的目标服务器")

    def _target_send(self):
        """以选中玩家的身份向目标服务器发送原始数据包。"""
        nid = self._selected_nid()
        if not nid:
            QMessageBox.information(self, "目标连接", "请先在列表里选中一个玩家")
            return
        dlg = SendPacketDialog(self, broadcast=False, allow_broadcast=False)
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            packet_id, payload_hex, _ = dlg.values()
        except Exception as e:
            QMessageBox.warning(self, "向目标发包", str(e))
            return
        try:
            write_host_control('tan_host.target_send',
                               {'nid': nid, 'packet_id': packet_id,
                                'payload_hex': payload_hex})
        except Exception as e:
            QMessageBox.warning(self, "向目标发包", f"下发失败：{e}")
            return
        QMessageBox.information(self, "向目标发包",
                                f"已请求向目标服务器发送包 {packet_id}（{nid}）")

    def _sync_mode_widgets(self, *_):
        auto = self.cmb_forward_mode.currentIndex() == 0
        self.spin_fake_seconds.setEnabled(auto and self.btn_apply_mode.isEnabled())

    def _apply_forward_mode(self):
        """切换进入节奏：自动等待 N 秒 / 手动点「开始转发」。"""
        manual = self.cmb_forward_mode.currentIndex() == 1
        payload = {'mode': 'manual' if manual else 'auto'}
        if not manual:
            payload['seconds'] = self.spin_fake_seconds.value()
        try:
            write_host_control('tan_host.forward_mode', payload)
        except Exception as e:
            QMessageBox.warning(self, "进入节奏", f"下发失败：{e}")
            return
        if manual:
            QMessageBox.information(self, "进入节奏",
                                    "已切换为：手动开始转发（进入世界后挂起）")
        else:
            QMessageBox.information(
                self, "进入节奏",
                f"已切换为：自动转发（进入世界后等待 {payload['seconds']} 秒）")

    def _start_forward(self):
        """手动开始转发：放行选中玩家（未选中时询问是否全体）。"""
        nid = self._selected_nid()
        if not nid:
            if QMessageBox.question(
                    self, "开始转发", "未选中玩家，是否对所有在线玩家开始转发？"
            ) != QMessageBox.Yes:
                return
            nid = '*'
        try:
            write_host_control('tan_host.start_forward', {'nid': nid})
        except Exception as e:
            QMessageBox.warning(self, "开始转发", f"下发失败：{e}")
            return
        QMessageBox.information(self, "开始转发",
                                "已请求开始转发" if nid == '*' else f"已请求开始转发 {nid}")

    def _send_broadcast(self):
        """向所有在线玩家发送一条聊天消息。"""
        message, ok = QInputDialog.getMultiLineText(
            self, "全体消息", "发送给所有在线玩家的内容：", "")
        if not ok or not message.strip():
            return
        try:
            write_host_control('tan_host.broadcast', {'message': message})
        except Exception as e:
            QMessageBox.warning(self, "全体消息", f"下发失败：{e}")
            return
        QMessageBox.information(self, "全体消息", "已请求向全体玩家发送消息")

    def _disconnect_selected(self):
        nid = self._selected_nid()
        if not nid:
            QMessageBox.information(self, "玩家控制", "请先在列表里选中一个玩家")
            return
        message, ok = QInputDialog.getText(
            self, "断开玩家", f"断开 {nid} 时显示的提示：",
            text="你已被房主断开连接")
        if not ok:
            return
        message = message.strip() or "你已被房主断开连接"
        if QMessageBox.question(self, "断开玩家", f"确定断开玩家 {nid}？") != QMessageBox.Yes:
            return
        try:
            write_host_control('tan_host.disconnect',
                               {'nid': nid, 'reason': 55, 'message': message})
        except Exception as e:
            QMessageBox.warning(self, "玩家控制", f"下发失败：{e}")
            return
        QMessageBox.information(self, "玩家控制", f"已请求断开玩家 {nid}")

    def _send_text(self):
        nid = self._selected_nid()
        if not nid:
            QMessageBox.information(self, "玩家控制", "请先在列表里选中一个玩家")
            return
        message, ok = QInputDialog.getMultiLineText(
            self, "发送消息", f"发送给 {nid} 的聊天内容：", "")
        if not ok or not message.strip():
            return
        try:
            write_host_control('tan_host.text', {'nid': nid, 'message': message})
        except Exception as e:
            QMessageBox.warning(self, "玩家控制", f"下发失败：{e}")
            return
        QMessageBox.information(self, "玩家控制", f"已请求向 {nid} 发送消息")

    def _send_packet(self):
        nid = self._selected_nid()
        dlg = SendPacketDialog(self, broadcast=not bool(nid))
        if dlg.exec() != QDialog.Accepted:
            return
        try:
            packet_id, payload_hex, all_players = dlg.values()
        except Exception as e:
            QMessageBox.warning(self, "发送数据包", str(e))
            return
        if not all_players and not nid:
            QMessageBox.information(self, "发送数据包", "请先在列表里选中一个玩家")
            return
        target = '*' if all_players else nid
        try:
            write_host_control('tan_host.send',
                               {'nid': target, 'packet_id': packet_id,
                                'payload_hex': payload_hex})
        except Exception as e:
            QMessageBox.warning(self, "发送数据包", f"下发失败：{e}")
            return
        QMessageBox.information(self, "发送数据包",
                                f"已请求发送包 {packet_id}（{DescribeTarget(target)}）")

    def _disconnect_all(self):
        if QMessageBox.question(self, "断开全部", "确定断开房间里所有玩家？") != QMessageBox.Yes:
            return
        try:
            write_host_control('tan_host.disconnect_all',
                               {'reason': 55, 'message': '你已被房主断开连接'})
        except Exception as e:
            QMessageBox.warning(self, "断开全部", f"下发失败：{e}")
            return
        QMessageBox.information(self, "断开全部", "已请求断开所有在线玩家")


def DescribeTarget(nid: str) -> str:
    return "全体玩家" if (not nid or nid == '*') else "指定玩家"


# 三种模式的房间字段口径统一在这里，表格展示与详情都走同一份映射。
MODE_RENTAL = "租赁服"
MODE_LOBBY = "联机大厅"
MODE_TAN = "本地联机"


def room_view(ent, mode):
    """把租赁服/联机大厅/本地联机的房间条目映射成统一字段。"""
    if mode == MODE_RENTAL:
        return {
            'name': ent.get('server_name', '未设置') or '未设置',
            'owner': str(ent.get('owner_id', '')),
            'version': ent.get('mc_version', ''),
            'cur': ent.get('player_count', 0),
            'max': ent.get('capacity', 0),
            'has_pwd': ent.get('has_pwd', '0') == "1",
            'entity_id': ent.get('entity_id'),
        }
    if mode == MODE_TAN:
        return {
            'name': ent.get('name') or str(ent.get('rid', '未设置')),
            'owner': str(ent.get('hid', '')),
            'version': tan_room_version(ent),
            'cur': ent.get('cnt', 0),
            'max': ent.get('cap', 0),
            'has_pwd': bool(ent.get('need_password')),
            'entity_id': None,
        }
    return {
        'name': ent.get('res_name', '未设置') or '未设置',
        'owner': str(ent.get('owner_id', '')),
        'version': ent.get('version', ''),
        'cur': ent.get('cur_num', 0),
        'max': ent.get('max_count', 0),
        'has_pwd': str(ent.get('password', '0')) == "1",
        'entity_id': ent.get('entity_id'),
    }


# ==================== UI ====================
class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle("NTVector-Remastered 启动器")
        self.setMinimumSize(700, 420)
        self.resize(780, 520)

        self.setFont(QFont("Microsoft YaHei", 9))

        self.entity_id = self.token = self.user_name = self.template = None
        self.running_proc = None
        self.workers = []

        self._purchase_in_progress = False
        self._pending_ent = None
        self._pending_btn = None
        self._last_pwd = ""
        self._is_retry_after_purchase = False  # 标记是否为购买后重试
        self._tan_btn = None   # 当前正在启动的本地联机行按钮
        self._tan_last_ent = None
        self._tan_last_btn = None
        self._pending_search_mode = None   # 发起搜索时选中的模式
        self._launch_ent = None            # 当前启动的房间条目（避免回读表格选中行）
        self._table_mode = None            # 表格里当前展示的数据来自哪个模式

        self._setup_ui()
        self._connect_signals()

        # 恢复上次选择的模式（影响「建房/转服」按钮是否显示）。
        saved_mode = str(load_launcher_cfg().get('mode') or '')
        if saved_mode:
            idx = self.cmb_mode.findText(saved_mode)
            if idx >= 0:
                self.cmb_mode.setCurrentIndex(idx)
                self._on_mode_changed(idx)

        # 本地联机进程：启动后轮询退出码。300ms 一次（proc.poll 极廉价），
        # 失败时尽快显示 tan_lobby.status / crash.log 的现场；
        # 原先 2s 一次，掉线/启动失败的反馈最多要等 2 秒才出现。
        self._tan_proc = None
        self._tan_watch = QTimer(self)
        self._tan_watch.setInterval(300)
        self._tan_watch.timeout.connect(self._poll_tan_proc)

        # 建房进程：轮询 tan_host.result / tan_host.status，房间号与转服事件即时上屏。
        self._host_proc = None
        self._host_watch = QTimer(self)
        self._host_watch.setInterval(500)
        self._host_watch.timeout.connect(self._poll_host_proc)

        # 游戏进程轮询：用户从游戏内退出后，同步复位「退出游戏」按钮。
        self._game_watch = QTimer(self)
        self._game_watch.setInterval(1000)
        self._game_watch.timeout.connect(self._poll_game_proc)
        self._host_room_id = None
        self._host_last_status = None
        self._host_bridge_target = ''   # 非空 = 本次建房为桥接模式
        self._host_fake_world_seconds = 0   # 自动转发等待秒数（0 = 立即）
        self._host_forward_manual = False   # 手动模式：等启动器「开始转发」

    def _setup_ui(self):
        self.setStyleSheet("""
            QMainWindow { background: #f5f5f5; }
            QWidget { font-family: "Microsoft YaHei"; }
            QLabel { color: #333; }
            QLineEdit { background: white; border: 1px solid #ccc; border-radius: 5px; padding: 4px 8px; }
            QLineEdit:focus { border-color: #6688aa; }
            QComboBox, QComboBox QAbstractItemView { background: white; border: 1px solid #ccc; border-radius: 5px; padding: 3px 6px; }
            QPushButton { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #e0e0e0, stop:1 #cdcdcd);
                          border: 1px solid #aaa; border-radius: 5px; padding: 5px 12px; font-weight: bold; }
            QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #f0f0f0, stop:1 #d5d5d5); }
            QPushButton:pressed { background: #bdbdbd; }
            QPushButton:disabled { color: #888; }
            QPushButton:checked { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #c2d6e4, stop:1 #a8c0d0); }
            QTableWidget { background: white; alternate-background-color: #f9f9f9; gridline-color: #ddd;
                           border: 1px solid #ddd; border-radius: 5px; selection-background-color: transparent; }
            QHeaderView::section { background: #e8e8e8; color: #333; padding: 4px; border: none; font-weight: bold; }
            QTableWidget::item { padding: 0px; border: none; outline: none; }
            QTableWidget::item:selected { background: transparent; color: #222; }
            QPlainTextEdit { background: #1f1f1f; color: #d8d8d8; border: 1px solid #ccc;
                             border-radius: 5px; padding: 4px 6px; }
            QScrollBar:vertical { background: #f0f0f0; width: 10px; border-radius: 5px; }
            QScrollBar::handle:vertical { background: #c0c0c0; border-radius: 5px; min-height: 30px; }
            QScrollBar::handle:vertical:hover { background: #a0a0a0; }
        """)

        central = QWidget()
        self.setCentralWidget(central)
        layout = QVBoxLayout(central)
        layout.setContentsMargins(10, 10, 10, 10)
        layout.setSpacing(8)

        # 顶部工具栏：登录状态 / 模式 / 搜索
        top = QHBoxLayout()
        top.setSpacing(8)
        self.lbl_player = QLabel("未登录")
        self.lbl_player.setStyleSheet("font-weight: bold; color: #446688; font-size: 13px;")
        top.addWidget(self.lbl_player)

        self.btn_login = QPushButton("登录")
        self.btn_login.setFixedWidth(70)
        top.addWidget(self.btn_login)

        top.addStretch()
        top.addWidget(QLabel("模式"))
        self.cmb_mode = QComboBox()
        self.cmb_mode.addItems(["租赁服", "联机大厅", "本地联机"])
        self.cmb_mode.setFixedWidth(96)
        top.addWidget(self.cmb_mode)

        self.edit_search = QLineEdit()
        self.edit_search.setPlaceholderText("输入房间号")
        self.edit_search.setFixedWidth(170)
        top.addWidget(self.edit_search)

        self.btn_search = QPushButton("搜索")
        self.btn_search.setFixedWidth(70)
        top.addWidget(self.btn_search)

        # 抓包开关已移除：进房不再记录 server_packets.log。
        self.btn_host = QPushButton("建房")
        self.btn_host.setFixedWidth(70)
        self.btn_host.setToolTip("创建本地联机房间，并把进入的玩家转到指定服务器")
        self.btn_host.setVisible(False)
        top.addWidget(self.btn_host)

        # 转服：一个入口里同时包含「自动转服开关」与「按玩家单独转服」。
        self.btn_transfer = QPushButton("转服")
        self.btn_transfer.setFixedWidth(70)
        self.btn_transfer.setEnabled(False)
        self.btn_transfer.setToolTip("自动转服开关 + 按玩家配置/单独转服")
        self.btn_transfer.setVisible(False)
        top.addWidget(self.btn_transfer)

        # 玩家控制：断开单个玩家、发消息、发包（桥接模式同样可用）。
        self.btn_control = QPushButton("玩家")
        self.btn_control.setFixedWidth(70)
        self.btn_control.setEnabled(False)
        self.btn_control.setToolTip("在线玩家控制：断开选中玩家 / 发消息 / 发包")
        self.btn_control.setVisible(False)
        top.addWidget(self.btn_control)

        # 租赁服/联机大厅/本地联机进服后的「退出游戏」。
        self.btn_stop_game = QPushButton("退出游戏")
        self.btn_stop_game.setFixedWidth(80)
        self.btn_stop_game.setVisible(False)
        self.btn_stop_game.setToolTip("关闭当前正在运行的游戏进程")
        top.addWidget(self.btn_stop_game)
        layout.addLayout(top)

        # 表格
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["房间名", "房主", "版本", "在线/最大", "密码", ""])
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(0, QHeaderView.Fixed)
        self.table.setColumnWidth(0, 160)
        for i in range(1, 5):
            header.setSectionResizeMode(i, QHeaderView.Stretch)
        header.setSectionResizeMode(5, QHeaderView.Fixed)
        self.table.setColumnWidth(5, 95)

        self.table.verticalHeader().setDefaultSectionSize(32)
        self.table.verticalHeader().setVisible(False)
        self.table.setAlternatingRowColors(True)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setSelectionMode(QTableWidget.SingleSelection)
        self.table.setShowGrid(True)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        layout.addWidget(self.table, stretch=1)

        # 选中行详情 + 操作按钮
        bottom = QHBoxLayout()
        bottom.setSpacing(8)
        self.lbl_detail = QLabel("请搜索并选择房间")
        self.lbl_detail.setStyleSheet("color: #666; font-size: 11px;")
        bottom.addWidget(self.lbl_detail, stretch=1)

        self.btn_copy = QPushButton("复制ID")
        self.btn_copy.setFixedWidth(76)
        bottom.addWidget(self.btn_copy)

        self.btn_log = QPushButton("日志")
        self.btn_log.setCheckable(True)
        self.btn_log.setFixedWidth(86)
        bottom.addWidget(self.btn_log)
        layout.addLayout(bottom)

        # 可折叠日志面板（默认隐藏）
        self.log_view = QPlainTextEdit()
        self.log_view.setReadOnly(True)
        self.log_view.setMaximumBlockCount(300)
        self.log_view.setFixedHeight(130)
        self.log_view.setFont(QFont("Consolas", 9))
        self.log_view.setVisible(False)
        layout.addWidget(self.log_view)

        # 底部内联状态条：所有提示/错误都在这里显示，替代弹窗
        self.lbl_status = QLabel("就绪")
        self.lbl_status.setTextInteractionFlags(Qt.TextSelectableByMouse)
        self.lbl_status.setMinimumHeight(24)
        layout.addWidget(self.lbl_status)
        self._set_status("就绪", "info")

    def _connect_signals(self):
        self.btn_login.clicked.connect(self._on_login_click)
        self.btn_search.clicked.connect(self._on_search_click)
        self.btn_host.clicked.connect(self._on_host_click)
        self.btn_transfer.clicked.connect(self._on_transfer_click)
        self.btn_control.clicked.connect(self._on_control_click)
        self.btn_copy.clicked.connect(self._on_copy)
        self.btn_log.toggled.connect(self._toggle_log)
        self.btn_stop_game.clicked.connect(self._on_stop_game_click)
        self.edit_search.returnPressed.connect(self._on_search_click)
        self.table.itemSelectionChanged.connect(self._on_row_selected)
        self.cmb_mode.currentIndexChanged.connect(self._on_mode_changed)

    def _toggle_log(self, checked):
        self.log_view.setVisible(checked)
        self.btn_log.setText("隐藏日志" if checked else "日志")

    def _on_mode_changed(self, _index):
        """切换模式时清空旧结果，避免把租赁服/大厅的行当成本地联机房间。"""
        self.table.setRowCount(0)
        self._table_mode = None
        self.lbl_detail.setText("请搜索并选择房间")
        self._set_status("已切换模式，请重新搜索", "info")
        is_local = self.cmb_mode.currentText() == MODE_TAN
        # 建房/转服只属于本地联机模式，其它模式隐藏这两个按钮。
        self.btn_host.setVisible(is_local)
        self.btn_transfer.setVisible(is_local)
        self.btn_control.setVisible(is_local)
        if is_local:
            self.edit_search.setPlaceholderText("输入房间号/名称")
        else:
            self.edit_search.setPlaceholderText("输入房间号")
        save_launcher_cfg({'mode': self.cmb_mode.currentText()})

    # ---------- 登录 ----------
    def _on_login_click(self):
        # 判据登录态只认 self.user_name（登录成功时才会有值）。
        # 不能用 entity_id / token：它们会被 client_auth.json 里的残留凭据填上，
        # 一旦被填，再点「登录」就走成登出分支 —— 表现就是「点登录没反应 / 反而退出了」。
        if self.user_name:
            self._set_status("正在退出登录...", "info")
            _eid, _tok = self._creds()
            self._start_worker(lambda: LoginOutWorker(_eid, _tok), self._on_loginOut_done, self._on_loginOut_error)
            self.entity_id = self.token = self.user_name = self.template = None
            self.lbl_player.setText("未登录")
            self.btn_login.setText("登录")
            self.table.setRowCount(0)
            self.lbl_detail.setText("请搜索并选择房间")
            return

        if self.btn_login.text() == "登录中...":
            return
        self.btn_login.setEnabled(False)
        self.btn_login.setText("登录中...")
        self._set_status("正在登录...", "info")
        self._log("正在登录...")
        self._start_worker(LoginWorker, self._on_login_done, self._on_login_error)

    def _creds(self):
        """取当前该用的 (entity_id, token)。

        两个来源，使用条件严格分开：
          1. 登录拿到的 self.token —— **默认**，所有未启动游戏的操作都用它；
          2. client_auth.json —— **仅在本次启动的客户端仍在运行时**才采用。

        为什么要这么严：那个文件在游戏没跑的时候就是上一次的残留（实测碰到过
        一份 1.4 小时前的，而且 entity_id 还是另一个账号）。无条件优先读它会把
        刚登录拿到的凭据直接覆盖掉，之后每个接口都返回「请先登录」——
        表现就是「能登录但一点就用不了」。

        另外还要比对账号：eid 不一致就不采用，否则会拿着 A 号的 token
        去操作 B 号的房间。
        """
        eid_login, token_login = self.entity_id, self.token

        # 没启动过 / 已退出：一律用登录凭据，不碰 client_auth.json。
        if not self._game_alive():
            return eid_login, token_login

        try:
            fresh = read_client_auth(max_age=24 * 3600)
        except Exception:
            fresh = None
        if not fresh:
            return eid_login, token_login

        eid, token = fresh
        if not eid or not token:
            return eid_login, token_login
        # 账号必须一致：不然就是拿着另一个号的 token 去调接口。
        if eid_login and str(eid) != str(eid_login):
            return eid_login, token_login

        self.entity_id, self.token = eid, token
        return eid, token

    def _on_login_done(self, data):
        self.template = data['template']
        self.entity_id = data['entity_id']
        self.token = data['token']
        self.user_name = data['user_name']
        self.lbl_player.setText(f"玩家: {self.user_name}")
        self.btn_login.setText("登出")
        self.btn_login.setEnabled(True)
        self._set_status(f"登录成功：{self.user_name}", "ok")
        self._log(f"登录成功：{self.user_name}")

    def _on_login_error(self, err):
        self.btn_login.setEnabled(True)
        self.btn_login.setText("登录")
        self.lbl_player.setText("未登录")
        self._set_status(f"登录失败：{err}", "error")
        self._log(f"登录失败：{err}")

    def _on_loginOut_done(self, message):
        self._set_status("已退出登录", "info")
        self._log("退出登录成功")

    def _on_loginOut_error(self, message):
        self._set_status(f"退出登录失败：{message}", "error")
        self._log(f"退出登录失败：{message}")

    def _reset_ui_login_state(self):
        """重置UI登录状态（不清除服务端会话），强制用户重新登录"""
        self.entity_id = None
        self.token = None
        self.user_name = None
        self.template = None
        self.lbl_player.setText("未登录")
        self.btn_login.setText("登录")
        self.table.setRowCount(0)
        self.lbl_detail.setText("请搜索并选择房间")
        self._set_status("登录状态已重置，请重新登录", "warn")
        self._log("UI已重置，请重新登录以继续操作")

    # ---------- 搜索 ----------
    def _on_search_click(self):
        if not self.entity_id:
            self._notice("请先登录", "warn")
            return
        keyword = self.edit_search.text().strip()
        if not keyword:
            self._notice("请输入房间号", "warn")
            return
        mode_name = self.cmb_mode.currentText()
        mode = "tan" if mode_name == MODE_TAN else ("rental" if mode_name == MODE_RENTAL else "lobby")
        # 不先清空表：搜索失败/被限速时保留上一次结果，避免看起来像「突然没房间了」。
        self.btn_search.setEnabled(False)
        self._pending_search_mode = mode_name
        self._set_status(f"正在搜索 {keyword}（{mode_name}）...", "info")
        self._log(f"正在搜索 {keyword} ({mode_name})...")
        if mode == "tan":
            _eid, _tok = self._creds()
            self._start_worker(lambda: TanSearchWorker(_eid, _tok, keyword),
                               self._on_search_done, self._on_search_error)
        else:
            _eid, _tok = self._creds()
            self._start_worker(lambda: SearchWorker(_eid, _tok, keyword, mode),
                               self._on_search_done, self._on_search_error)

    def _on_search_done(self, entities):
        self.btn_search.setEnabled(True)
        mode = self._pending_search_mode
        self._pending_search_mode = None
        # 搜索期间切了模式：旧模式的结果直接丢弃，避免把租赁服/大厅的行塞进本地联机表。
        if mode and mode != self.cmb_mode.currentText():
            self._log(f"{mode} 的搜索结果已过期，已忽略")
            return
        if not entities:
            # 只有「业务码 0 + 空列表」才会走到这里，是真的没搜到。
            self.table.setRowCount(0)
            self._notice("未找到匹配的房间", "warn")
            self._log("搜索成功，但没有匹配的房间")
            return
        self._populate_table(entities, mode)
        self._set_status(f"找到 {len(entities)} 个房间", "ok")
        self._log(f"找到 {len(entities)} 个房间")

    def _on_search_error(self, err):
        self.btn_search.setEnabled(True)
        mode = self._pending_search_mode
        self._pending_search_mode = None
        if mode and mode != self.cmb_mode.currentText():
            self._log(f"{mode} 的搜索失败（已切换模式，忽略）：{err}")
            return
        text = str(err)
        limited = ('限速' in text) or ('频繁' in text)
        if limited:
            self._set_status(f"{text}（已保留上次搜索结果）", "warn")
        else:
            self._set_status(f"搜索失败：{text}", "error")
        self._log(f"搜索未能完成：{text}")

    def _populate_table(self, entities, mode=None):
        if mode is None:
            mode = self.cmb_mode.currentText()
        self._table_mode = mode
        self.table.setRowCount(len(entities))
        for i, ent in enumerate(entities):
            view = room_view(ent, mode)
            item = QTableWidgetItem(view['name'])
            item.setData(Qt.UserRole, ent)
            item.setToolTip(view['name'])
            item.setTextAlignment(Qt.AlignCenter)
            self.table.setItem(i, 0, item)
            values = [view['owner'], view['version'],
                      f"{view['cur']}/{view['max']}",
                      "有" if view['has_pwd'] else "无"]
            for col, val in enumerate(values):
                it = QTableWidgetItem(str(val))
                it.setTextAlignment(Qt.AlignCenter)
                self.table.setItem(i, col + 1, it)

            btn = QPushButton("启动")
            btn.setFixedSize(80, 24)
            btn.setStyleSheet("""
                QPushButton { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #55aa88, stop:1 #448877);
                              border: 1px solid #337766; border-radius: 4px; color: white; font-weight: bold; }
                QPushButton:hover { background: qlineargradient(x1:0,y1:0,x2:0,y2:1, stop:0 #77bb99, stop:1 #55aa88); }
                QPushButton:pressed { background: #337766; }
            """)
            if mode == MODE_TAN:
                btn.clicked.connect(lambda checked, e=ent, b=btn: self._do_tan_launch(e, b))
            else:
                btn.clicked.connect(lambda checked, e=ent, b=btn: self._on_launch_click(e, b))
            container = QWidget()
            hbox = QHBoxLayout(container)
            hbox.setContentsMargins(0, 0, 0, 0)
            hbox.addWidget(btn, 0, Qt.AlignCenter)
            self.table.setCellWidget(i, 5, container)

        if self.table.rowCount() > 0:
            self.table.selectRow(0)

    # ---------- 行选择 ----------
    def _on_row_selected(self):
        selected = self.table.selectedItems()
        if not selected:
            self.lbl_detail.setText("请搜索并选择房间")
            return
        row = selected[0].row()
        item = self.table.item(row, 0)
        if not item:
            return
        ent = item.data(Qt.UserRole)
        if not ent:
            return
        mode = self._table_mode or self.cmb_mode.currentText()
        view = room_view(ent, mode)
        self.lbl_detail.setText(
            f"{view['name']} | 房主:{view['owner']} | {view['version']} | "
            f"在线:{view['cur']}/{view['max']} | 密码:{'有' if view['has_pwd'] else '无'}")

    # ---------- 本地联机（Tan Lobby） ----------
    def _do_tan_launch(self, ent, btn):
        """从「本地联机」模式表格行启动：只有 need_password 才弹密码框。

        房间号优先用 Tan 查询返回的 rid（真正的 uint32 房间号），
        没有 rid 时才退回 room_unique_id / 房间名。
        """
        if not self.entity_id or not self.token or not self.template:
            self._notice("请先登录", "warn")
            return
        if self._game_alive():
            self._notice("已有游戏在运行，请先点「退出游戏」", "warn")
            return

        room_id = str(
            ent.get('rid') or ent.get('room_unique_id') or ent.get('name') or ''
        ).strip()
        if not room_id:
            self._notice("该房间缺少可用的房间号", "warn")
            return

        cur = ent.get('cnt')
        cap = ent.get('cap')
        try:
            cur_n = int(cur) if cur is not None else -1
            cap_n = int(cap) if cap is not None else -1
        except Exception:
            cur_n = cap_n = -1
        if cur_n == 0:
            self._notice("房间当前没有在线玩家，房主可能不在房间内", "warn")
            return
        if cap_n > 0 and cur_n >= cap_n:
            self._notice("房间人数已满，请等待空位或选择其它房间", "warn")
            return

        # 机器人账号与房主相同：登录机器人可能把房主游戏挤下线，
        # 房间虽然还在列表里，但没人会回 TanNotifyServerReady。仅提示，不拦截。
        try:
            same_owner = int(self.entity_id) == int(ent.get('hid') or 0)
        except Exception:
            same_owner = False
        if same_owner:
            self._notice("机器人账号与房主账号相同，可能把房主挤下线；若进房失败请更换账号", "warn")

        need_password = bool(ent.get('need_password'))
        pwd = ''
        if need_password:
            pwd, ok = QInputDialog.getText(
                self, "房间密码", f"房间 {room_id} 需要密码：", QLineEdit.Password)
            if not ok:
                return
            pwd = str(pwd).strip()
            if not pwd:
                self._notice("该房间需要密码，密码不能为空", "warn")
                return
        # 不需要密码的房间直接启动，不再弹空密码框 —— 空密码会被 TanEnterRoom
        # 以 ErrorCode=14（密码错误）拒绝。

        btn.setEnabled(False)
        btn.setText("启动中...")
        self._tan_btn = btn
        self._tan_last_ent = ent
        self._tan_last_btn = btn
        self._set_status(f"正在获取本地联机房间信息：{room_id}", "info")
        self._log(f"正在获取本地联机房间信息：{room_id}")
        _eid, _tok = self._creds()
        w = TanJoinWorker(_eid, _tok, self.user_name, room_id, pwd)
        w.finished.connect(self._on_tan_info_ready)
        w.error.connect(self._on_tan_info_error)
        self._start_worker_direct(w)

    def _reset_tan_btn(self):
        btn = self._tan_btn
        self._tan_btn = None
        if btn:
            btn.setEnabled(True)
            btn.setText("启动")

    def _on_tan_info_ready(self, join_info, seed_b64, ticket_b64):
        self._reset_tan_btn()
        if not self.template or not self.entity_id or not self.token:
            return
        try:
            self._clear_client_quit()   # 清掉上次残留的退出标记，避免新进程秒退
            _eid, _tok = self._creds()
            proc = launch_tan_game(self.template, self.user_name, _eid, _tok,
                                   join_info, seed_b64, ticket_b64)
        except Exception as e:
            self._set_status(f"本地联机启动失败：{e}", "error")
            self._log(f"本地联机启动失败：{e}")
            return

        self.running_proc = proc
        self._tan_proc = proc
        self._tan_watch.start()
        self._show_game_running()
        self._set_status(f"本地联机已启动，正在进房（房间 {join_info['room_id']}）", "ok")
        self._log(f"本地联机进程已启动 (PID: {proc.pid})，房间 {join_info['room_id']}")

    def _on_tan_info_error(self, err):
        self._reset_tan_btn()
        _tan_status('launcher-error', err)
        self._set_status(f"本地联机信息获取失败：{err}", "error")
        self._log(f"本地联机信息获取失败：{err}")

    def _read_tan_result(self) -> Optional[Dict]:
        """读 C++ 写出的结构化结果（tan_lobby.result）。"""
        path = os.path.join(APP_DIR, 'tan_lobby.result')
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                return json.load(f)
        except Exception:
            return None

    def _tan_result_message(self, res: Optional[Dict]) -> str:
        """把 C++ 的结构化 outcome 翻译成用户提示（业务文案只在启动器）。"""
        if not res:
            return ''
        text = _TAN_OUTCOME_TEXT.get(str(res.get('outcome') or ''), '本地联机进房失败')
        err = str(res.get('error') or '').strip()
        if err:
            text += f'\n\n{err}'
        return text

    def _poll_tan_proc(self):
        proc = self._tan_proc
        if proc is None:
            self._tan_watch.stop()
            return
        rc = proc.poll()
        if rc is None:
            return
        self._tan_watch.stop()
        self._tan_proc = None
        if rc != 0:
            res = self._read_tan_result()
            msg = self._tan_result_message(res)
            if not msg:
                msg = f'Program.exe 退出码 {rc}'
            self._log(f'本地联机启动失败，退出码 {rc}：{msg}')
            # 密码错误属于业务判定：由启动器直接让用户重输密码并重试。
            if res and str(res.get('outcome') or '') == 'wrong_password':
                self._retry_tan_with_new_password()
            else:
                self._set_status(f'本地联机启动失败：{msg}', 'error')

    def _retry_tan_with_new_password(self):
        ent, btn = self._tan_last_ent, self._tan_last_btn
        if not ent or not btn:
            return
        self._set_status('房间密码错误，请重新输入密码', 'warn')
        self._log('房间密码错误，请重新输入密码后重试')
        self._do_tan_launch(ent, btn)

    # ---------- 建房（Tan Host） ----------
    def _on_host_click(self):
        # 已在运行 ⇒ 本按钮变成「停止建房」：写 tan_host.stop，C++ 收到后优雅关房。
        if self._host_proc is not None and self._host_proc.poll() is None:
            self._stop_tan_host()
            return
        if not self.entity_id or not self.token or not self.template:
            self._notice("请先登录", "warn")
            return
        if self.cmb_mode.currentText() != "本地联机":
            self._notice("请先把模式切换到「本地联机」再建房", "warn")
            return

        dlg = TanHostDialog(self)
        if dlg.exec() != QDialog.Accepted or not dlg.values:
            return
        vals = dlg.values
        bridge = bool(vals.get('bridge_host'))
        self.btn_host.setEnabled(False)
        self.btn_host.setText("建房中...")
        self._set_status("正在准备建房参数（选择传输服节点）...", "info")
        self._log(f"建房：房间名={vals['room_name'] or '(内置)'} 人数={vals['capacity']} "
                  f"版本={vals['game_version']} "
                  f"模式={('桥接 -> ' + vals['bridge_host'] + ':' + str(vals['bridge_port'])) if bridge else '普通（转服）'}"
                  + (f"，进入节奏={'手动开始转发' if vals.get('forward_mode') == 'manual' else ('等待 ' + str(vals.get('forward_delay_seconds') or 0) + ' 秒自动转发')}" if bridge else ""))
        _eid, _tok = self._creds()
        w = TanHostWorker(_eid, _tok, self.user_name,
                          vals['room_name'], vals['room_password'], vals['capacity'],
                          vals['game_version'],
                          bridge_host=vals.get('bridge_host') or '',
                          bridge_port=int(vals.get('bridge_port') or 0),
                          forward_delay_seconds=int(vals.get('forward_delay_seconds') or 0),
                          forward_mode=str(vals.get('forward_mode') or 'auto'))
        w.finished.connect(self._on_host_info_ready)
        w.error.connect(self._on_host_info_error)
        self._start_worker_direct(w)

    def _on_host_info_ready(self, host_info):
        if not self.template or not self.entity_id or not self.token:
            self._reset_host_btn()
            return
        try:
            proc = launch_tan_host(host_info)
        except Exception as e:
            self._reset_host_btn()
            self._set_status(f"建房启动失败：{e}", "error")
            self._log(f"建房启动失败：{e}")
            return
        self._host_proc = proc
        self._host_room_id = None
        self._host_last_status = None
        self._host_bridge_target = (
            f"{host_info.get('bridge_host')}:{host_info.get('bridge_port')}"
            if host_info.get('bridge_host') else '')
        self._host_fake_world_seconds = int(
            host_info.get('forward_delay_seconds',
                          host_info.get('fake_world_seconds', 0)) or 0)
        self._host_forward_manual = (str(host_info.get('forward_mode') or 'auto') == 'manual')
        self._host_watch.start()
        self.btn_host.setEnabled(True)
        self.btn_host.setText("停止建房")
        # 桥接模式下会话由目标服务器接管，本端发不出 Transfer，转服面板不可用。
        self.btn_transfer.setEnabled(not self._host_bridge_target)
        self.btn_transfer.setToolTip(
            "桥接模式下不支持转服（玩家已在目标服务器会话中）"
            if self._host_bridge_target else "自动转服开关 + 按玩家配置/单独转服")
        # 玩家控制与模式无关：断开/消息/发包在普通和桥接模式下都走本地会话通道。
        self.btn_control.setEnabled(True)
        self._set_status("正在创建房间（连接 Tan 传输服）...", "info")
        self._log(f"建房进程已启动 (PID: {proc.pid})，房主版本 {host_info.get('game_version')}")
        if self._host_bridge_target:
            self._log(f"桥接模式：玩家数据包将原样转发到 {self._host_bridge_target}")
        self._log("提示：房间以当前登录账号创建，请用其它账号在游戏客户端加入；"
                  "若客户端提示版本不同，请把建房版本改成客户端版本后重建")

    def _on_host_info_error(self, err):
        self._reset_host_btn()
        _tan_status('launcher-error', err)
        self._set_status(f"建房参数获取失败：{err}", "error")
        self._log(f"建房参数获取失败：{err}")

    def _reset_host_btn(self):
        self.btn_host.setEnabled(True)
        self.btn_host.setText("建房")
        self.btn_transfer.setEnabled(False)
        self.btn_transfer.setToolTip("自动转服开关 + 按玩家配置/单独转服")
        self.btn_control.setEnabled(False)

    def _read_host_result(self) -> Optional[Dict]:
        path = os.path.join(APP_DIR, 'tan_host.result')
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                return json.load(f)
        except Exception:
            return None

    def _read_host_status(self) -> Optional[Dict]:
        path = os.path.join(APP_DIR, 'tan_host.status')
        if not os.path.exists(path):
            return None
        try:
            with open(path, 'r', encoding='utf-8', errors='replace') as f:
                data = {}
                for line in f:
                    line = line.strip()
                    if '=' in line:
                        k, v = line.split('=', 1)
                        data[k] = v
                return data
        except Exception:
            return None

    def _stop_tan_host(self):
        if self._host_proc is None:
            return
        self._set_status("正在关闭本地联机房间...", "info")
        self._log("已请求关闭本地联机房间")
        try:
            _write_text_atomic(_app_path('tan_host.stop'), 'stop')
        except OSError as e:
            self._log(f"写入停止标记失败：{e}")

    def _on_transfer_click(self):
        """打开转服面板：自动转服开关 + 每玩家目标配置 + 单独转服。"""
        if self._host_proc is None or self._host_proc.poll() is not None:
            self._set_status("房间未在运行，无法配置转服", "warn")
            return
        if self._host_bridge_target:
            self._set_status("桥接模式下不支持转服（玩家已在目标服务器会话中）", "warn")
            return
        dlg = PlayerTransferDialog('', 19132, self)
        dlg.exec()   # 面板内所有改动都是实时保存，关闭即完成

    def _on_control_click(self):
        """打开玩家控制面板：断开单个/全部玩家、发送消息、发送原始包。"""
        if self._host_proc is None or self._host_proc.poll() is not None:
            self._set_status("房间未在运行，无法控制玩家", "warn")
            return
        dlg = PlayerControlDialog(self, self._host_bridge_target,
                                  self._host_fake_world_seconds,
                                  self._host_forward_manual)
        dlg.exec()

    def _poll_host_proc(self):
        proc = self._host_proc
        if proc is None:
            self._host_watch.stop()
            return

        # 1) 房间号（result 在 create 成功后立刻写一次，随后 hosting 再覆盖）
        res = self._read_host_result()
        if res and res.get('ok') and res.get('room_id'):
            rid = res.get('room_id')
            if self._host_room_id != rid:
                self._host_room_id = rid
                if self._host_bridge_target:
                    self._set_status(
                        f"本地联机房间已创建：房间号 {rid}，数据包原样转发到 {self._host_bridge_target}", "ok")
                else:
                    self._set_status(f"本地联机房间已创建：房间号 {rid}，等待玩家进入（请用其它账号加入）", "ok")
                self._log(f"本地联机房间已创建：房间号 {rid}"
                          f"（房主 NetherNetID {res.get('host_nethernet_id', '')}）")

        # 2) 转服事件（status 由 C++ 覆盖写当前阶段）
        st = self._read_host_status()
        if st and st.get('stage') == 'transfer-sent' and st.get('detail') != self._host_last_status:
            self._host_last_status = st.get('detail')
            self._set_status(f"已向玩家下发转服：{st.get('detail', '')}", "ok")
            self._log(f"已向玩家下发转服：{st.get('detail', '')}")

        # 3) 进程退出
        rc = proc.poll()
        if rc is None:
            return
        self._host_watch.stop()
        self._host_proc = None
        bridge_target = self._host_bridge_target
        self._host_bridge_target = ''
        self._host_fake_world_seconds = 0
        self._host_forward_manual = False
        self._reset_host_btn()
        res = self._read_host_result()
        if rc == 0 and (not res or res.get('ok')):
            self._set_status("本地联机房间已关闭", "info")
            self._log("本地联机房间已关闭" + (f"（桥接 -> {bridge_target}）" if bridge_target else ""))
        else:
            outcome = str((res or {}).get('outcome') or '')
            msg = _TAN_HOST_OUTCOME_TEXT.get(outcome) or f'建房进程退出码 {rc}'
            err = str((res or {}).get('error') or '').strip()
            if err and not _TAN_HOST_OUTCOME_TEXT.get(outcome):
                msg += f'：{err}'
            self._set_status(f"建房已结束：{msg}", "error")
            self._log(f"建房进程退出（{rc}）：{msg}")

    # ---------- 启动 ----------
    def _on_launch_click(self, ent, btn):
        if self._purchase_in_progress:
            self._notice("购买进行中，请稍候", "info")
            return
        if not ent:
            self._notice("房间数据缺失", "warn")
            return
        self._do_launch(ent, btn, skip_pwd_input=False, is_retry_after_purchase=False)

    def _do_launch(self, ent, btn, skip_pwd_input=False, is_retry_after_purchase=False):
        if not self.entity_id:
            self._notice("请先登录", "warn")
            return
        if self._game_alive():
            self._notice("已有游戏在运行，请先点「退出游戏」", "warn")
            return

        # 设置重试标志，用于错误处理
        self._is_retry_after_purchase = is_retry_after_purchase

        mode = self.cmb_mode.currentText()
        view = room_view(ent, mode)
        mode_key = "rental" if mode == MODE_RENTAL else "lobby"
        has_pwd = view['has_pwd']
        self._launch_ent = ent

        pwd = self._last_pwd if skip_pwd_input else ""

        if has_pwd:
            if not skip_pwd_input:
                pwd, ok = QInputDialog.getText(self, "输入密码", "该房间需要密码：", QLineEdit.Password)
                if not ok:
                    return
                if not pwd.strip():
                    self._notice("密码不能为空", "warn")
                    return
                self._last_pwd = pwd
            else:
                if not self._last_pwd:
                    self._notice("密码未保存，请手动输入", "warn")
                    return
                pwd = self._last_pwd

        server_id = ent.get('entity_id')
        if not server_id:
            self._notice("房间ID缺失", "warn")
            return

        btn.setEnabled(False)
        btn.setText("启动中...")
        self._set_status("正在启动游戏...", "info")
        self._log("正在启动...")
        self.btn_search.setEnabled(False)

        res_id = ent.get('res_id', '') if mode == "联机大厅" else ''
        _eid, _tok = self._creds()
        w = LaunchWorker(_eid, _tok, server_id, pwd, mode_key, self.template, self.user_name, res_id)
        w.finished.connect(lambda h, p, t: self._on_launch_done(h, p, t, btn))
        w.error.connect(lambda e: self._on_launch_error(e, btn))
        self._start_worker_direct(w)

    def _on_launch_done(self, host, port, srv_type, btn):
        try:
            ent = getattr(self, '_launch_ent', None)
            if not ent:
                raise RuntimeError("房间数据缺失")
            server_id = ent.get('entity_id')
            self._clear_client_quit()   # 清掉上次残留的退出标记，避免新进程秒退
            _eid, _tok = self._creds()
            proc = launch_game(self.template, self.user_name, _eid, _tok,
                            server_id, host, port, srv_type)
            self.running_proc = proc
            self._log(f"进程已启动 (PID: {proc.pid})，服务器 {host}:{port}")
            self._show_game_running()
            self._set_status(f"游戏已启动：{host}:{port}", "ok")
            # ---------- 新增：重置UI登录状态，强制重新登录 ----------
            # self._reset_ui_login_state()
        except Exception as e:
            self._on_launch_error(str(e), btn)
        finally:
            btn.setEnabled(True)
            btn.setText("启动")
            self.btn_search.setEnabled(True)
            self._is_retry_after_purchase = False

    # ---------- 错误处理（含购买逻辑） ----------
    def _on_launch_error(self, err, btn):
        # 如果是购买后重试仍然遇到 NEED_PURCHASE，说明购买可能尚未生效
        if err.startswith("NEED_PURCHASE|") and self._is_retry_after_purchase:
            self._notice("购买可能尚未生效，请稍后重试", "warn")
            btn.setEnabled(True)
            btn.setText("启动")
            self.btn_search.setEnabled(True)
            self._is_retry_after_purchase = False
            return

        if err.startswith("NEED_PURCHASE|"):
            res_id = err.split("|", 1)[1]
            ent = getattr(self, '_launch_ent', None)
            if not ent:
                self._notice("房间数据缺失", "warn")
                btn.setEnabled(True)
                btn.setText("启动")
                self.btn_search.setEnabled(True)
                return

            # 不再先问「是否立即购买」，直接查价；只在真正需要花钱时确认一次。
            self._purchase_in_progress = True
            self._pending_ent = ent
            self._pending_btn = btn
            self._set_status("正在查询资源价格...", "info")
            self._log("正在查询资源价格...")
            self.btn_search.setEnabled(False)

            _eid, _tok = self._creds()
            w = PriceCheckWorker(_eid, _tok, res_id)
            w.price_ready.connect(self._on_price_ready)
            w.error.connect(lambda e: self._on_purchase_error(e, btn))
            self._start_worker_direct(w)
            return

        self._set_status(f"启动失败：{err}", "error")
        self._log(f"启动失败：{err}")
        btn.setEnabled(True)
        btn.setText("启动")
        self.btn_search.setEnabled(True)
        self._is_retry_after_purchase = False

    def _on_price_ready(self, res_id, points, diamond):
        total_price = points + diamond
        if total_price == 0:
            self._notice("资源免费，正在购买...", "info")
            self._do_purchase(res_id)
        else:
            price_text = ""
            if points > 0:
                price_text += f"{points} 绿宝石"
            if diamond > 0:
                if price_text:
                    price_text += " + "
                price_text += f"{diamond} 钻石"
            reply = QMessageBox.question(self, "确认购买", f"该资源需要 {price_text}，是否确认购买？",
                                         QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
            if reply == QMessageBox.Yes:
                self._do_purchase(res_id)
            else:
                self._purchase_cancel("已取消购买")

    def _do_purchase(self, res_id):
        _eid, _tok = self._creds()
        w = PurchaseWorker(_eid, _tok, res_id)
        w.finished.connect(lambda success, msg: self._on_purchase_done(success, msg))
        w.error.connect(lambda e: self._on_purchase_error(e, self._pending_btn))
        self._start_worker_direct(w)

    def _on_purchase_done(self, success, msg):
        if success:
            self._set_status("购买成功，正在重新进入房间...", "ok")
            self._log("购买成功，等待重新进入房间...")
            if self._pending_ent and self._pending_btn:
                ent = self._pending_ent
                btn = self._pending_btn
                self._pending_ent = None
                self._pending_btn = None
                self._purchase_in_progress = False
                # 延迟后重试，并标记为购买后重试
                QTimer.singleShot(1000, lambda: self._do_launch(ent, btn, skip_pwd_input=True, is_retry_after_purchase=True))
            else:
                self._log("错误：缺少房间信息")
                self._purchase_cancel()
        else:
            self._set_status(f"购买失败：{msg}", "error")
            self._log(f"购买失败：{msg}")
            self._purchase_cancel()

    def _on_purchase_error(self, err, btn):
        self._set_status(f"购买出错：{err}", "error")
        self._log(f"购买出错：{err}")
        self._purchase_cancel()

    def _purchase_cancel(self, reason=""):
        if reason:
            self._notice(reason, "warn")
        if self._pending_btn:
            self._pending_btn.setEnabled(True)
            self._pending_btn.setText("启动")
            self._pending_btn = None
        self._pending_ent = None
        self._purchase_in_progress = False
        self.btn_search.setEnabled(True)
        self._is_retry_after_purchase = False

    # ---------- 辅助 ----------
    def _on_copy(self):
        selected = self.table.selectedItems()
        if not selected:
            self._notice("请选择房间", "warn")
            return
        row = selected[0].row()
        item = self.table.item(row, 0)
        if not item:
            return
        ent = item.data(Qt.UserRole)
        if not ent:
            return
        mode = self._table_mode or self.cmb_mode.currentText()
        if mode == "本地联机":
            name = str(ent.get('rid') or ent.get('name') or '')
        elif mode == "租赁服":
            name = ent.get('server_name', '')
        else:
            name = ent.get('res_name', '')
        if not name:
            self._notice("房间名称为空", "warn")
        else:
            QApplication.clipboard().setText(str(name))
            self._set_status(f"已复制：{name}", "ok")
            self._log("已复制房间号" if mode == "本地联机" else "已复制房间名")

    _STATUS_STYLE = {
        "info": "QLabel { color: #444; background: #efefef; border-radius: 4px; padding: 2px 8px; }",
        "ok": "QLabel { color: #1a6b3a; background: #e6f4ea; border-radius: 4px; padding: 2px 8px; }",
        "warn": "QLabel { color: #8a5a00; background: #fdf1dd; border-radius: 4px; padding: 2px 8px; }",
        "error": "QLabel { color: #a32020; background: #fbe6e6; border-radius: 4px; padding: 2px 8px; }",
    }

    def _set_status(self, text, level="info"):
        """底部内联状态条：单行展示并按级别着色，替代大部分弹窗。"""
        line = " ".join(str(text).split())
        self.lbl_status.setText(line)
        self.lbl_status.setToolTip(line)
        self.lbl_status.setStyleSheet(self._STATUS_STYLE.get(level, self._STATUS_STYLE["info"]))

    def _notice(self, text, level="info"):
        """需要同时留痕的提示：状态条 + 日志。"""
        self._set_status(text, level)
        self._log(text)

    def _log(self, msg):
        ts = datetime.datetime.now().strftime("%H:%M:%S")
        self.log_view.appendPlainText(f"[{ts}] {msg}")
        print(f"[{ts}] {msg}")

    # ---------- 线程管理 ----------
    def _start_worker(self, worker_cls, on_finish, on_error, *args, **kwargs):
        w = worker_cls(*args, **kwargs) if args or kwargs else worker_cls()
        self._start_worker_direct(w, on_finish, on_error)

    def _start_worker_direct(self, w, on_finish=None, on_error=None):
        if on_finish:
            w.finished.connect(on_finish, Qt.QueuedConnection)
        if on_error:
            w.error.connect(on_error, Qt.QueuedConnection)
        self.workers.append(w)

        # error 之后 Qt 仍可能再发一次 finished：用幂等移除，避免 ValueError
        # 打在控制台、也避免同一个 worker 被漏掉留在列表里。
        def _drop(_w=w):
            try:
                self.workers.remove(_w)
            except ValueError:
                pass

        w.finished.connect(_drop)
        w.error.connect(_drop)
        w.start()

    # ---------- 游戏进程（租赁服 / 联机大厅 / 本地联机加入） ----------
    def _game_alive(self) -> bool:
        """任一客户端进程是否还在跑。

        三条启动路径各自持有不同的句柄：租赁服 / 本地联机加入 -> running_proc，
        本地联机加入另存一份 -> _tan_proc，建房 -> _host_proc。只看 running_proc 会漏掉后两条。
        """
        for attr in ("running_proc", "_tan_proc", "_host_proc"):
            proc = getattr(self, attr, None)
            if proc is None:
                continue
            try:
                if proc.poll() is None:
                    return True
            except Exception:
                pass
        return False

    def _show_game_running(self):
        self.btn_stop_game.setVisible(True)
        if not self._game_watch.isActive():
            self._game_watch.start()

    def _reset_game_running(self):
        self._game_watch.stop()
        self.btn_stop_game.setVisible(False)

    def _poll_game_proc(self):
        """轮询游戏进程：用户从游戏内退出后复位「退出游戏」按钮。"""
        # 本地联机加入的失败提示由 _poll_tan_proc 负责，这里只复位按钮。
        if self._tan_proc is not None:
            if not self._game_alive():
                self._reset_game_running()
            return
        proc = self.running_proc
        if proc is None:
            self._reset_game_running()
            return
        rc = proc.poll()
        if rc is None:
            return
        self.running_proc = None
        self._reset_game_running()
        self._set_status(f"游戏进程已退出（{rc}）", "info")
        self._log(f"游戏进程已退出（{rc}）")

    def _clear_client_quit(self):
        try:
            os.remove(os.path.join(APP_DIR, 'client.quit'))
        except Exception:
            pass

    def _stop_game(self) -> bool:
        """写 client.quit 让游戏自己发 Disconnect(5) 后退出；超时才强杀。"""
        proc = self.running_proc
        if proc is None or proc.poll() is not None:
            self._clear_client_quit()
            self.running_proc = None
            self._tan_proc = None
            self._tan_watch.stop()
            self._reset_game_running()
            return False
        try:
            _write_text_atomic(_app_path('client.quit'), 'quit')
        except OSError as e:
            self._log(f"写入退出标记失败：{e}")
        try:
            proc.wait(timeout=6)
        except Exception:
            self._log("游戏未响应退出标记，强制结束进程")
            try:
                flags = getattr(subprocess, "CREATE_NO_WINDOW", 0)
                subprocess.run(["taskkill", "/PID", str(proc.pid)], timeout=5,
                               capture_output=True, creationflags=flags)
                proc.wait(timeout=3)
            except Exception:
                try:
                    proc.terminate()
                    proc.wait(timeout=3)
                except Exception:
                    pass
        ended = proc.poll() is not None
        self._clear_client_quit()
        self.running_proc = None
        self._tan_proc = None
        self._tan_watch.stop()
        self._reset_game_running()
        return ended

    def _on_stop_game_click(self):
        if not self._game_alive():
            self._notice("游戏未在运行", "info")
            self._reset_game_running()
            return
        reply = QMessageBox.question(self, "退出游戏", "确定关闭正在运行的游戏吗？",
                                     QMessageBox.Yes | QMessageBox.No, QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        self._set_status("正在关闭游戏...", "info")
        self._log("正在关闭游戏进程")
        ended = self._stop_game()
        if ended:
            self._set_status("游戏已关闭", "ok")
            self._log("游戏已关闭")
        else:
            self._set_status("游戏进程仍在退出中", "warn")

    def closeEvent(self, evt):
        # 退出启动器时一并关闭由本启动器拉起的游戏进程，避免残留。
        if self._game_alive():
            self._stop_game()
        # 先让建房进程优雅关房（写 tan_host.stop，等它自己收尾），避免留下僵尸房间。
        if self._host_proc is not None and self._host_proc.poll() is None:
            self._host_watch.stop()
            try:
                _write_text_atomic(_app_path('tan_host.stop'), 'stop')
                self._host_proc.wait(timeout=3)
            except Exception:
                try:
                    self._host_proc.terminate()
                except Exception:
                    pass
        for w in list(self.workers):
            if not w.isRunning():
                continue
            w.quit()
            # 登录/查房这类 worker 可能正卡在网络请求里，quit() 不保证立刻返回；
            # 有界等待后再 terminate，避免关窗口时启动器永远关不掉。
            if not w.wait(3000):
                w.terminate()
                w.wait(1000)
        evt.accept()
        QCoreApplication.quit()
        print("进程已退出")

if __name__ == "__main__":
    # 这里只报一行状态，**不**把文件里的凭据灌进任何登录态。
    # 那份文件在游戏没跑的时候就是上一次的残留，用它预填会让「点登录」走成登出分支。
    cached = read_client_auth(max_age=24 * 3600)
    if cached:
        print("[启动器] 发现上次客户端回传的凭据（eid=%s…），"
              "仅供参考；本次仍需重新登录"
              % (cached[0][:8],))
    if not os.path.exists(PROGRAM_EXE):
        print(f"[启动器] 未找到客户端：{PROGRAM_EXE}"
              "（启动器与 Program.exe 必须放在同一目录）")
    app = QApplication(sys.argv)
    app.setApplicationName("NTVector-Remastered Launcher")
    app.setApplicationDisplayName("NTVector-Remastered 启动器")
    win = MainWindow()
    win.show()
    sys.exit(app.exec())