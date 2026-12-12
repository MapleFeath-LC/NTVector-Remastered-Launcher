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
import base64
import os
import subprocess
import datetime
import time
import shutil
import shlex
import threading
from typing import Dict, Optional

import requests

import urllib3
urllib3.disable_warnings(urllib3.exceptions.InsecureRequestWarning)

import ntvector_core
from ntvector_core import (
    AUTH_SERVER_URL, hex_to_b64, md5_16,
    _with_retry,
    load_auth, do_login, do_loginOut, fetch_user,
    search_rental, enter_rental, search_lobby, enter_lobby_room,
    leave_lobby_room, get_lobby_game,
    get_item_detail, purchase_item, poll_purchase_result,
)

# Android / Termux 客户端版本与桌面版不同，搜索房间按本版版本号发送。
GAME_VERSION = "1.21.120"
PROTOCOL = "860"
ntvector_core.set_base_dir(os.path.dirname(os.path.abspath(__file__)))
ntvector_core.set_client_version(GAME_VERSION, PROTOCOL)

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