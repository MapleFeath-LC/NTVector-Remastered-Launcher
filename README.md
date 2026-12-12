# NTVector-Remastered Launcher

[NTVector-Remastered](https://github.com/MapleFeath-LC/NTVector-Remastered) 客户端（C++ 底层 + Python 3 插件运行时）的图形启动器。
用网易账号登录、选服/找房、按正确参数拉起 `Program.exe`，并负责本地联机（Tan Lobby）的开房与房间管理。

## 功能

- **三种进入方式**：租赁服、联机大厅、本地联机（Tan Lobby）
- **登录**：读 `sauth.json` + `auth_template.json` 走网易 g79 认证接口，拿到 `entity_id` / `token` 后启动客户端；
  客户端运行中会通过 `client_auth.json` 回传轮换后的最新 token，重连时优先用它
- **服务器列表与搜索**：按名称查租赁服 / 联机大厅房间，带密码房直接输密码进入
- **搜索响应解析**：区分「真的没搜到」「被服务器限速」「凭证/参数错误」「网络/5xx」；
  `code != 0` 不再被当成空结果，限速会按 `Retry-After`（无则 2s）退避重试一次，
  仍失败时保留上一次结果并在状态栏说明原因
- **本地联机建房**：房间名 / 密码 / 人数 / 版本，两种会话模式
  - 普通转服：客人进房后按房主指令转服
  - 桥接模式：每个客人的数据包原样转发到局域网 Bedrock 服务器（含自动/手动开始转发）
- **房主控制**：在线玩家列表、单玩家转服/重连、踢人、向客人发包
- **租赁服**：价格查询与购买流程
- **Termux/Android 版**：`start_termux.py`（同类功能的无 GUI/终端形态）

启动器与客户端之间通过工作目录里的一组 `tan_host.*` 现场文件通信（先写 `.tmp` 再 `os.replace`，避免客户端读到半截 JSON）。

## 快速开始（Windows）

```bat
py -m pip install -r requirements.txt
:: 把你的登录凭据放进 sauth.json（格式见 auth_template.json 的说明）
py start.py
```

也可以直接双击 `START_LAUNCHER.bat`（内容就是 `py start.py`）。

`Program.exe` 需要和启动器放在**同一个目录**——启动器按自身所在目录解析 `Program.exe`、皮肤和各类现场 JSON，
不受启动时 `cwd` 影响，因此从快捷方式或任意终端目录启动都能正常工作。

## 目录说明

| 文件 | 用途 |
| --- | --- |
| `start.py` | 主启动器（PySide6 GUI），只保留界面 / 平台逻辑 |
| `start_termux.py` | Termux / Android 版启动器，复用同一套底层 |
| `ntvector_core.py` | 共享底层：协议常量、加解密、令牌、错误分类、HTTP 封装、账号 / 房间 / 购买接口 |
| `START_LAUNCHER.bat` | Windows 一键启动 |
| `auth_template.json` | 认证请求模板（引擎版本、patch、设备信息占位） |
| `message.json` | 客户端协议版本与 patch 校验值 |
| `Config.ini` | 客户端协议参数（`protocol=819` / `gameVersion` / 资源哈希） |
| `launcher_cfg.json` | 启动器自身设置（默认进入模式、建房表单记忆） |
| `client_cfg.json` | 客户端启动方式（0=脚本直连，1=走 MCP） |
| `config.example.json` | 客户端配置模板（**不含任何凭据**，复制成 `config.json` 后填自己的） |
| `model.json` / `steve.png` / `skin.png` | 默认皮肤模型与贴图 |

## 安全提醒

下面这些文件**由运行时生成、含账号凭据，已写进 `.gitignore`，不要提交也不要外发**：

- `sauth.json`（登录 session）
- `client_auth.json`（轮换后的 token / entity_id）
- `config.json`（含 `VictorToken`、`PeUdid`、`SauthJson`）
- 各类 `*.log`、`tan_host.*`、`vector-log-*.txt`

仓库里的 `config.example.json` 是把这些字段清空后的骨架，方便对照结构。

## 依赖

- Python 3.9+
- `PySide6`（GUI）、`requests`（HTTP）、`pycryptodome`（认证与转服加密）

## 许可

MIT，见 [LICENSE](LICENSE)。Copyright (c) 2026 MapleFeath-LC
