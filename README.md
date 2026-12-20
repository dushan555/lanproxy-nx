# lanproxy-nx

Switch homebrew 的局域网出口：所有 homebrew 的 TCP 连接自动经局域网 SOCKS5
代理（例如 PC/Mac 上的 Clash/mihomo 混合端口）出去，不用 Tailscale、不用
每个 app 单独配代理。

原理：Atmosphère sysmodule MITM homebrew 的 bsd:u/bsd:s。`connect()` 到
非局域网目标时，真实 socket 改连代理并内联完成 SOCKS5 握手，之后就是普通
真实 socket，send/recv/poll/TLS 全部原样。局域网/回环/组播/广播/私有网段
直连（Moonlight、FTP 不受影响）。UDP 直连（MVP 限制）。

派生自 [tailscale-nx](https://github.com/UnderwaterOverground/tailscale-nx)
（GPL-2.0）：homebrew/forwarder session 判定、MITM server 脚手架、克隆
backend session 来自其 bsd_mitm；引擎层换成 connect 时 SOCKS5 重定向。
Program ID `4200000000004C50`。注意：sm 对 bsd 服务只允许一个 MITM，
**不能与 tailscale-nx 同时启用**（后注册的会失败并在日志里说明）；二选一，
或把另一个的 boot2 flag 删掉。

## 安装

1. PC/Mac 的 Clash/mihomo 开「允许局域网连接」，记下局域网 IP 和混合端口
   （如 `192.168.1.10:7897`）。
2. zip 解压覆盖 SD 卡根目录（sysmodule + overlay + config 示例）。
3. 把 `config/lanproxy-nx/config.ini.example` 改名为 `config.ini`，填
   `proxy=<局域网IP>:<端口>`。
4. 重启 Switch。Ultrahand/Tesla overlay 里打开 LanProxy 看状态和开关。

## 配置 `config/lanproxy-nx/config.ini`

```ini
proxy=192.168.1.10:7897
enabled=on
```

- `enabled=off`：开机不捕获（overlay 里可临时打开，重启恢复配置值）。
- 运行时改代理：overlay 里 Proxy 行按 A 进内置编辑页（系统键盘在
  overlay 里打不开）。左右选字段（IP 四段+端口），上下 ±1（长按
  连发加速），ZL/ZR 端口 ∓/±100，X/Y 端口 ∓/±1000，A 保存、
  B 取消。预填当前值，未配置时从 192.168.1.1:7897 起步。保存后
  立即生效并写回本文件的 `proxy=` 行（其他行保留），不用拔卡
  不用重启。
- `config/lanproxy-nx/disabled` 文件存在时 sysmodule 开机直接退出（急停）。

## 回滚

删掉 SD 卡 `atmosphere/contents/4200000000004C50/` 和
`switch/.overlays/lanproxy-nx.ovl`，重启即完全移除。不改系统文件。

## 限制（MVP）

- 只覆盖 homebrew TCP；系统流量（eShop）和游戏 UDP 不走代理。
- UDP 直连；DNS 走系统解析（解析出的 IP 再经代理连接，Clash 域名规则/
  fake-ip 不生效）。
- 代理不可达时连接直接失败（不回退直连，避免流量悄悄绕过代理），
  overlay 关闭捕获即恢复直连。
- 日志：`config/lanproxy-nx/sysmodule.log`。

## 构建

```sh
git submodule update --init
make docker-image   # devkitA64 + 固定版本 libnx
make release        # dist/lanproxy-nx-<version>.zip
make host-test      # SOCKS5 握手 + 目标分类 host 测试
```

License: GPL-2.0（见 LICENSE），第三方声明见 THIRD_PARTY_NOTICES.md。
