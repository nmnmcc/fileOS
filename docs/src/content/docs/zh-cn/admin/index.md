---
title: 运行节点
description: 构建 fileOS，创建并运行一个节点，再把它连接到其他节点。
---

:::caution[原型]
fileOS 还是原型。数据格式在不同版本之间还会改变。
:::

## 构建

在仓库中，使用 devenv shell（里面有所有工具）：

```sh
cargo build --release -p fileos   # 程序：target/release/fileos
apps                           # App：target/apps/*.app
```

发布包里也是同样的文件：`fileos` 程序和 `apps/` 文件夹。

## 创建节点

```sh
fileos node init
```

这会创建数据目录（默认是 `~/.fileos`，可以用 `--dir` 或 `FILEOS_DIR` 修改）、节点密钥和它的家空间。其他空间挂载在家空间中，例如 `/photos`。

## 运行

```sh
fileos node run
```

这会启动网络、App 和网关。网关是节点的 HTTP 前端，只在本机（`127.0.0.1` 和 `::1`，端口 7341）上监听：`http://fileos.localhost:7341/` 是内核，`http://<app-id>.localhost:7341/` 是某个 App。其他 `fileos` 命令使用内核 API，需要数据目录里 `gateway.token` 中的令牌。`fileos curl` 带着这个令牌运行 curl，例如 `fileos curl /v0/status`。

| 选项            | 作用                                             |
| --------------- | ------------------------------------------------ |
| `--listen ADDR` | 监听的 libp2p 地址（默认：在所有地址上监听 TCP） |
| `--peer ADDR`   | 启动时连接的节点                                 |
| `--port PORT`   | 网关的端口（默认 7341；0 表示任意空闲端口）      |
| `--no-mdns`     | 不在家庭网络中寻找节点                           |

`fileos node status` 显示节点密钥、监听地址（带 `/p2p/…`，可以直接给另一个节点）、对端和空间。

## 连接两个节点

在家庭网络中，节点通过 mDNS 互相发现。在其他地方，把一个节点的地址告诉另一个节点：

```sh
fileos node connect /ip4/192.0.2.10/tcp/4001/p2p/12D3KooW…
```

地址必须以 `/p2p/…` 结尾，它说明那里是哪个节点，这样其他节点无法冒充它应答。

网络使用 [libp2p](https://libp2p.io)：TCP 加 Noise 和 Yamux、中继和打洞。没有 DHT：节点只和你让它连接的节点通信，也只把空间发给有保存授权的节点（对整个空间有 `data.keep` 或 `files.read`）。

如果一个节点常在线，比如 VPS 或家里的盒子，告诉它：`fileos node always-on yes`。这样默认情况下，它会先于其他节点处理用户的 App 的工作（文件变更和定时任务）。

## 担任会合节点

会合节点保存小的、加密的地址记录，让人们能找到一个身份的节点。默认情况下，节点只为自己的身份和它信任的节点做这件事。有公网地址的节点可以为所有人做：

```sh
fileos node run --listen /ip4/0.0.0.0/tcp/4001 --rendezvous everyone \
  --rendezvous-records 1000000
```

记录只保存在内存中（每条约 2 KiB，DID 日志长的身份更多），每个名字和每个 IP 地址都有限额。人们用 `fileos identity add-rendezvous <地址>` 把它加到自己的身份里。给他们的地址末尾要带 `/p2p/<peer ID>`（`fileos node status` 的 `listen` 行里有它），这样别的节点无法冒充它应答。`--rendezvous off` 关闭这个功能。

## 数据目录

```text
node.key          节点密钥（请保密）
identity-*.key    身份的密钥，只在持有它们的节点上
home              家空间的 ID
content/          内容：块和块列表，按哈希命名
spaces/*.log      每个空间最近一个检查点的快照和签名记录
local/*.cbor      本节点数据的小文件
local/*.watch     App 的每个 watch 处理到的位置
local/cache/      每个 App 只保存在本节点上的缓存文件
gateway.token     网关令牌
```

在节点停止时复制这个目录，就是一份完整的备份。节点启动时会重新读取每条日志，并检查每一条记录。

## 磁盘空间

节点在自己拥有的空间达到 1000 条记录后做一个检查点，然后丢掉它之前的记录。旧版本随时间变稀疏：一天内每小时一个，30 天内每天一个，一年内每周一个。删除的文件保留 30 天。`fileos space checkpoint <path>` 可以立即做一个检查点。

## 出问题时

- **空间没有同步过来。** 确认节点已经连接（`fileos node status` 会列出对端），并且空间的主人给了你的节点密钥保存它的授权（`fileos space grant /photos <key> read`）。
- **写入没有到另一个节点。** 节点任何时候都能写，离线时也能；重新连接后会把写入发出去。
- **`fileos node status` 里有 “entries have no effect”。** 有些记录不被允许：例如它们和访问被收回同时发生。`fileos space grants <path>` 会列出授权。
- **需要更多信息。** 用 `RUST_LOG=debug fileos node run` 运行节点。
