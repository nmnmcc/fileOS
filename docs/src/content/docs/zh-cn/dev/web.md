---
title: "fileos.app：怎样构建"
description: fileos.app 的工具；WebAssembly 模块 fileos-web，它有简单的 extern "C" 接口和 CBOR；fileos-wire 的 TypeScript 孪生实现；以及每次都得到相同哈希的构建。
---

:::note[状态：刚开始]
本页说明今天已经实现的部分：工具、带有第一批操作的 crate `fileos-web`，以及 `fileos-wire` 的 TypeScript 孪生实现。还没有给人用的页面。fileos.app 的用途见[自托管](../selfhost/#fileosapp-是什么)。
:::

## 组成部分

fileos.app 是一个静态网页，分两部分：

| 部分 | 位置                 | 是什么                                                                                                     |
| ---- | -------------------- | ---------------------------------------------------------------------------------------------------------- |
| 页面 | `web/`               | TypeScript，用 esbuild 打包。它持有 WebRTC 线路、各个页面，以及（以后的）Service Worker                    |
| 模块 | `crates/fileos-web/` | Rust，为 `wasm32-unknown-unknown` 构建。负责必须和节点上完全一样的工作：线路上的字节，以及证明和记录的检查 |

模块只使用可移植的 crate `fileos-core`、`fileos-wire` 和 `fileos-id`，不用别的。它没有 wasm-bindgen、js-sys 或 web-sys，也没有自己的过程宏。有两个过程宏通过 `fileos-core` 和 `fileos-id` 进来，和每个原生构建一样：`serde_derive`，以及 `constant_time_eq` 构建脚本用的 `rustversion`。它们在构建的机器上运行，不在模块里。它不在 `default-members` 里，所以不计入原生构建的预算。

## 命令

| 命令          | 作用                                                                                   |
| ------------- | -------------------------------------------------------------------------------------- |
| `web`         | 把模块和打包结果构建到 `target/web/`，并打印每个文件的 sha256                          |
| `web --twice` | 再构建两次，每次用一个新的空 target 目录；只要有一个哈希不同就失败                     |
| `check`       | 和其他检查一起运行：在 `web/` 里运行 `npm ci`、`web --twice`、`tsc --noEmit` 和 vitest |

工具是 TypeScript、esbuild 和 vitest，版本在 `web/package.json` 里固定。`npm ci` 从 `web/package-lock.json` 取得它们及其依赖。Node.js 来自 devenv。`web/test/wasm.test.ts` 的测试从 `target/web/` 加载模块，所以运行 vitest 之前先运行 `web`。

## 模块的接口

模块没有导入。它导出自己的 `memory` 和三个函数：

| 函数                                                 | 作用                                                                     |
| ---------------------------------------------------- | ------------------------------------------------------------------------ |
| `fos_alloc(len: u32) -> *mut u8`                     | 分配 `len` 字节的空间，内容为 0。没有空间时返回 0（null）                |
| `fos_free(ptr: *mut u8, len: u32)`                   | 归还 `fos_alloc` 分配的空间，或 `fos_call` 的回答，带上它的长度          |
| `fos_call(op: u32, ptr: *const u8, len: u32) -> u64` | 用 `ptr` 处的 CBOR 输入运行一个操作。返回 CBOR 回答的 `ptr << 32 \| len` |

页面把输入放进 `fos_alloc` 分配的空间，调用 `fos_call`，读出回答，然后把两块空间都释放。JavaScript 把 `u64` 看作有符号的 `BigInt`。调用期间内存可能增长，所以调用之后页面要重新取 `memory.buffer` 的视图。`web/src/wasm.ts` 做了这一切。

回答是只有一个键的 map：`{ "ok": value }` 或 `{ "err": text }`。错误的输入得到 `err`，绝不会 panic。模块没有时钟，也没有随机数：时间来自输入，即 `now`，单位是自 1970 年起的毫秒。

CBOR 是 RFC 8949 的一个小子集，在 Rust（`fileos_web::cbor`）和 TypeScript（`web/src/cbor.ts`）里相同：整数、字节串、文本、数组、键为文本的 map、`true`、`false` 和 `null`。每个长度都明确给出，每个数字都用最短形式，map 里没有重复的键。标签、浮点数和其他简单值都会被拒绝。所以每个值只有一种形式。

### 操作

编号只增不减：操作不会被拿掉，也不会改变含义。表里没有的字段会被拒绝，所以写错名字的字段不会被悄悄忽略。值为 `null` 的字段等于没有这个字段。

| 编号 | 名称             | 输入                                                                           | `ok`                                                                                             |
| ---- | ---------------- | ------------------------------------------------------------------------------ | ------------------------------------------------------------------------------------------------ |
| 1    | `WIRE_ENCODE`    | 一个帧                                                                         | 它的字节                                                                                         |
| 2    | `WIRE_DECODE`    | 一个帧的字节                                                                   | 这个帧                                                                                           |
| 3    | `CONTROL_ENCODE` | 通道 0 上的一条消息                                                            | 它的字节                                                                                         |
| 4    | `CONTROL_DECODE` | 通道 0 上一条消息的字节                                                        | 这条消息                                                                                         |
| 5    | `HELLO_BYTES`    | `kind`（1 节点、2 设备、3 会话）、`local`、`remote`、`challenge`（各 32 字节） | `to_sign`、`to_check`                                                                            |
| 6    | `PROOF_CHECK`    | `payload`（信令载荷）或 `proof`（指纹证明）、`now`、`node`、`sdp`              | 用 `payload`：`node`（或 null）、`kind`、`sdp`；用 `proof`：`node`、`sha256`、`ufrag`、`expires` |
| 7    | `RECORD_OPEN`    | `record`（它的字节）、`did`、`period`、`now`                                   | `did`、`node`、`seq`、`expires`、`addrs`、`cert`、`address`、`ops`                               |

- **帧和消息**（操作 1 到 4）的形式就是 `crates/fileos-wire/vectors.json` 里的形式，只是用字节串代替十六进制：例如 `{ "Head": { "method", "target", "service", "headers" } }`、`"End"`、`{ "Hello": null }` 和 `"Welcome"`。`fileos-wire` 的规则在两个方向上都成立，错误文本就是 `WireError` 的文本。
- **hello**（操作 5）：`fileos-wire` 的 `Line::to_sign` 和 `Line::to_check`。页面用自己的 WebCrypto 设备密钥（节点已经认识的密钥）签名 `to_sign`，然后在通道 0 上发送 hello。这个证明绑定到这条线路的 DTLS 指纹。
- **证明**（操作 6）：给出 `payload`（一个 `SignalPayload` 的字节）时，运行 `SignalPayload::check(now)`。answer 必须带有绑定到其 ICE 用户名的证明，SDP 也必须有那个指纹。给出 `node` 时，被证明的节点必须就是它。给出 `proof`（一个 `FingerprintProof` 的字节）时，运行 `FingerprintProof::check(node, now)`；给出 `sdp` 时还运行 `check_sdp`。页面在把对端的 SDP 交给 `setRemoteDescription` 之前运行它。
- **记录**（操作 7）：`fileos_id::rendezvous` 的 `Record::open`。`cert`、`address` 和 `ops` 是记录内容的字节。证书还没有用 DID 日志检查：那是查找（look）的工作，以后再做。

## fileos-wire 的 TypeScript 孪生实现

`web/src/wire.ts` 是 TypeScript 版的 `fileos-wire`：通道编号；字节和错误文本都相同的帧和控制消息；hello 的字节（`Line`）；额度（`Window`）；以及分片的消息（`Split`、`Join`）。页面在线路上使用它，所以不必为每个帧调用模块。

测试让两者保持一致：

- `web/test/wire.test.ts` 检查 `vectors.json` 里的每个向量（包括错误的），并用 WebCrypto 检查其中 hello 的签名。
- `web/test/wasm.test.ts` 把相同的字节（每个向量，以及从固定种子生成的 4000 个修改过的和随机的字节）交给孪生实现和模块，要求得到相同的帧，或相同的拒绝和相同的文本。

## 每次得到相同字节的构建

打开 fileos.app 的人必须信任项目提供的代码。所以构建每次都必须得到相同的字节，哈希可以公开并被检查（见[自托管](../selfhost/#尚未决定)）。

- 根 `Cargo.toml` 里的 `web` profile：release，加上 `lto`、`codegen-units = 1`、`panic = "abort"` 和 `opt-level = "z"`。
- `web` 用 `--remap-path-prefix` 去掉本机路径：cargo home 变成 `/cargo`，标准库源码变成 `/rustc/<commit>`，仓库变成 `/fileos`，target 目录变成 `/target`。它把构建的所有部分都放在 target 目录里，即使 cargo 配置把 `build-dir` 设在别处。
- esbuild 的输出里没有时间和路径。打包结果是压缩过的 ES2022 模块，没有 source map。
- `web --twice` 在新的空目录（路径不同）里再构建两次，比较模块和打包结果的 sha256。`check` 会运行它。

哈希取决于 Rust 工具链（`rust-toolchain.toml`）、`Cargo.lock` 和 `web/package-lock.json`。Linux 上的构建是否和 macOS 上的得到相同哈希，还没有检查。

用 Rust 1.100.0 测得的大小（模块，单位是字节）：

| `opt-level`     | 原始大小 | gzip -9 |
| --------------- | -------- | ------- |
| `"z"`（采用的） | 284,062  | 104,949 |
| `"s"`           | 290,915  | 105,596 |
| `2`             | 313,354  | 117,777 |
| `3`             | 318,849  | 118,961 |

## 以后的工作

- **连接：** 顶层页面找到权威节点（通过 rendezvous 查找的操作 `LOOK_STEP`），用 WebRTC-direct 连到 rendezvous，发送 offer，用 `PROOF_CHECK` 检查 answer 里的证明，打开固定通道，并用设备密钥签名的 hello 说明自己是谁。
- **Service Worker 路由：** 每个服务 origin 有自己的 Service Worker，把请求作为交换的帧通过线路发送。服务的页面里什么都不改。
- **服务 origin：** `<app>--<family>.<app domain>`，在不是 fileos.app 的域名上。服务 origin 的顶层页面是一个小的 fileOS 页面，持有自己的 WebRTC 线路；服务的页面在同 origin 的 iframe 里，Service Worker 通过 `MessagePort` 使用这条线路。见[每个 App 一个 origin](../selfhost/#每个-app-一个-origin)。
- **文件：** 模块里的数据层（`fileos-tree`）客户端，带新的操作，以及离线修改的队列。
