---
title: 编写 App
description: 接口、SDK、.app 文件和 manifest。
---

:::note[接下来]
本页是现在的 App 接口。App 看到的是自己的视图，而不是真实路径（见[模型](../access/)），它们是被 `fetch`、`watch` 和 `schedule` 事件唤醒的 Worker（见 [App 作为 Worker](../workers/)）。接口只会增加新东西：今天写的 App 会继续工作。
:::

App 是 WebAssembly 组件。内核用 [wasmtime](https://wasmtime.dev) 运行它们。它们只通过 [`wit/fileos.wit`](https://github.com/nmnmcc/fileOS/blob/main/wit/fileos.wit) 里的接口和内核通信。

## App

App 是 `app` world 的组件。

| 内核提供（导入）          | 作用                                                                         |
| ------------------------- | ---------------------------------------------------------------------------- |
| `wasi:filesystem`         | 把 App 的视图作为标准文件：一个预打开目录 `/`；`/cache` 下是缓存文件         |
| `log`                     | 写入节点状态和日志的消息                                                     |
| `wasi:clocks/wall-clock`  | 时间，用于按时间排序的名字                                                   |
| `access`                  | `ask`：通过选择器请用户给一个文件或文件夹；`share`：把一个文件交给另一个 App |
| `wasi:cli`、`wasi:random` | 标准库需要的部分：没有参数、没有环境变量，标准流不输出到任何地方             |

| App 提供（导出）                    | 内核什么时候调用                                                |
| ----------------------------------- | --------------------------------------------------------------- |
| `wasi:http/incoming-handler.handle` | 有发给这个 App 的 origin 的 HTTP 请求时；定时任务；watch 的变化 |

每件事只有一种做法：文件通过 `wasi:filesystem`，每个事件（请求、定时任务、watch 的变化）都是一个 HTTP 请求。

每次文件调用都使用 **App 自己的密钥**，这个密钥由节点从自己的密钥派生出来。每次调用 App 都有 fuel 和内存的限制。

**路径在 App 的视图中**，而不是节点上的路径：

- manifest 中的每项权限，都挂载在视图中 manifest 给出的路径上：照片 App 申请 `/photos`，看到的就是 `/photos`。
- 用户可以在运行时授予更多（`fileos app grant`）；它出现在 `/granted/<handle>/`，或者用户选的名字下。用户也可以让一个名字指向别的地方：App 的 `/photos` 可以是挂载在 `/pictures` 的空间。App 永远看不到一个挂载的真实位置。
- `/cache` 是 App 的**缓存文件**（见下文）。
- 其他所有路径都在 App 的**私有数据**中：一个由 App 密钥拥有的空间，没有授权时，别的 App 和任何人都读不到。
- watch 给出的也是视图中的路径。

内核按 App 密钥在路径所代表的空间中的授权检查每一次调用。

App 之间只通过文件协作：一个 App 写，另一个 App 监听。

数据放在文件里，记录放在小文件里：聊天是一个目录，每条消息一个文件，文件名按时间排序且永不重复（chat App 用时间加哈希）。这样两个人可以在不同节点上同时写，什么都不会丢。两个节点同时修改同一个文件时，两个版本都会保留；读取时给出最新的那个。见 [App 数据的最佳实践](../app-data/)。

一个小 App，使用 `apps/fileos-app` 里的 Rust SDK。它的 watch `sizes` 发来 `/photos` 中的变化，它把每个文件的大小保存在一个缓存文件里：

```rust
use fileos_app::app::exports::wasi::http::incoming_handler::Guest as Http;
use fileos_app::app::wasi::http::types::{IncomingRequest, ResponseOutparam};
use fileos_app::http::{Request, Response};

struct Sizes;

impl Http for Sizes {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        fileos_app::http::serve(request, out, route);
    }
}

fn route(req: &Request) -> Response {
    if let Some(batch) = fileos_app::watch::parse(req) {
        for change in &batch.changes {
            let note = format!("/cache/sizes{}", change.path);
            match std::fs::read(&change.path) {
                Ok(bytes) => std::fs::write(&note, bytes.len().to_string()).unwrap_or(()),
                Err(_) => std::fs::remove_file(&note).unwrap_or(()),
            }
        }
        return Response::text(200, "done\n");
    }
    Response::text(404, "not found\n")
}

fileos_app::app::export_app!(Sizes);
```

### 用标准库访问文件

把 App 编译成 `wasm32-wasip2`，语言的标准库就能通过 `wasi:filesystem` 访问 App 的视图。内核给出一个预打开目录 `/`，所以 `std::fs::read("/photos/a.jpg")` 读的是视图中 `/photos/a.jpg` 这个文件，内核检查每个调用：

```rust
std::fs::write("/photos/cat.png", &bytes)?;      // 需要 files.create 或 files.change
for entry in std::fs::read_dir("/photos")? { /* ... */ }
std::fs::rename("/photos/cat.png", "/photos/best/cat.png")?; // 文件保留它的 ID
std::fs::remove_file("/photos/old.png")?;
```

- **写入在 App 关闭或同步文件时产生一个新版本**，和浏览器 File System Access API 的 `createWritable` 一样。在那之前，别人看到的仍是旧版本。如果实例先停止了（trap，或者 fuel、时间用完），改动会被丢弃：不会留下写了一半的文件。
- **错误。** 以写方式打开文件时，内核会检查权限，并检查节点现在能不能在那里写，所以大部分错误会早早出现。关闭文件不返回错误（错误写进日志），所以要确认时请调用 `File::sync_all`，photos 和 chat App 就是这样做的。“Permission denied”是内核说“不行”。“Resource busy”表示节点还不能在那里写，因为空间的密钥还没到：稍后再试（HTTP App 可以回答 503 并带上 `Retry-After`）。
- **`rename`** 保留文件的 ID。它需要删除旧名字的权限，以及建立新名字的权限（如果新名字已有文件，还需要删除它的权限）。内核先检查所有权限，所以不允许的重命名什么也不会改变。
- **目录是名字的前缀。** `create_dir` 会成功，但什么也不保存；目录里有了文件，目录才存在。
- 没有链接，时间由内核设置。打开的文件放在内存里。一个实例所有打开的文件加起来最多占 256 MiB（每个句柄一份），一个实例最多同时打开 256 个文件。

photos 和 chat 两个 App 的所有文件都用 `std::fs` 读写。

### 缓存文件

App 可以重新生成的数据，例如索引或缩略图，放进**缓存文件**：它视图中 `/cache` 下的文件。它们和其他文件一样使用（`std::fs::write("/cache/index.db", …)`），区别是：

- 它们只在本节点上。它们不同步，没有版本，任何 watch 都看不到它们。这个人的每个节点各自生成自己的。
- 它们计入 App 在这个节点上的**缓存预算**：节点没有另外设定时是 256 MiB（`Node::set_cache_budget`）。一次写入超过预算时，内核删除最久没有用过的缓存文件，直到缓存回到预算之内。比预算还大的文件不会写入。每个文件按整数个 4 KiB 的块计算，所以很多小文件或空文件也会占满预算。
- 内核可以随时删除它们，所以 App 没有它们也必须能工作。
- 不需要权限：只有 App 自己看得到自己的缓存。

`/cache` 这个名字专门留给缓存文件：任何挂载都不能用它。

### HTTP

每个 App 都用标准的 `wasi:http`（WASI 0.2）为自己的 origin `http://<app-id>.localhost:7341/` 提供 HTTP 服务，`fileos app install` 会打印这个地址。每个请求的 URL 都带有这个 origin 的 scheme 和主机，以及网关的端口，所以 App 可以用它拼出完整的 URL。每个请求都使用一个新的 App 实例，有 fuel、内存和时间（30 秒）的限制。内核会删掉请求里的 `cookie`、`authorization` 和 `fileos-user` 头，有人登录时加上带有这个人 DID 的 `fileos-user`，并删掉回应里的 `set-cookie`。App 没有自己的 socket 或外发 HTTP。它的文件就是它的视图，通过 `wasi:filesystem` 访问。

SDK 会替你读取请求、写出回应：

```rust
use fileos_app::app::exports::wasi::http::incoming_handler::Guest as Http;
use fileos_app::app::wasi::http::types::{IncomingRequest, ResponseOutparam};
use fileos_app::http::Response;

impl Http for Sizes {
    fn handle(request: IncomingRequest, out: ResponseOutparam) {
        fileos_app::http::serve(request, out, |req| {
            Response::text(200, format!("hello, {}", req.user().unwrap_or("no one")))
        });
    }
}
```

理由见架构中的 “HTTP 与浏览器”。

## .app 文件

App 以 `.app` 文件夹的形式编写：

```text
Photos.app/
  manifest.toml        App 是什么、申请什么权限
  bin/app.wasm         组件
  resources/locales/   给人看的文字：en-us.toml、zh-cn.toml
```

```toml
id = "photos"
name = "Photos"
kind = "app"
version = "0.1.0"
build = 1
requires = "fileos:app@0.1.0"
main = "bin/app.wasm"

[[permissions]]           # 安装时授予 App 的密钥
path = "/photos"
access = "read"           # 模板（read、read-write、manage）或具体权限，例如 "files.read,files.watch"
reason = "reason.photos"  # resources/locales/ 里的键

[[watch]]                 # 变化成批发到
name = "photos"           # POST /.well-known/fileos/watch/photos
path = "/photos"
filter = ["*.jpg", "*.png"] # 可选：要通知的名字
kinds = ["made", "changed", "deleted"] # 可选
recursive = true          # 可选：也包括它下面的路径（默认）
include = "content"       # 可选：none（默认）、meta 或 content
limit = 262144            # 带内容时：一个文件的最大字节数
batch = { changes = 50, wait = "100ms" } # 可选
since = "last"            # last（默认：也包括没运行时错过的变化）或 now

[[schedule]]              # 内核每天发送一次 POST /.well-known/fileos/schedule/reindex，
name = "reindex"          # 带 fileos-event: schedule 头
every = "1d"
```

要把 App 交给别人，就把文件夹打包成一个 `.app` 文件：`fileos app pack Photos.app/ out/Photos.app`。这不需要正在运行的节点。`.app` 文件是一个本身不压缩的 zip：

| 条目              | 是什么                                      |
| ----------------- | ------------------------------------------- |
| `manifest.toml`   | 元数据，原样存放，工具不用解压就能读        |
| `payload.tar.zst` | 其余所有文件，放在一个 tar 里，用 zstd 压缩 |

同一个文件夹总是打包出同样的文件：tar 里不记录时间和所有者。`fileos app install` 接受 `.app` 文件；在编写 App 的时候，也接受 `.app` 文件夹。

App 安装后，它的文件会放进一个挂载在 `/apps/<name>.app` 的新空间，它的密钥得到 manifest 所申请的授权。

## 构建

把 crate 放在 `apps/` 下，在它的 `Cargo.toml` 旁边放一个 `<Name>.app/` 文件夹。然后运行 `apps`（`scripts/apps.py`）。它会把 `apps/` 里的每个 crate 编译成 `wasm32-wasip2`（链接器生成组件），用 `wasm-tools validate` 检查，再把 `.app` 文件夹放到 `target/apps/`。`fileos app pack` 可以把它打包成 `.app` 文件。
