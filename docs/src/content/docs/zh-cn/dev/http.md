---
title: "HTTP 与浏览器"
description: App 和插件怎样通过 HTTP 提供服务，每个都有自己的 origin，用户不用配置任何域名，也不用 Cookie。
---

:::note[状态：部分已实现]
网关、App 作为 HTTP 服务器，以及带签名 URL 和 OpenID Connect 的登录（[计划](#计划)的第 1 到 3 步）已经实现。其余部分还没有实现。
:::

:::caution[计划改变]
[自托管：权威、访问与账号](../selfhost/)中的新方向会改变本页的这些部分：浏览器和内核在哪里（设备上的节点、共享域名、浏览器里的节点），以及每个节点一个 issuer。新方向不使用 Public Suffix List。
:::

## 目标

- **一切交互都通过 HTTP。** 命令行、网页界面和其他客户端都使用内核的 HTTP API。
- **App 和插件都是 HTTP 服务器。** 它们都可以通过 HTTP 向用户提供服务或界面。
- **用户不用配置域名。** 没有 DNS 记录，也没有证书。
- **App 能用完整的 Web 平台**，并且在浏览器里彼此隔离。

## 每个 App 一个 origin

浏览器的安全边界是 origin：协议、主机名和端口。两个同 origin 的 App 可以互相读取存储，也能冒充对方发请求。所以每个 App 都有自己的 origin：

```
http://fileos.localhost:<端口>/            内核：界面、登录、API
http://<app>.localhost:<端口>/       每个 App 一个 origin
http://<plugin-id>.localhost:<端口>/    带界面的插件
```

- **不用配置。** RFC 6761 规定 `.localhost` 下的所有名字都指向本机。Chrome、Firefox 和 Safari 都不经过 DNS，直接把 `*.localhost` 解析到本机。
- **不用证书。** 浏览器把 `localhost` 当作安全上下文，Service Worker、WebAuthn 等 Web API 都能用。
- **名字是 App 在身份中的名字**，在身份的每台设备上都相同，因为 App 随身份同步（见 [App 作为 Worker](../workers/)）。浏览器的存储跟着 origin 走，所以一个名字被另一个 App 再次使用时，内核会在它在每个节点上的第一个回应里发送 `Clear-Site-Data`。

不同端口隔不开 Cookie（RFC 6265），路径在浏览器里也隔不开任何东西。所以 App 放在主机名里，而不是端口或路径里。

## App 和插件用 `wasi:http` 提供 HTTP

我们不发明自己的接口。提供 HTTP 的组件导出 WASI 0.2 的 `wasi:http/incoming-handler`，由 wasmtime 运行。

- 内核接收连接、读取请求。组件只拿到请求对象：没有 socket，也看不到其他 origin 的请求。
- 没有中间件。组件看不到、也改不了其他 origin 的请求。这守住了 “插件不改变 App 看到的东西” 这条规则。
- 每个请求都有 fuel、内存和时间的限制。请求和回应的内容以流的方式传递。

## 不用 Cookie：登录由内核负责

所有登录都由内核用标准协议完成。App 看不到密码、会话和令牌。

1. 用户打开 `http://photos.localhost/`。App 的静态文件不需要登录：它们是 App 的代码，不是数据。
2. App 没有令牌，就带着 PKCE challenge 把浏览器转到 `http://fileos.localhost/authorize`。
3. 内核的页面让用户登录（用 passkey），并询问是否允许这个 App 代表用户行事。这个页面在内核自己的 origin 上，App 伪造不了。
4. 内核带着一个授权码把浏览器转回 App。App 在 `http://fileos.localhost/token` 用授权码换取令牌（CORS 只允许这个 App 的 origin）。
5. App 在 `Authorization` 头里带上令牌。内核验证后删掉这个头，加上 `FileOS-User: did:fileos:…`，再把请求交给 App。

所用的标准是 OAuth 2.0（RFC 6749）加 PKCE（RFC 7636），做法和 “OAuth 2.0 for Browser-Based Applications” 一样。令牌用 DPoP（RFC 9449）绑定到一把无法从浏览器中取出的密钥上，所以被偷的令牌在别处没有用。刷新令牌每用一次就更换，也可以撤销（RFC 7009）。内核同时也是 App 的 OpenID Connect 身份提供方。

没有 Cookie，浏览器就不会自动发送凭据，所以跨站请求伪造无从发生。`<img>`、`<video>` 和下载链接无法带上 `Authorization` 头，所以内核为它们签发短时有效的签名 URL。

### 已经实现的部分

- **节点的 passkey。** `fileos identity passkey` 给出一个一次性的配对链接，10 分钟内在本机打开，指向 `http://fileos.localhost:7341/setup`。页面会添加一个 passkey（P-256 或 Ed25519，要求验证用户）。passkey 是可发现的：它的 user handle 是账号 ID 的 32 字节 BLAKE3 哈希（WebAuthn 最多接受 64 字节，而 `fileos-tree` 的账号 ID 有 66 字节或更多）。账号知道某个 passkey 的 handle 时，带别的 handle 的登录会被拒绝。节点不为它的 passkey 给出 handle：以前生成的 passkey 的 handle 是随机的，节点加入身份时这个人也可能改变，所以由凭据 ID 说明这是谁的 passkey。节点只有一个账号，所以它的登录页面仍然把它的 passkey ID 交给浏览器，不可发现的 passkey 也能用；权威节点不会给出这些 ID。只接受来自唯一的登录 origin 的 passkey 回答，必须完全相同：现在节点上是 `http://fileos.localhost:<port>`，以后是 `https://fileos.app`。节点只有一个账号：这个人，也就是节点的身份（它的 `did:fos`）；没有身份时，是以 `did:key` 表示的节点密钥。
- **`GET /authorize`** 接受 `response_type=code`、`client_id`（本节点上某个 App 的 origin）、这个 origin 上的 `redirect_uri`、PKCE challenge（`S256`）和 `state`。页面写明是哪个 App，并用 passkey 登录。授权码 60 秒内有效，只能用一次。
- **`POST /token`**（只接受来自 App 自己 origin 的请求，通过 CORS）接受 `grant_type=authorization_code` 或 `refresh_token`，并要求 `DPoP` 证明。访问令牌 10 分钟内有效，绑定在证明所用的密钥上；刷新令牌不使用时 30 天有效，每用一次就换新，同一个刷新令牌被用第二次时，整次登录都会被收回。**`POST /revoke`** 收回一次登录。
- **发给 App 的请求**带上 `Authorization: DPoP <token>` 和针对这个方法与 URL 的 `DPoP` 证明（`ES256` 或 `EdDSA`）时，App 会收到 `FileOS-User: <DID>`。给别的 App 的令牌、用别的密钥签的证明、或用过的证明，都得到 `401`。
- 节点把 passkey 和刷新令牌的哈希保存在 `auth.cbor` 中，过期的会被丢弃。签发 `ES256` ID 令牌的 P-256 密钥在第一次时生成，也保存在这里。

### 账号、邀请、会话和客户端

登录代码（`fileos-auth`）已经为权威节点上的账号做好了准备（见[自托管](../selfhost/#账号学习-nextcloud-和群晖)）。它没有 I/O，也没有时钟，自己也不保存账号：

- **账号来自权威节点。** 每个流程都通过同一个接口读取账号：按凭据 ID 查 passkey，查账号（名字、所在的组、是否被停用、是否是管理员），查应用密码、设备密钥和客户端。账号 ID 就是每个令牌的 `sub`。在权威节点有账号之前，节点提供一个账号，也就是这个人，所以对用户来说没有任何变化。
- **凭据是记录。** 流程生成 passkey、设备或应用密码时，会给出一条记录，交给权威节点写进它的日志，并写明这个人是怎样证明自己的：配对码、邀请（按邀请码的哈希），或 passkey。在那之前，节点把它们保存在 `auth.cbor` 中。
- **邀请和配对码**只能用一次，过一段时间就失效。邀请可以创建一个新账号，或重置某个账号的登录（为它添加新的 passkey）。只保存码的 BLAKE3 哈希。
- **会话：**每次登录是一组刷新令牌，绑定到一把设备密钥上：它的 `DPoP` 密钥的指纹，或账号的一把 Ed25519 设备密钥。账号可以列出自己的会话（客户端、设备、标签、创建时间和最后使用时间），并收回其中一个。账号被停用或设备被收回的会话，不能再刷新。
- **应用密码**，给 CalDAV、CardDAV 和 WebDAV 客户端用：128 位随机数，只显示一次，只保存它的 BLAKE3 哈希，以及标签和 scope。可以收回。
- **客户端：**fileOS App（它的 origin）和外部服务的 origin 是公开客户端，总是需要 PKCE 和 `DPoP`。外部服务的后端是机密客户端：用 `client_secret_basic` 或 `client_secret_post` 发送它的密钥，`redirect_uri` 必须和它自己的某一个完全相同，`DPoP` 可选（没有 `DPoP` 密钥时得到 `Bearer` 令牌），也可以只给某些组用。
- **服务 origin 的授权：**外部服务的 origin 转到 fileos.app，用户在那里用 passkey 登录，origin 带着授权码回来（使用 PKCE，并用 `dpop_jkt` 把授权码绑定到它的密钥上；没有 `dpop_jkt` 就没有授权码，所以别人的密钥不能成为账号的设备）。它用自己的 Ed25519 密钥做 `DPoP` 证明来换取令牌，这把密钥就成为账号的一个设备（由这次 passkey 登录生成的记录）。之后这个 origin 在它的线路的 `CONTROL` 通道上用这把密钥证明自己。
- **fileos.app 的会话：**fileos.app 用 passkey 登录，得到一个绑定到它的 `DPoP` 密钥的会话。会话有效时，带 `prompt=none` 的 `/authorize` 不用 passkey 就给出授权码；没有会话时，给出 `error=login_required`。

还没有实现的：带第二步验证的密码（管理员可以打开的策略）、网关中账号、邀请和会话的路由、日志记录，以及外部服务的 issuer URL（还没有决定：issuer 来自配置）。

### 签名 URL

我们使用 URI Signing（RFC 9246），也就是 CDN 签名 URL 的标准，而不是自己设计一种格式。签名 URL 就是原来的 URL 再加一个查询参数 `URISigningPackage`，它的值是一个 JWT：

```
http://photos.localhost:7341/a.jpg?size=small&URISigningPackage=eyJhbGciOiJFZERTQSIs…
```

- **`http` 或 `https` URL。** scheme 是哈希的一部分，默认端口（80 或 443）被去掉。
- **用节点密钥签名**，算法是 `EdDSA`（Ed25519，RFC 8037）。头里的 `kid` 是节点密钥，`iss` 是这个人（DID）。这个人的任何一个节点都能验证另一个节点签的链接：签名的密钥必须是身份里当前某个节点的密钥。所以一个节点签的链接在这个人的其他节点上也能用；节点从身份中移除后，它签的链接也就失效了。
- **绑定 origin、路径和查询**：`cdniuc` 是 `hash:sha-256;…`，即去掉签名包后的 URL 的哈希（使用规范形式：scheme 和主机名小写，去掉默认端口，`%XX` 大写）。
- **绑定方法**：`fileos_method`，并写在 `cdnicrit` 中，这样不认识它的验证方会拒绝。`GET` 的链接也可用于 `HEAD`。
- **结束时间**（`exp`，不留余量），最长为签发后 30 天；App 不指定时为 1 小时。这些都是有默认值的策略。
- **没有 `jti`**：RFC 9246 规定 JWT ID 只能用一次，而 `<img>` 可能多次加载同一个 URL。带有网关不支持的声明（`jti`、`sub`、`aud`、`cdniip`、`regex:` 容器，或 `cdnicrit` 中不认识的名字）的 JWT 一律拒绝。
- **可以撤销**：链接的 ID 是其 JWT 中被签名部分（头和声明）的 SHA-256 的前 16 个字节，所以除了节点之外，谁也不能让一个链接换一个 ID。JWT 的每一部分都必须是唯一规范形式的 base64url。撤销时，内核在主空间写入 `.links/<app>/<id>`，内容是链接的结束时间，主空间同步之后，每个节点都会拒绝它。链接结束时，标记就被删除。只有本 App 的、有效且未过期的链接才能撤销；一个 App 最多有 256 个已撤销但未过期的链接（有默认值的策略）。

App 的用法：

- 从 App 的 origin（CORS）向内核 origin 发 **`POST /links`**，带上 `Authorization: DPoP <token>` 和 `DPoP` 证明，和 App 自己的请求一样。表单中有 `path`（App origin 上的路径，含查询）、`method`（不填就是 `GET`）和 `expires_in`（秒）。回应是 JSON：`url`、`id` 和 `expires_at`。App 只能为自己的 origin 获取链接。
- 用同样的方式发 **`POST /links/revoke`**，带上 `url`：整个链接。回应中有它的 `id`。App 只能撤销自己的链接。
- 带着有效签名 URL、没有 `Authorization` 的请求到达 App 时，会带上 `FileOS-User: <DID>` 和 `FileOS-Link: <id>`，URL 保持原样（含签名包），和 RFC 9246 的要求一致。无效、过期或已撤销的链接得到 `403`。

还没有实现的：签名令牌的续期（`cdniets`、`cdnistt`），以及让 App 在节点上的代码（WebAssembly 组件）自己签发链接的方法：目前由 App 的页面来申请。

### OpenID Connect

内核在上面的 OAuth 2.0 之上，是一个 OpenID 提供方（OpenID Connect Core 1.0 和 Discovery 1.0）：使用同样的 `/authorize`、`/token`、passkey、PKCE 和 DPoP。申请 `openid` scope 的 App 会和令牌一起拿到一个 ID 令牌，这样不用问网关就知道这个人是谁。

- **Discovery** 在 `GET /.well-known/openid-configuration`，**JWK Set** 在 `GET /.well-known/jwks.json`，和 `/token` 一样只对本节点的 App 开放（CORS）：其他网站不应知道这里有节点、它的端口和密钥，否则这些信息会在网站之间跟踪这个人。
- **每个节点一个 issuer**：`iss` 是浏览器访问到的内核 origin，即 `http://fileos.localhost:<port>`，JWK Set 中只有本节点的密钥：节点密钥（`OKP`、`Ed25519`），以及在有外部服务作为客户端之后，用于 `ES256` 的 P-256 密钥（`EC`，它的 `kid` 是它的指纹）。App 在它的浏览器所在的节点登录，授权码和刷新令牌都在这个节点上，所以它的 ID 令牌都来自这个节点。如果每个节点用同一个端口（没有修改时是 7341），各节点的 issuer 文本相同，但密钥不同：ID 令牌要用签发它的节点的 JWK Set 来验证。
- **`/authorize`** 也接受 `scope`（含 `openid`）和 `nonce`。有 fileos.app 的有效会话时，`prompt=none` 不用 passkey 就给出授权码。浏览器被转到的页面不带这个会话，所以在那里 `prompt=none` 会把浏览器带着 `error=login_required` 送回去。其他登录都要用 passkey，所以 `prompt=login` 和 `max_age` 总是满足的。`display`、`ui_locales`、`claims_locales` 和 `acr_values` 会被接受但没有作用，这是标准允许的。
- **ID 令牌**是用客户端所用算法的密钥签名的 JWT：App 用节点密钥（`EdDSA`，`kid` 是节点密钥），外部服务用 P-256 密钥（`ES256`），因为它们的很多库不支持 `EdDSA`。它含有 `iss`（内核的 origin，和 Discovery 中一致）、`sub`（这个人的 DID：`did:fileos:…`；没有身份时是以 `did:key` 表示的节点密钥；也就是账号 ID）、`aud`（`client_id`：App 的是它的 origin）、`exp`（10 分钟）、`iat`、`auth_time` 和 `nonce`。令牌回应中还有 `scope: openid`。
- **刷新**时给出新的 ID 令牌：`iss`、`sub`、`aud` 和 `auth_time` 不变，`iat` 是新的，没有 `nonce`（Core 第 12.2 节）。
- **`GET /userinfo`**（或 `POST`）：从 App 的 origin 带着它的 DPoP 令牌和证明来请求，或者由外部服务的后端带着它的 `Bearer` 令牌来请求，返回 `{"sub": …}`。需要带 `openid` 的登录。

我们没有遵循标准的地方，以及原因：

- **没有 `RS256`。** Core 第 15.1 节要求 OpenID 提供方支持 `RS256` 签名。内核用节点密钥（Ed25519）签名，签名 URL 也用这把密钥；对不支持 `EdDSA` 的库，用一把 P-256 密钥（`ES256`）签名。`ring` 不能生成 RSA 密钥。Discovery 中写明 `EdDSA` 和 `ES256`。
- **issuer 是 `http://fileos.localhost:<port>`，不是 `https`。** 浏览器把 `localhost` 看作安全上下文，而且网关只在本机上（见“每个 App 一个 origin”）。
- **App 不用注册为客户端。** App 的 `client_id` 是它在本节点上的 origin，这个 origin 上的任何 `redirect_uri` 都接受。外部服务是有密钥和自己的 `redirect_uri` 的客户端（见上文）。
- 没有 `id_token` 或 `token` 响应类型（只有 `code`），没有请求对象，没有 `claims` 参数，没有成对的 subject，除 `sub` 以外也没有别的声明：内核不知道这个人更多的信息。

## 网关做什么

- 只在本机（127.0.0.1 和 ::1）监听，使用一个用户可以修改的固定端口。其他设备通过 libp2p 连接，而不是通过这个端口。
- 只接受已知的主机名（`fileos.localhost`、`*.localhost`），防止 DNS rebinding。
- 按主机名把请求交给对应的组件。
- 删掉 App 回应里的 `Set-Cookie`，也从不把 `Cookie` 头发给 App。
- 加上安全的默认头：`Content-Security-Policy`、`X-Content-Type-Options: nosniff`、`Cross-Origin-Opener-Policy`、`Cross-Origin-Resource-Policy` 和 `Referrer-Policy`。App 可以把它们收得更紧；能否放宽是一项有默认值的策略。

HTTP API 遵循 RFC 9110：用 `ETag` 和 `If-Match` 处理版本，用 `Range` 处理大文件，错误用 `application/problem+json`（RFC 9457）。

## 浏览器和内核在哪里

| 场景                       | App 的地址                   | 用户要配置    |
| -------------------------- | ---------------------------- | ------------- |
| 装了节点的设备（增强模式） | `<app>.localhost`            | 什么都不用    |
| 你的另一台装了节点的设备   | 同上，App 也在那个节点上运行 | 什么都不用    |
| 没有节点的设备             | `<app>.<节点>.<共享域名>`    | 什么都不用    |
| 你自己的域名（可选）       | `<app>.<你的域名>`           | 一条 DNS 记录 |

### 增强模式：设备上有节点

节点自己提供网页界面，界面文件打包在 `fileos` 程序里。代码来自你安装在自己机器上的程序，而不是每次从服务器下载。App 也在本机节点上运行：本机节点不把请求转给其他节点。项目的网页只负责找到本机节点，并把用户交给它。

### 没有节点的设备：项目的共享域名

我们采用 Sandstorm 的 sandcats.io 的做法。项目有一个共享域名，每个节点得到 `*.<节点>.<共享域名>`：

- 节点用自己的节点密钥向项目的 DNS 服务证明这个名字属于它，再用 ACME（DNS-01）为这个名字申请证书。证书的私钥只留在节点上。
- 中继按 TLS 的服务器名（SNI）转发连接，看不到内容：TLS 在你的节点上终止。
- 共享域名登记在 Public Suffix List 里，所以在浏览器看来，每个节点都是一个独立的站点。

和会合服务一样，这是一个没有特权的默认值。任何人都可以自己部署一套，有自己域名的人也可以用自己的域名。

### 基础模式：浏览器里的节点

一个任何人都能部署的静态网页，在浏览器里运行一个轻节点：portable crate 编译成 WebAssembly，存储用 OPFS，网络通过中继用 WebSocket 连接。它是一个入口，而不是你数据的家：

- 代码每次都来自服务器，所以你要信任这台服务器。项目让每次构建的结果都相同并公布哈希，任何人也都可以部署自己的副本。
- 浏览器可能删除一个网站的数据（Safari 会在 7 天没有使用后删除，安装为应用的网页除外）。浏览器里的节点永远不是唯一的副本。
- 标签页关闭时它就离线，所以它不当会合节点或中继。

## 计划

1. **网关：** 固定端口，只在本机，只接受已知的主机名，安全的默认头。已实现。
2. **App 成为 HTTP 服务器：** 运行时支持 `wasi:http`，按主机名转发请求。已实现。
3. **登录：** `/authorize`、`/token` 和 `/revoke`，passkey，DPoP 和 `FileOS-User` 头，签名 URL，以及 OpenID Connect（已实现）。
4. **把网页界面打包进 `fileos`**，以及把用户转到本机节点的项目网页。
5. **为没有节点的设备提供共享域名。**
6. **浏览器里的节点。**

## 值得学习的项目

- **Sandstorm**：每个 App 一个 origin；以及 sandcats.io，它之所以诞生，是因为通配 DNS 和证书是自建服务器的人最难过的一关。
- **Tailscale Serve** 和 **oauth2-proxy**：由代理负责登录，再通过请求头把用户身份交给 App。
- **Figma 插件** 和 **VS Code webview**：App 在浏览器页面里能做什么、不能做什么。
