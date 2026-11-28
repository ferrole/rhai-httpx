# rhai-httpx

**rhai-httpx** is a policy-controlled HTTP package for the [Rhai](https://rhai.rs) scripting language, plus a rhai-free Rust core that host code can reuse. Rhai scripts have no network access out of the box; this crate gives them a small HTTP API in which every request is checked against an `HttpxPolicy` **before any socket is opened**.

- Host allow/block lists (glob), method whitelist, connect/idle timeouts, redirect cap, and a streaming response-size cap.
- 4xx/5xx are data, not errors; only policy violations and transport failures raise Rhai runtime errors.
- The same policy engine runs without Rhai, for background threads in the host.

```toml
[dependencies]
rhai-httpx = "0.1"
```

The full documentation below is in Chinese.

---

## 为什么不直接包一层 reqwest

现成的「给 Rhai 用的 HTTP」包把原始的 blocking 客户端直接交给脚本：没有白名单，没有大小上限，没有超时上限。对可信脚本这没问题，对沙箱里的脚本（插件系统、允许用户装 mod 的宿主）就很危险。`rhai-httpx` 就是为这种场景写的：

- **主机白名单 / 黑名单**：glob 模式（`api.example.com`、`*.example.com`），不区分大小写，连接之前就检查。
- **方法白名单**：默认 GET / HEAD / POST / PUT / PATCH / DELETE / OPTIONS；`TRACE` 之类在策略层就被拒绝。
- **超时上限**：脚本可以传 `timeout_secs`，但只能把策略超时调短，不能调长。
- **流式大小上限**：响应体一旦超过上限就中途终止，伪造 `Content-Length` 的恶意服务器占不到便宜。
- **4xx / 5xx 是数据，不是错误**：只有策略违规和传输失败才抛 Rhai 运行时错误，消息带 `httpx:` 前缀，方便过滤。

## 脚本 API

```rhai
let url = "https://api.example.com/v1/ping";

// 简单 GET：返回 #{ ok, status, status_text, url, headers, body }
let r = http_get(url);
if r.ok { print(r.body); }

// 带请求头
let r = http_get(url, #{ "Authorization": "Bearer x" });

// POST JSON：自动加 Content-Type: application/json
let r = http_post_json(url, `{"n": 1}`);

// 完全控制；timeout_secs 会被钳到策略上限
let r = http_request(#{
    method: "POST",
    url: "https://api.example.com/v1/echo",
    headers: #{ "X-Trace": "abc" },
    body: "hello",
    timeout_secs: 3,
});
```

| 函数 | 说明 |
| --- | --- |
| `http_get(url)`、`http_get(url, headers)` | GET |
| `http_post(url, body)`、`http_post(url, body, headers)` | POST |
| `http_post_json(url, body)` | 等于带 `Content-Type: application/json` 的 `http_post` |
| `http_request(opts)` | `{ method, url, headers?, body?, timeout_secs? }` |

每个函数都返回一个 object map：

| 字段 | 类型 | 含义 |
| --- | --- | --- |
| `ok` | `bool` | 状态码是 2xx |
| `status` | `int` | HTTP 状态码 |
| `status_text` | `string` | 状态短语，可能为空 |
| `url` | `string` | 跟完重定向之后的最终地址 |
| `headers` | `map` | 响应头，名称到值 |
| `body` | `string` | 响应体（UTF-8，有损转换） |
| `body_b64` | `string` | 响应体的原始字节（base64） |

## 宿主侧用法

```rust
use rhai::Engine;
use rhai::packages::Package;
use rhai_httpx::{HttpxPackage, HttpxPolicy};

let mut engine = Engine::new();
let policy = HttpxPolicy::default()
    .with_allowed_hosts(["api.example.com", "*.example.org"])
    .with_max_response_bytes(512 * 1024);
HttpxPackage::with_policy(policy).register_into_engine(&mut engine);
```

`HttpxPolicy` 的默认值宽松但有界：任意主机、标准方法、30 秒超时、5 次重定向、4 MiB 响应体，多数宿主会按引擎收紧。主机模式按 glob 匹配 URL 里的主机名：`*.example.com` 能匹配 `api.example.com` 和更深的子域，但不匹配裸域名 `example.com`，要覆盖它就把两个都写上。

同一套策略不经过 Rhai 也能用：后台线程（任务执行器、worker）在策略下发请求，结果经宿主自己的通道交给脚本：

```rust
use rhai_httpx::{HttpxPackage, HttpxPolicy, HttpxRequest};

let pkg = HttpxPackage::with_policy(HttpxPolicy::default());
let resp = pkg.send(&HttpxRequest::get("https://api.example.com/v1/ping"))?;
println!("{} {}", resp.status, resp.body);
```

## 线程

脚本 API 背后是 `reqwest::blocking`。不要在异步运行时的 worker 线程上求值会调用它的脚本（在 tokio 里阻塞会 panic）：换一个专门的线程，或者用 `spawn_blocking`；也可以让脚本完全不碰网络，由宿主的后台线程调 `HttpxPackage::send`。

## 安全说明

- 主机匹配按名字进行，不固定 DNS 解析结果；重绑定攻击可以让一个放行的域名指向内网 IP。面对不可信的脚本来源，宿主层面也要做出口防火墙。
- 回环和 mDNS 名字（`127.0.0.1`、`localhost`、`*.local`）默认可达，需要的话用 `HttpxPolicy::blocked_hosts` 拦掉。
- 响应体在完整缓冲之前就受 `max_response_bytes` 约束，恶意服务器没法在传输中途把内存撑大。

## 许可

MIT OR Apache-2.0。
