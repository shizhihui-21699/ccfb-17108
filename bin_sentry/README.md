# BinSentry

Elixir 二进制内存滞留(binary retention)排查与治理工具集。

## 问题:子二进制钉住原始大包

BEAM 中大于 64 字节的二进制是**引用计数二进制(refc binary)**,存放在进程堆外。
模式匹配切分得到的是**子二进制**——一个 {指针, 偏移, 长度} 视图:

```elixir
<<vin::binary-size(17), token::binary-size(256), _rest::binary>> = packet
# vin / token 只有几十/几百字节,却让整个 packet(可能几十 MB)无法释放
```

一旦这些切片进入 **ETS、GenServer 状态、消息队列**,原始大包就被长期钉住。
攻击者发几十个超大包,节点内存一路涨到崩溃——这正是车联网终端接入服务
压测时遇到的事故。

> **OTP 27+ 的变化**:VM 会把 ≤64 字节的子二进制自动拷贝,小切片不再滞留。
> 但 65 字节以上的切片(证书、令牌、头部字段)在所有版本上都会滞留,
> 且该优化不改变 ETS/消息/状态的数据流语义,审计与治理依然必要。

## 四层手段

| 层 | 模块 | 作用 |
|---|------|------|
| 静态 | `BinSentry.Analyzer` + `mix bin_sentry.audit` | AST 审计,CI 拦截危险写法 |
| 运行时 | `BinSentry.Runtime` + `mix bin_sentry.scan` | 按进程统计 refc 二进制、定位共享持有者、ETS 体检 |
| 边界治理 | `BinSentry.Guard` | 入库/入状态/发消息前按需拷贝,零拷贝路径不受影响 |
| 周期治理 | `BinSentry.Janitor` | 定期扫描高占用进程并手动 GC,配合 hibernate 策略 |

## 使用

### 1. 静态审计(接 CI)

```bash
mix bin_sentry.audit           # 扫描 lib/**/*.ex
mix bin_sentry.audit --strict  # 有发现时非零退出
```

检测:位串模式匹配切片、`:binary.part/split` 等的结果,流入
`:ets.insert`、`send`、`GenServer.cast/call`、`:persistent_term.put`、
GenServer 状态返回元组。`:binary.copy`、`Guard.compact`、`<<sub::binary>>`
重新构造视为已净化。

### 2. 边界治理(修复手段)

```elixir
alias BinSentry.Guard

# 入库前
:ets.insert(:sessions, {vin, Guard.compact(token)})

# 嵌套结构(消息/状态),带总拷贝预算
GenServer.cast(pid, Guard.compact_term(event))

# 便捷包装
Guard.ets_insert(:sessions, {vin, token})
Guard.send_clean(pid, {:chunk, meta, payload})
```

**拷贝决策三条件**(同时满足才拷):

1. 是子二进制(`referenced_byte_size > byte_size`)
2. 浪费足够大(原始 ≥ 实际 × 4,且差值 ≥ 64 字节)
3. 拷贝足够便宜(实际 ≤ 1KB,`:max_copy_bytes` 可调)

第 3 条是**零拷贝保护线**:车辆标识、令牌这类小切片被拷贝;
大文件分片、媒体流原样放行,继续共享引用,不被强制复制拖慢。

### 3. 运行时定位

```elixir
# Top N 进程持有者(堆很小但挂着大 refc 二进制 = 滞留嫌疑)
BinSentry.Runtime.top_holders(limit: 10, min_binary_bytes: 1_000_000)

# 跨进程共享的大二进制及其持有者
BinSentry.Runtime.shared_binaries(min_size: 65_536)

# 全量手动 GC 对比(回收量大 = 有长寿进程迟迟不 GC)
BinSentry.Runtime.reclaim()

# ETS 表抽样体检
BinSentry.Runtime.ets_scan(:sessions, sample: 1000)
```

### 4. 周期治理

```elixir
children = [
  {BinSentry.Janitor,
    interval: 30_000,
    min_binary_bytes: 1_000_000,
    dry_run: true,                      # 建议先只报告观察一周
    exclude: [:zero_copy_relay],        # 零拷贝转发进程别动
    high_watermark: 2_000_000_000}      # binary 内存水位告警
]
```

## 治理策略的权衡

| 手段 | 适用 | 注意 |
|------|------|------|
| `Guard.compact` 边界拷贝 | 切片**仍被持有**在状态/ETS 里 | 根治;只对 ≤1KB 切片生效 |
| 手动 GC(`Janitor`) | 引用**已丢弃**但进程低分配不触发 GC | 跨进程可触发;对仍持有的无效 |
| `hibernate` | 空闲会话进程 | 只能进程自己调用:`GenServer.start_link(..., hibernate_after: 5_000)` 或回调返回 `{:noreply, state, :hibernate}` |
| `fullsweep_after` | 偶尔处理大包的 worker | `spawn_opt(fullsweep_after: 10)`,更频繁全量清扫 |

核心原则:**仍被持有的引用只能靠边界拷贝切断,GC 和 hibernate
只能加速回收已丢弃的引用**。两者互补,缺一不可。

## 验证

```bash
mix test                 # 26 个测试,含泄漏复现与治理回归
mix bin_sentry.audit     # 对本项目自身审计(会抓到 demo.ex 里的故意泄漏)
```

`BinSentry.Demo` 复现了终端接入服务的典型场景:`simulate_leak/2`
让 50 个 200KB 包的切片进 ETS,binary 内存涨约 10MB;`simulate_fixed/2`
走 Guard 边界后只剩几十字节级。
