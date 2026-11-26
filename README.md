# BinaryLease

Elixir/BEAM 二进制内存滞留排查与治理工具，面向车联网长连接接入、ETS 会话缓存和长寿会话进程。

它解决一个典型问题：

```elixir
<<vin::binary-size(17), token::binary-size(128), _rest::binary>> = packet

:ets.insert(:session, {vin, token})
{:noreply, %{token: token}, :hibernate}
```

`vin`、`token` 可能只是 sub-binary：词法上只有几十或一百多字节，但仍引用整个数十 MB 的原始 refc binary。结果是 ETS 或长寿进程里只“存了个小字段”，父包却无法释放。

工具分三部分：

1. **静态审计**：扫描二进制匹配和 `:binary.part`，跟踪别名/组合项，发现流入 ETS、进程状态、消息和进程字典的路径。
2. **运行时定位**：按进程统计 `Process.info(pid, :binary)` 中的 refc binary，按 binary id 聚合跨进程共享，并进一步定位到状态、消息、进程字典和 ETS 中的具体 term path。
3. **安全治理**：只深拷贝小 binary 叶子的 `BinaryLease.detach/2`、ETS/进程状态压缩、手动 GC 策略、空闲 hibernate 策略和带冷却时间的 Watchdog。

## 安装

当前目录就是一个 Mix library。作为依赖：

```elixir
def deps do
  [
    {:binary_lease, path: "../binary_lease"}
  ]
end
```

然后：

```bash
mix test
mix binary_lease.audit lib --strict
mix binary_lease.doctor --top 20
mix binary_lease.doctor --format json > /tmp/binary-doctor.json
```

## 静态审计

```bash
mix binary_lease.audit lib
mix binary_lease.audit "lib/my_app/terminal" --format json
```

也可以在代码里调用：

```elixir
result = BinaryLease.audit(["lib/my_app/terminal"])

Enum.each(result.findings, fn finding ->
  IO.puts("#{finding.file}:#{finding.line} #{finding.rule} #{finding.variable}")
end)
```

支持的 sink：

- `:ets.insert/2`、`:ets.insert_new/2`
- `send/2`、`:erlang.send/2,3`、`Process.send/3`
- `GenServer.call/3`、`GenServer.cast/2` 和 `:gen_server` 对应调用
- `Process.put/2`、`:erlang.put/2`
- GenServer/Agent 常见返回状态：
  - `{:noreply, state}`
  - `{:reply, reply, state}`
  - `{:ok, state}`
  - `{:stop, reason, state}`
  - 带 timeout/`:hibernate` 的三元/四元形式

支持的 source 和传播：

- `<<field::binary-size(n), ...>> = packet`
- `:binary.part/3`、`binary_part/3`
- `:binary.split/2,3`
- 变量别名，例如 `a = token; b = {a}`
- map、tuple、list 等组合 term

已知安全转换会切断污点，包括：

- `:binary.copy/1,2`
- `BinaryLease.copy/1`
- `BinaryLease.detach/1,2`
- `BinaryLease.Compactor.compact/1,2`
- `:binary.bin_to_list/1`
- 常见 Base 编码函数

如果某条路径是有意的零拷贝转发，可在上一行或当行加注释：

```elixir
# binary-lease-ignore-next-line large chunk is forwarded without copying
send(file_worker, chunk)
```

静态分析是函数内、语法级分析，不做完整过程间抽象解释。它适合在 CI 中高召回地拦住常见写法；跨进程模块边界和动态构造 term 仍需结合运行时报告确认。

### 推荐修复

只复制确定的小字段：

```elixir
<<vin::binary-size(17), token::binary-size(128), rest::binary>> = packet

vin = BinaryLease.copy(vin)
token = BinaryLease.copy(token)

:ets.insert(:session, {vin, token})
send(parent, {:token, token})
{:noreply, %{vin: vin, token: token}}
```

如果状态是嵌套 term，可以重建其中所有不超过阈值的 binary：

```elixir
state = BinaryLease.detach(state, max_bytes: 4096)
{:noreply, state, :hibernate}
```

不要对整个大文件分片调用无条件深拷贝。`BinaryLease.detach/2` 默认只复制 `byte_size(bin) <= 4096` 的叶子，较大的 binary 原样透传，因此正常的大分片零拷贝转发不会被拖慢。

## 运行时快照

```elixir
snapshot = BinaryLease.snapshot(min_bytes: 1_048_576)

IO.inspect(snapshot.totals)
IO.inspect(hd(snapshot.processes))
IO.inspect(hd(snapshot.binaries))
```

每个进程报告：

- pid、注册名、初始/当前函数
- 进程堆内存、消息队列长度
- refc binary 条目数
- `retained_bytes`：该进程 `Process.info(pid, :binary)` 中 size 之和
- 最大的 binary id、size、refcount

全局 `binaries` 按 binary id 去重并聚合持有者：

```elixir
%{
  id: 123456789,
  size: 52_428_800,
  refcount: 3,
  process_holders: ["#PID<0.200.0>", "#PID<0.201.0>"],
  process_holder_count: 2,
  shared?: true
}
```

注意两种口径：

- `process_attributed_bytes`：逐进程相加。共享 binary 会按持有者重复计数，适合回答“每个进程账上挂了多少”。
- `unique_bytes`：按 binary id 去重，适合估算实际 refc binary 数据量。

ETS 项不在 owner 进程堆中，因此不会完整出现在 `Process.info/2` 里；需要单独扫描 ETS。

## 定位具体持有者

一键诊断：

```elixir
report =
  BinaryLease.diagnose(
    top: 20,
    min_bytes: 1_048_576,
    ets?: true,
    max_entries_per_table: 100,
    max_path_probes: 10
  )

IO.puts(BinaryLease.Report.format_runtime(report))
```

定位某个进程：

```elixir
location =
  BinaryLease.locate_process(pid,
    state?: true,
    dictionary?: true,
    messages?: true,
    max_message_queue: 20,
    min_ref_bytes: 1_048_576
  )
```

状态和消息会在短生命周期 Task 中扫描，避免诊断进程自己长期持有目标 term。对于每个可疑的小 binary 叶子，工具会在隔离 Task 中：

1. 重新加载状态或 ETS 对象；
2. 按 path 取出该 binary；
3. 释放根 term 并 GC；
4. 读取该 binary 仍引用的 refc id 和 size。

因此可以看到真正的放大关系：

```text
ETS sessions .elem[1].value.token term=128 B retains=50.00 MiB x409600.0
```

这表示一个 128 字节的 token 仍引用 50 MiB 父包。

扫描 ETS：

```elixir
tables = BinaryLease.scan_ets(only: [:sessions], max_entries_per_table: 100)
```

私有表需要在 owner 进程内调用，或通过远程 shell 注入应用节点执行；工具不能绕过 ETS 权限。

## 修复 ETS 和进程状态

ETS 默认 dry-run：

```elixir
BinaryLease.compact_ets(:sessions, max_bytes: 4096)
```

确认后执行：

```elixir
BinaryLease.compact_ets(:sessions,
  apply: true,
  max_bytes: 4096,
  max_entries: 100_000
)
```

对 set/ordered_set 直接重写同 key；bag/duplicate_bag 会先 `delete_object/2` 再插入压缩后的对象。整个操作不是跨多条记录的事务，应在低峰或灰度节点执行。

压缩 GenServer 状态同样默认 dry-run：

```elixir
BinaryLease.Runtime.Repair.compact_process(pid)

BinaryLease.Runtime.Repair.compact_process(pid,
  apply: true,
  max_bytes: 4096
)
```

它通过 `:sys.replace_state/2` 用语义相等但切断 binary 引用的 term 替换状态，然后对目标进程执行 GC。

## GC 与 hibernate 时机

refc binary 头在进程堆上很小，因此只处理少量包的长寿会话进程可能长期不触发堆 GC；但它的状态或消息队列可能一直挂着大父包。

常用策略：

```elixir
def handle_info(:packet, packet, state) do
  <<token::binary-size(128), _::binary>> = packet
  token = BinaryLease.copy(token)

  state = %{state | token: token, packets: state.packets + 1}

  if BinaryLease.hibernate?(self(), binary_threshold: 16 * 1024 * 1024) do
    {:noreply, state, :hibernate}
  else
    {:noreply, state}
  end
end

def handle_info(:idle_timeout, state) do
  {:noreply, state, :hibernate}
end
```

也可以设置空闲 timeout：

```elixir
timeout = BinaryLease.idle_timeout(active_ms: 5_000, idle_ms: 60_000)
{:reply, :ok, state, timeout}
```

在 callback 边界安全回收当前进程：

```elixir
{state, report} =
  BinaryLease.reclaim_self_state(state,
    binary_threshold: 16 * 1024 * 1024,
    max_bytes: 4096
  )

{:noreply, state}
```

权衡原则：

- **不要每包强制 GC 或 hibernate**：高吞吐连接上会增加扫描和唤醒成本。
- **先复制边界小字段，再 GC/hibernate**：否则 GC 后父 binary 仍被状态引用，回收不到。
- **优先用空闲超时 hibernate**：繁忙连接不 hibernate，空闲连接才支付一次全堆 GC/压缩成本。
- **按 `Process.info(:binary)` 实测阈值触发**：没有明显 refc 滞留时不做重操作。
- **大分片保持共享**：`max_bytes` 只覆盖小字段；超过阈值的 binary 不复制，继续零拷贝转发。

Watchdog 默认只报告：

```elixir
children = [
  {BinaryLease.Watchdog,
   interval_ms: 60_000,
   binary_threshold: 64 * 1024 * 1024,
   gc?: false}
]
```

确认策略后可对超阈值进程加冷却手动 GC：

```elixir
{BinaryLease.Watchdog,
 binary_threshold: 64 * 1024 * 1024,
 gc?: true,
 cooldown_ms: 300_000}
```

自动替换状态还需显式开启并限定注册名：

```elixir
{BinaryLease.Watchdog,
 gc?: true,
 compact_states?: true,
 allowed_names: [MyApp.Session],
 cooldown_ms: 300_000}
```

## 远程生产节点

`mix binary_lease.doctor` 检查的是 Mix 所在当前节点。排查线上节点时，推荐：

```bash
bin/my_app remote
```

然后在远程 shell 中：

```elixir
report = BinaryLease.diagnose(top: 30, min_bytes: 16 * 1024 * 1024)
IO.puts(BinaryLease.Report.format_runtime(report))
```

或通过 release RPC 调用 `BinaryLease.diagnose/1` 并把 JSON 传回。不要在生产高峰无条件开启全量消息/ETS term path 探测；先用默认的进程统计和 top N，再对确认的表/进程做深扫。

## 报告安全

运行时报告默认不输出 binary 内容或进程状态值，但 ETS 定位结果会保留用于识别记录的 key inspect 文本。车联网场景中的 VIN、会话令牌等可能出现在 key 中，因此 JSON 报告应按敏感诊断数据处理，不要直接发到不受控的外部系统；必要时可只在远程 shell 查看，或对导出的 `ets[].hits[].key` 做脱敏。

## 测试

```bash
mix test
```

测试会构造 MB 级父 binary 和 128 字节切片，验证：

- 静态 sink 规则和安全复制识别
- 按进程统计滞留
- 跨进程共享 binary id 聚合
- GenServer state 与 ETS 的 term path/放大倍数定位
- ETS/进程状态压缩后父引用消失
- 大 binary 不被 `detach/2` 复制

## 模块导览

- `lib/binary_lease/static/analyzer.ex`：AST 静态分析器
- `lib/binary_lease/runtime/collector.ex`：进程/refc id 聚合
- `lib/binary_lease/runtime/locator.ex`：状态、字典、消息路径定位
- `lib/binary_lease/runtime/ets_scanner.ex`：ETS 扫描
- `lib/binary_lease/runtime/gc.ex`：GC/hibernate 策略
- `lib/binary_lease/runtime/repair.ex`：ETS/进程状态修复
- `lib/binary_lease/watchdog.ex`：周期观察器
- `lib/mix/tasks/`：`binary_lease.audit` 和 `binary_lease.doctor`
