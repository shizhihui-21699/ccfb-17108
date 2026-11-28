defmodule BinSentry do
  @moduledoc """
  二进制内存滞留(binary retention)排查与治理工具集。

  ## 问题背景

  BEAM 中大于 64 字节的二进制是 **引用计数二进制(refc binary / ProcBin)**,
  存放在进程堆外的共享区域。对它做模式匹配切分:

      <<vin::binary-size(17), token::binary-size(16), _rest::binary>> = packet

  得到的 `vin` / `token` 是 **子二进制(sub-binary)**,只是一个 {指针, 偏移, 长度}
  视图,会让整个原始 `packet`(可能几十 MB)无法释放。一旦这些子二进制进入
  ETS、GenServer 状态或消息队列,原始大包就被"钉住"了——这就是内存滞留。

  本工具集提供四层手段:

  | 层 | 模块 | 作用 |
  |---|------|------|
  | 静态 | `BinSentry.Analyzer` / `mix bin_sentry.audit` | AST 审计,找出"子二进制流入 ETS/进程状态/消息"的写法 |
  | 运行时 | `BinSentry.Runtime` / `mix bin_sentry.scan` | 按进程统计 refc 二进制占用、跨进程共享定位持有者、ETS 抽样体检 |
  | 边界治理 | `BinSentry.Guard` | 入库/入状态/发消息前按需 `:binary.copy`,大分片零拷贝不受影响 |
  | 周期治理 | `BinSentry.Janitor` | 定期扫描高占用进程,手动 GC,配合 hibernate 策略 |

  ## 快速开始

      # 1. 静态审计
      mix bin_sentry.audit

      # 2. 边界治理:在切包后、入库前压缩
      <<vin::binary-size(17), token::binary-size(16), _::binary>> = packet
      :ets.insert(:sessions, {vin, BinSentry.Guard.compact(token)})

      # 3. 启动周期治理
      {:ok, _} = BinSentry.Janitor.start_link(interval: 30_000, min_binary_bytes: 1_000_000)

      # 4. 运行时定位
      BinSentry.Runtime.top_holders(10)
  """

  @doc "工具集版本信息。"
  def info do
    %{
      binary_memory_bytes: :erlang.memory(:binary),
      processes: :erlang.system_info(:process_count)
    }
  end
end
