defmodule Mix.Tasks.BinSentry.Scan do
  @shortdoc "运行时扫描:按进程统计 refc 二进制占用并定位共享持有者"
  @moduledoc """
  在运行中的节点上执行(通常配合 `mix run --no-start` 或远程 shell):

      mix run -e "BinSentry.Runtime.top_holders(limit: 10) |> IO.inspect()"

  或直接:

      mix bin_sentry.scan              # 总览 + Top10 持有者 + 共享二进制 + ETS 概览
      mix bin_sentry.scan --reclaim    # 先全量手动 GC 再统计(定位"不 GC 的长寿进程")
  """

  use Mix.Task

  @impl true
  def run(args) do
    {opts, _, _} = OptionParser.parse(args, strict: [reclaim: :boolean])

    Mix.shell().info("== 二进制内存总览 ==")
    Mix.shell().info("refc 二进制总占用: #{format(:erlang.memory(:binary))}")

    if opts[:reclaim] do
      %{before: b, after: a, reclaimed: r} = BinSentry.Runtime.reclaim()

      Mix.shell().info(
        "全量 GC:#{format(b)} -> #{format(a)},回收 #{format(r)}" <>
          "(回收量大说明有长寿进程迟迟不 GC,考虑 Janitor 或 hibernate_after)"
      )
    end

    Mix.shell().info("\n== Top 10 进程持有者 ==")

    for stat <- BinSentry.Runtime.top_holders(limit: 10, min_binary_bytes: 1024) do
      name = stat.name || inspect(stat.pid)

      Mix.shell().info(
        "  #{format(stat.binary_bytes)}  #{name}  " <>
          "堆=#{format(stat.heap_bytes)} 个数=#{stat.binary_count} 队列=#{stat.message_queue_len}"
      )
    end

    Mix.shell().info("\n== 跨进程共享的大二进制(>64KB)==")

    shared = BinSentry.Runtime.shared_binaries(min_size: 65_536) |> Enum.take(10)

    if shared == [] do
      Mix.shell().info("  (无)")
    else

      for {ptr, size, holders} <- shared do
        names = Enum.map_join(holders, ", ", &inspect(&1.name || &1.pid))
        Mix.shell().info("  #{format(size)} @0x#{Integer.to_string(ptr, 16)} 持有者: #{names}")
      end
    end

    Mix.shell().info("\n== ETS 表概览(Top 10)==")

    for t <- BinSentry.Runtime.ets_tables_summary() |> Enum.take(10) do
      Mix.shell().info("  #{format(t.memory_bytes)}  #{inspect(t.name)} 条数=#{t.size}")
    end
  end

  defp format(bytes) when bytes >= 1_048_576, do: "#{Float.round(bytes / 1_048_576, 1)}MB"
  defp format(bytes) when bytes >= 1024, do: "#{Float.round(bytes / 1024, 1)}KB"
  defp format(bytes), do: "#{bytes}B"
end
