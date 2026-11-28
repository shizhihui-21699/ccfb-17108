defmodule BinSentry.Runtime do
  @moduledoc """
  运行时排查:按进程统计引用计数二进制(refc binary)占用,定位共享持有者,体检 ETS。

  ## 核心原理

    * `Process.info(pid, :binary)` 返回该进程当前引用的全部 refc 二进制:
      `[{地址, 大小, 引用计数}]`。一个进程堆很小但挂着几十 MB 的 refc 二进制,
      基本就是子二进制滞留。
    * 同一地址出现在多个进程下,说明这个二进制被**跨进程共享**(消息传递、
      ETS、显式传递),所有持有者都释放后才会真正回收。
    * `:binary.referenced_byte_size/1` 返回子二进制背后原始二进制的大小,
      远大于 `byte_size/1` 即为滞留嫌疑。
    * 很多长寿进程分配很少、迟迟不触发 GC,引用早已丢弃但 ProcBin 没回收——
      这类用 `reclaim/0`(等价于 `recon:bin_leak/1` 的思路)先全量 GC 再看。

  ## 开销提示

  扫描全部进程的 `:binary` 信息有一定开销,生产环境建议:
  用 `top_holders/2` 限制返回数量,或通过 `:pids` 选项只扫指定进程子集。
  """

  @typedoc "单个进程的二进制占用画像"
  @type process_stat :: %{
          pid: pid(),
          name: atom() | nil,
          current_function: mfa() | nil,
          heap_bytes: non_neg_integer(),
          message_queue_len: non_neg_integer(),
          binary_count: non_neg_integer(),
          binary_bytes: non_neg_integer(),
          top_binaries: [{non_neg_integer(), non_neg_integer()}]
        }

  @doc """
  扫描进程,返回按 refc 二进制总字节降序的画像列表。

  ## 选项

    * `:limit` - 返回前 N 个,默认 `:all`
    * `:pids` - 只扫描指定进程,默认全部
    * `:min_binary_bytes` - 过滤掉低于阈值的,默认 0
  """
  @spec top_holders(keyword()) :: [process_stat()]
  def top_holders(opts \\ []) do
    pids = Keyword.get(opts, :pids, Process.list())
    min_bytes = Keyword.get(opts, :min_binary_bytes, 0)

    stats =
      pids
      |> Enum.map(&process_stat/1)
      |> Enum.reject(&is_nil/1)
      |> Enum.filter(&(&1.binary_bytes >= min_bytes))
      |> Enum.sort_by(& &1.binary_bytes, :desc)

    case Keyword.get(opts, :limit, :all) do
      :all -> stats
      n -> Enum.take(stats, n)
    end
  end

  @doc "单个进程的二进制占用画像,进程已退出返回 nil。"
  @spec process_stat(pid()) :: process_stat() | nil
  def process_stat(pid) do
    case Process.info(pid, [
           :binary,
           :registered_name,
           :current_function,
           :memory,
           :message_queue_len
         ]) do
      nil ->
        nil

      info ->
        bins = Keyword.get(info, :binary, [])

        top =
          bins
          |> Enum.map(fn {_ptr, size, refc} -> {size, refc} end)
          |> Enum.sort(:desc)
          |> Enum.take(5)

        %{
          pid: pid,
          name: info[:registered_name] |> nil_if_empty(),
          current_function: info[:current_function],
          heap_bytes: info[:memory],
          message_queue_len: info[:message_queue_len],
          binary_count: length(bins),
          binary_bytes: Enum.reduce(bins, 0, fn {_p, s, _r}, acc -> acc + s end),
          top_binaries: top
        }
    end
  end

  @doc """
  找出被多个进程共享的 refc 二进制。

  返回 `[{地址, 大小, [持有者画像]}]`,按大小降序。
  共享本身不是问题(零拷贝转发就靠它),但如果一个大二进制
  的持有者里混着"堆很小、看起来只切了一刀"的进程,就是滞留嫌疑。
  """
  @spec shared_binaries(keyword()) :: [{non_neg_integer(), non_neg_integer(), [process_stat()]}]
  def shared_binaries(opts \\ []) do
    pids = Keyword.get(opts, :pids, Process.list())
    min_size = Keyword.get(opts, :min_size, 64)

    pids
    |> Enum.flat_map(fn pid ->
      case Process.info(pid, :binary) do
        {:binary, bins} -> Enum.map(bins, fn {ptr, size, _refc} -> {ptr, size, pid} end)
        _ -> []
      end
    end)
    |> Enum.group_by(fn {ptr, _size, _pid} -> ptr end)
    |> Enum.filter(fn {_ptr, entries} -> length(entries) > 1 end)
    |> Enum.map(fn {ptr, entries} ->
      size = entries |> hd() |> elem(1)
      holders = entries |> Enum.map(&elem(&1, 2)) |> Enum.uniq() |> Enum.map(&process_stat/1)
      {ptr, size, Enum.reject(holders, &is_nil/1)}
    end)
    |> Enum.filter(fn {_ptr, size, _holders} -> size >= min_size end)
    |> Enum.sort_by(fn {_ptr, size, _holders} -> size end, :desc)
  end

  @doc "定位持有指定地址二进制的所有进程(地址来自 `top_holders/1` 或 shared_binaries/1)。"
  @spec find_holders(non_neg_integer()) :: [process_stat()]
  def find_holders(ptr) when is_integer(ptr) do
    Process.list()
    |> Enum.filter(fn pid ->
      case Process.info(pid, :binary) do
        {:binary, bins} -> Enum.any?(bins, fn {p, _s, _r} -> p == ptr end)
        _ -> false
      end
    end)
    |> Enum.map(&process_stat/1)
    |> Enum.reject(&is_nil/1)
  end

  @doc """
  全量手动 GC 后对比 `:erlang.memory(:binary)` 变化。

  返回 `%{before: b, after: a, reclaimed: b - a}`。
  `reclaimed` 很大说明大量 ProcBin 是"引用已丢但 GC 没跑"——
  应调整相关进程的 GC 策略(见 `BinSentry.Janitor`)。
  """
  @spec reclaim() :: %{before: non_neg_integer(), after: non_neg_integer(), reclaimed: integer()}
  def reclaim do
    before_mem = :erlang.memory(:binary)
    Enum.each(Process.list(), &:erlang.garbage_collect/1)
    after_mem = :erlang.memory(:binary)
    %{before: before_mem, after: after_mem, reclaimed: before_mem - after_mem}
  end

  @doc """
  体检一张 ETS 表:抽样检查其中的子二进制滞留。

  返回 `%{table, sampled, leaky_entries, wasted_bytes, examples}`。
  `wasted_bytes` 是"原始二进制大小 - 实际使用大小"的合计下界。

  ## 选项

    * `:sample` - 最多抽样条数,默认 1000
    * `:min_ratio` - 原始大小 / 实际大小 超过该倍数才算滞留,默认 4
    * `:min_slack` - 原始大小超出实际大小至少这么多字节才算,默认 64
  """
  @spec ets_scan(:ets.table(), keyword()) :: map()
  def ets_scan(table, opts \\ []) do
    sample = Keyword.get(opts, :sample, 1_000)
    ratio = Keyword.get(opts, :min_ratio, 4)
    slack = Keyword.get(opts, :min_slack, 64)

    {leaky, wasted, sampled} =
      table
      |> stream_entries(sample)
      |> Enum.reduce({[], 0, 0}, fn entry, {leaky, wasted, sampled} ->
        case find_leaky_in_term(entry, ratio, slack) do
          [] ->
            {leaky, wasted, sampled + 1}

          hits ->
            entry_waste = Enum.reduce(hits, 0, fn {used, total}, acc -> acc + total - used end)
            {[{entry, hits} | leaky], wasted + entry_waste, sampled + 1}
        end
      end)

    %{
      table: table,
      sampled: sampled,
      leaky_entries: length(leaky),
      wasted_bytes: wasted,
      examples: leaky |> Enum.take(5) |> Enum.map(fn {entry, hits} -> {entry, hits} end)
    }
  end

  @doc "所有 ETS 表的内存概览(字节)。"
  @spec ets_tables_summary() :: [map()]
  def ets_tables_summary do
    word = :erlang.system_info(:wordsize)

    for t <- :ets.all() do
      %{
        table: t,
        name: safe_ets_info(t, :name),
        size: safe_ets_info(t, :size),
        memory_bytes: (safe_ets_info(t, :memory) || 0) * word,
        owner: safe_ets_info(t, :owner)
      }
    end
    |> Enum.sort_by(& &1.memory_bytes, :desc)
  end

  @doc """
  检查一个 term 里的所有二进制,返回 `[{实际大小, 原始大小}]` 滞留列表。

  可单独用于消息、进程状态快照等任意数据的体检:

      BinSentry.Runtime.find_leaky_in_term({:ok, slice}, 4, 64)
  """
  @spec find_leaky_in_term(term(), pos_integer(), non_neg_integer()) ::
          [{non_neg_integer(), non_neg_integer()}]
  def find_leaky_in_term(term, min_ratio \\ 4, min_slack \\ 64) do
    walk(term, min_ratio, min_slack, [])
  end

  ## ---- 内部实现 ----

  defp walk(bin, ratio, slack, acc) when is_binary(bin) do
    size = byte_size(bin)
    ref = :binary.referenced_byte_size(bin)

    if ref > size and ref >= size * ratio and ref - size >= slack do
      [{size, ref} | acc]
    else
      acc
    end
  end

  defp walk(tuple, ratio, slack, acc) when is_tuple(tuple) do
    tuple |> Tuple.to_list() |> walk(ratio, slack, acc)
  end

  defp walk([h | t], ratio, slack, acc) do
    walk(t, ratio, slack, walk(h, ratio, slack, acc))
  end

  defp walk(map, ratio, slack, acc) when is_map(map) do
    map |> Map.to_list() |> walk(ratio, slack, acc)
  end

  defp walk(_other, _ratio, _slack, acc), do: acc

  # 用 select continuation 分块遍历,避免 tab2list 一次性载入大表
  defp stream_entries(table, limit) do
    Stream.resource(
      fn -> {:first, limit} end,
      fn
        :done ->
          {:halt, :done}

        {:first, remaining} ->
          step(:ets.select(table, [{:_, [], [:"$_"]}], remaining), remaining)

        {:cont, cont, remaining} ->
          step(:ets.select(cont), remaining)
      end,
      fn _ -> :ok end
    )
  end

  defp step(:"$end_of_table", _remaining), do: {[], :done}

  defp step({entries, cont}, remaining) do
    remaining = remaining - length(entries)

    if remaining <= 0 do
      {entries, :done}
    else
      {entries, {:cont, cont, remaining}}
    end
  end

  defp safe_ets_info(table, key) do
    :ets.info(table, key)
  rescue
    ArgumentError -> nil
  end

  defp nil_if_empty([]), do: nil
  defp nil_if_empty(name), do: name
end
