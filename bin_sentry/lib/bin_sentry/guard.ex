defmodule BinSentry.Guard do
  @moduledoc """
  边界治理:在数据进入 ETS / 进程状态 / 消息 之前,按需把子二进制拷贝成独立二进制。

  ## 设计原则:只拷该拷的

  `:binary.copy/1` 会把子二进制复制成独立二进制,切断对原始大包的引用。
  但**无脑全量拷贝会拖垮零拷贝转发路径**(大文件分片转发、媒体流中继),
  所以拷贝决策基于三个条件,同时满足才拷:

    1. **是子二进制**:`:binary.referenced_byte_size(bin) > byte_size(bin)`
    2. **浪费足够大**:原始大小 ≥ 实际大小 × `:min_ratio`,且差值 ≥ `:min_slack`
    3. **拷贝足够便宜**:实际大小 ≤ `:max_copy_bytes`(默认 1KB)

  第 3 条是零拷贝保护线:车辆标识、会话令牌这类几十字节的小切片会被拷贝;
  几百 KB / 几 MB 的大分片原样放行,继续走共享引用,不产生额外拷贝。

  ## 用法

      # 单值
      :ets.insert(:sessions, {vin, BinSentry.Guard.compact(token)})

      # 嵌套结构(消息、状态),带总拷贝预算
      GenServer.cast(pid, BinSentry.Guard.compact_term(event))

      # 便捷包装
      BinSentry.Guard.ets_insert(:sessions, {vin, token})
      BinSentry.Guard.send_clean(pid, {:chunk, meta, payload})
  """

  @default_max_copy_bytes 1_024
  @default_min_ratio 4
  @default_min_slack 64
  @default_total_budget 65_536

  @doc """
  按需压缩单个二进制。返回原值或 `:binary.copy/1` 后的独立二进制。

  ## 选项

    * `:max_copy_bytes` - 超过该大小的二进制永不拷贝(零拷贝保护线),默认 #{@default_max_copy_bytes}
    * `:min_ratio` - 原始/实际大小比达到该倍数才拷,默认 #{@default_min_ratio}
    * `:min_slack` - 原始大小超出实际大小至少该字节数才拷,默认 #{@default_min_slack}
  """
  @spec compact(binary(), keyword()) :: binary()
  def compact(bin, opts \\ [])

  def compact(bin, opts) when is_binary(bin) do
    if copy?(bin, opts), do: :binary.copy(bin), else: bin
  end

  @doc """
  深度压缩一个 term(元组/列表/map 里的所有二进制),带总拷贝字节预算。

  预算由 `:total_budget` 控制(默认 #{@default_total_budget} 字节),
  防止病态大 term 造成长尾延迟;预算用完后剩余二进制原样保留。
  """
  @spec compact_term(term(), keyword()) :: term()
  def compact_term(term, opts \\ []) do
    budget = Keyword.get(opts, :total_budget, @default_total_budget)
    {result, _spent} = do_compact(term, opts, budget)
    result
  end

  @doc "`:ets.insert/2` 的压缩包装:对象先过 `compact_term/2` 再入库。"
  @spec ets_insert(:ets.table(), tuple() | [tuple()], keyword()) :: true
  def ets_insert(table, object_or_objects, opts \\ []) do
    :ets.insert(table, compact_term(object_or_objects, opts))
  end

  @doc "`send/2` 的压缩包装:消息先过 `compact_term/2` 再发送。"
  @spec send_clean(pid() | atom(), term(), keyword()) :: term()
  def send_clean(dest, message, opts \\ []) do
    send(dest, compact_term(message, opts))
  end

  @doc "判断一个二进制是否会被 `compact/2` 拷贝(用于测试与调试)。"
  @spec copy?(binary(), keyword()) :: boolean()
  def copy?(bin, opts) when is_binary(bin) do
    max_copy = Keyword.get(opts, :max_copy_bytes, @default_max_copy_bytes)
    min_ratio = Keyword.get(opts, :min_ratio, @default_min_ratio)
    min_slack = Keyword.get(opts, :min_slack, @default_min_slack)

    size = byte_size(bin)
    ref = :binary.referenced_byte_size(bin)

    ref > size and
      size <= max_copy and
      ref >= size * min_ratio and
      ref - size >= min_slack
  end

  ## ---- 内部实现 ----

  # 返回 {新term, 剩余预算}
  defp do_compact(bin, opts, budget) when is_binary(bin) do
    if budget >= byte_size(bin) and copy?(bin, opts) do
      {:binary.copy(bin), budget - byte_size(bin)}
    else
      {bin, budget}
    end
  end

  defp do_compact(tuple, opts, budget) when is_tuple(tuple) do
    {list, budget} = do_compact(Tuple.to_list(tuple), opts, budget)
    {List.to_tuple(list), budget}
  end

  defp do_compact([h | t], opts, budget) do
    {h2, budget} = do_compact(h, opts, budget)
    {t2, budget} = do_compact(t, opts, budget)
    {[h2 | t2], budget}
  end

  defp do_compact(map, opts, budget) when is_map(map) and map_size(map) > 0 do
    {pairs, budget} =
      Enum.map_reduce(map, budget, fn {k, v}, acc ->
        {k2, acc} = do_compact(k, opts, acc)
        {v2, acc} = do_compact(v, opts, acc)
        {{k2, v2}, acc}
      end)

    {Map.new(pairs), budget}
  end

  defp do_compact(other, _opts, budget), do: {other, budget}
end
