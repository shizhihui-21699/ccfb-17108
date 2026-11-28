defmodule BinSentry.Demo do
  @moduledoc """
  泄漏场景模拟器:复现车载终端接入服务的典型滞留,用于演示与回归测试。

  场景:每个终端上报一个 `packet_size` 字节的原始包,服务切出
  17 字节 VIN 和 256 字节会话令牌(证书/预共享密钥级长度),存进 ETS 和会话进程。

  注意:OTP 27+ 会把 ≤64 字节的子二进制自动拷贝,所以 17 字节的 VIN
  在新 VM 上不再滞留;但 256 字节的令牌切片仍会钉住整个原始包。
  """

  alias BinSentry.Guard

  @token_size 256

  @doc """
  模拟有泄漏的接入路径:`n` 个终端各上报一个大包,切片直接进 ETS。

  返回 `{table, 原始二进制总字节}`。ETS 里只有几十字节的有用数据,
  但 `:erlang.memory(:binary)` 会涨约 `n * packet_size`。
  """
  def simulate_leak(n \\ 100, packet_size \\ 1_000_000) do
    table = :ets.new(:leaky_sessions, [:set, :public])

    for i <- 1..n do
      packet = make_packet(i, packet_size)
      <<vin::binary-size(17), token::binary-size(@token_size), _::binary>> = packet
      :ets.insert(table, {vin, token})
    end

    {table, n * packet_size}
  end

  @doc "同样的路径,但边界处经过 `Guard.compact/1`,内存占用只有几十字节 × n。"
  def simulate_fixed(n \\ 100, packet_size \\ 1_000_000) do
    table = :ets.new(:clean_sessions, [:set, :public])

    for i <- 1..n do
      packet = make_packet(i, packet_size)
      <<vin::binary-size(17), token::binary-size(@token_size), _::binary>> = packet
      :ets.insert(table, {Guard.compact(vin), Guard.compact(token)})
    end

    {table, n * packet_size}
  end

  @doc """
  模拟"长寿进程丢弃引用但不 GC"的场景:进程处理过一个大包后进入
  空闲 receive 循环,引用已丢但 ProcBin 未回收,直到有人替它 GC。
  """
  def spawn_idle_holder(packet_size \\ 1_000_000) do
    parent = self()

    spawn_link(fn ->
      packet = make_packet(1, packet_size)
      <<_vin::binary-size(17), token::binary-size(@token_size), _::binary>> = packet
      send(parent, {:token, token})
      # 引用在此之后全部丢弃,进程进入低分配空闲循环
      idle_loop()
    end)
  end

  @doc "构造一个模拟终端数据包:17 字节 VIN + 256 字节令牌 + 随机填充。"
  def make_packet(seed, size) do
    vin = "VIN#{seed |> Integer.to_string() |> String.pad_leading(14, "0")}"
    token = :crypto.strong_rand_bytes(@token_size)
    padding = :crypto.strong_rand_bytes(size - 17 - @token_size)
    <<vin::binary, token::binary, padding::binary>>
  end

  defp idle_loop do
    receive do
      :stop -> :ok
    after
      60_000 -> idle_loop()
    end
  end
end
