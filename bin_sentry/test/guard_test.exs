defmodule BinSentry.GuardTest do
  use ExUnit.Case, async: true

  alias BinSentry.Guard

  defp big_packet(size \\ 1_000_000) do
    :crypto.strong_rand_bytes(size)
  end

  test "滞留切片被拷贝,切断对原始大包的引用" do
    packet = big_packet()
    <<token::binary-size(256), _::binary>> = packet

    assert :binary.referenced_byte_size(token) == 1_000_000

    compacted = Guard.compact(token)
    assert compacted == token
    assert :binary.referenced_byte_size(compacted) == 256
  end

  test "大分片不拷贝(零拷贝保护线)" do
    packet = big_packet(10_000_000)
    <<chunk::binary-size(100_000), _::binary>> = packet

    # 100KB 分片超过默认 max_copy_bytes(1KB),原样放行
    assert Guard.compact(chunk) == chunk
    assert :binary.referenced_byte_size(Guard.compact(chunk)) == 10_000_000
  end

  test "完整二进制(非切片)不拷贝" do
    bin = big_packet(100_000)
    assert Guard.compact(bin) == bin
  end

  test "堆二进制(<=64 字节)不拷贝" do
    bin = "small"
    assert Guard.compact(bin) == bin
  end

  test "compact_term 深度处理嵌套结构" do
    packet = big_packet()
    <<vin::binary-size(128), token::binary-size(256), _::binary>> = packet

    term = {:session, vin, %{token: token, meta: [1, 2, 3]}}
    {:session, vin2, %{token: token2, meta: meta}} = Guard.compact_term(term)

    assert vin2 == vin
    assert token2 == token
    assert meta == [1, 2, 3]
    assert :binary.referenced_byte_size(vin2) == 128
    assert :binary.referenced_byte_size(token2) == 256
  end

  test "compact_term 遵守总拷贝预算" do
    packet = big_packet(10_000_000)
    slices = for i <- 0..9, do: :binary.part(packet, i * 100, 100)

    # 预算只够拷 3 个(每个 100 字节)
    result = Guard.compact_term(slices, total_budget: 300)

    copied = Enum.count(result, &(:binary.referenced_byte_size(&1) == 100))
    kept = Enum.count(result, &(:binary.referenced_byte_size(&1) == 10_000_000))
    assert copied == 3
    assert kept == 7
  end

  test "ets_insert 包装" do
    table = :ets.new(:guard_test, [:set, :public])
    packet = big_packet()
    <<token::binary-size(256), _::binary>> = packet

    assert Guard.ets_insert(table, {:key, token})
    [{:key, stored}] = :ets.lookup(table, :key)
    assert stored == token
    assert :binary.referenced_byte_size(stored) == 256
  end

  test "send_clean 包装" do
    packet = big_packet()
    <<token::binary-size(256), _::binary>> = packet

    Guard.send_clean(self(), {:token, token})
    assert_received {:token, got}
    assert got == token
    assert :binary.referenced_byte_size(got) == 256
  end
end
