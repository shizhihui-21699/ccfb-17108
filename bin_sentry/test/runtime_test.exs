defmodule BinSentry.RuntimeTest do
  use ExUnit.Case, async: false

  alias BinSentry.{Demo, Runtime}

  # 让进程把切片保留在循环状态里,防止被编译器当作未使用而丢弃
  defp hold(bin) do
    receive do
      :stop ->
        :ok

      {:ping, from} ->
        send(from, {:pong, byte_size(bin)})
        hold(bin)
    end
  end

  test "top_holders 找到持有大二进制的进程" do
    parent = self()

    pid =
      spawn(fn ->
        packet = Demo.make_packet(1, 2_000_000)
        <<_vin::binary-size(17), token::binary-size(256), _::binary>> = packet
        send(parent, :holding)
        hold(token)
      end)

    assert_receive :holding

    stat = Runtime.process_stat(pid)
    assert stat.binary_bytes >= 2_000_000
    assert stat.binary_count >= 1

    holders = Runtime.top_holders(pids: [pid], min_binary_bytes: 1_000_000)
    assert [%{pid: ^pid}] = holders

    send(pid, :stop)
  end

  test "shared_binaries 定位跨进程共享" do
    packet = Demo.make_packet(1, 500_000)
    parent = self()

    pid =
      spawn(fn ->
        receive do
          {:shared, bin} ->
            send(parent, :got_it)
            hold(bin)
        end
      end)

    send(pid, {:shared, packet})
    assert_receive :got_it

    shared = Runtime.shared_binaries(min_size: 100_000, pids: [self(), pid])

    assert Enum.any?(shared, fn {_ptr, size, holders} ->
             size == 500_000 and length(holders) == 2
           end)

    send(pid, :stop)
  end

  test "reclaim 回收长寿进程已丢弃的引用" do
    pid = Demo.spawn_idle_holder(2_000_000)
    assert_receive {:token, _token}

    # 进程已丢弃引用但未必 GC;替它 GC 后二进制占用应消失
    :erlang.garbage_collect(pid)
    stat = Runtime.process_stat(pid)
    assert stat.binary_bytes < 100_000

    send(pid, :stop)
  end

  test "ets_scan 检出表里的滞留切片" do
    {table, _bytes} = Demo.simulate_leak(20, 100_000)

    report = Runtime.ets_scan(table, sample: 100)
    assert report.sampled == 20
    assert report.leaky_entries == 20
    assert report.wasted_bytes > 20 * 99_000

    :ets.delete(table)
  end

  test "ets_scan 放行治理后的表" do
    {table, _bytes} = Demo.simulate_fixed(20, 100_000)

    report = Runtime.ets_scan(table, sample: 100)
    assert report.leaky_entries == 0
    assert report.wasted_bytes == 0

    :ets.delete(table)
  end

  test "find_leaky_in_term 直接体检任意数据" do
    packet = Demo.make_packet(1, 1_000_000)
    <<_vin::binary-size(17), token::binary-size(256), _::binary>> = packet

    assert [{256, 1_000_000}] = Runtime.find_leaky_in_term({:ok, token})
    assert [] = Runtime.find_leaky_in_term({:ok, "small"})
  end

  test "泄漏模拟器 vs 治理后:binary 内存差两个数量级" do
    :erlang.garbage_collect()
    baseline = :erlang.memory(:binary)

    {leaky_table, _} = Demo.simulate_leak(50, 200_000)
    :erlang.garbage_collect()
    leaky_growth = :erlang.memory(:binary) - baseline
    :ets.delete(leaky_table)

    :erlang.garbage_collect()
    baseline2 = :erlang.memory(:binary)

    {fixed_table, _} = Demo.simulate_fixed(50, 200_000)
    :erlang.garbage_collect()
    fixed_growth = :erlang.memory(:binary) - baseline2
    :ets.delete(fixed_table)

    # 泄漏路径钉住约 50 * 200KB ≈ 10MB;治理后只剩几十字节级
    assert leaky_growth > 9_000_000
    assert fixed_growth < 1_000_000
  end
end
