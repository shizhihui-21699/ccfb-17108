defmodule BinSentry.JanitorTest do
  use ExUnit.Case, async: false

  alias BinSentry.{Demo, Janitor}

  test "扫描并手动 GC 高占用进程" do

    pid = Demo.spawn_idle_holder(2_000_000)
    assert_receive {:token, _token}

    {:ok, janitor} =
      Janitor.start_link(
        name: nil,
        interval: 60_000,
        min_binary_bytes: 1_000_000
      )

    Janitor.sweep_now(janitor)
    report = wait_for_report(janitor)

    assert Enum.any?(report.swept, &(&1.pid == pid))
    assert :erlang.process_info(pid, :binary) == {:binary, []}

    stats = Janitor.stats(janitor)
    assert stats.runs == 1
    assert stats.gc_count >= 1

    GenServer.stop(janitor)
    send(pid, :stop)
  end

  test "dry_run 只报告不动手" do
    pid = Demo.spawn_idle_holder(2_000_000)
    assert_receive {:token, _token}

    {:ok, janitor} =
      Janitor.start_link(
        name: nil,
        interval: 60_000,
        min_binary_bytes: 1_000_000,
        dry_run: true
      )

    Janitor.sweep_now(janitor)
    report = wait_for_report(janitor)

    entry = Enum.find(report.swept, &(&1.pid == pid))
    assert entry.action == :report
    # 未 GC,引用仍在(进程自己没跑 GC 的话)
    assert Janitor.stats(janitor).gc_count == 0

    GenServer.stop(janitor)
    send(pid, :stop)
  end

  test "exclude 名单跳过零拷贝转发进程" do
    pid = Demo.spawn_idle_holder(2_000_000)
    assert_receive {:token, _token}
    Process.register(pid, :zero_copy_relay)

    {:ok, janitor} =
      Janitor.start_link(
        name: nil,
        interval: 60_000,
        min_binary_bytes: 1_000_000,
        exclude: [:zero_copy_relay]
      )

    Janitor.sweep_now(janitor)
    report = wait_for_report(janitor)

    refute Enum.any?(report.swept, &(&1.pid == pid))

    GenServer.stop(janitor)
    send(pid, :stop)
  end

  defp wait_for_report(janitor) do
    case Janitor.last_report(janitor) do
      nil ->
        Process.sleep(20)
        wait_for_report(janitor)

      report ->
        report
    end
  end
end
