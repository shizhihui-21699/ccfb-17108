defmodule BinaryLease.WatchdogTest do
  use ExUnit.Case, async: false

  test("run_once returns a snapshot and no action in report-only mode") do
    {:ok, pid} = BinaryLease.Watchdog.start_link(name: nil, interval_ms: 60_000)

    assert %{report: report, actions: []} = BinaryLease.Watchdog.run_once(pid)
    assert is_integer(report.process_count)
    assert is_map(report.totals)

    GenServer.stop(pid)
  end
end
