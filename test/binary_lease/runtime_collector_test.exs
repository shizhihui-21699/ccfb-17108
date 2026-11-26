defmodule BinaryLease.RuntimeCollectorTest do
  use ExUnit.Case, async: false

  alias BinaryLease.Runtime.Collector

  test "counts refc binary retention per process" do
    pid =
      spawn(fn ->
        big = :binary.copy("V", 1_500_000)
        <<token::binary-size(128), _::binary>> = big
        Process.put(:token, token)

        receive do
          :stop -> :ok
        end
      end)

    on_exit(fn -> if Process.alive?(pid), do: send(pid, :stop) end)

    usage =
      wait_until(fn ->
        u = Collector.process_usage(pid, min_bytes: 1_000_000)
        if u && u.retained_bytes >= 1_500_000, do: u
      end)

    assert usage.pid == pid
    assert usage.retained_bytes >= 1_500_000
    assert Enum.any?(usage.large_refs, &(&1.size >= 1_500_000))

    snapshot = Collector.snapshot(min_bytes: 1_000_000)
    assert process_report = Enum.find(snapshot.processes, &(&1.pid == pid))
    assert process_report.retained_bytes >= 1_500_000
  end

  test "aggregates a shared refc binary across holders" do
    big = :binary.copy("S", 1_200_000)
    <<token::binary-size(128), _::binary>> = big

    parent = self()

    pids =
      for _ <- 1..2 do
        spawn(fn ->
          receive do
            {:token, bin} ->
              Process.put(:token, bin)
              send(parent, :ready)

              receive do
                :stop -> :ok
              end
          end
        end)
      end

    on_exit(fn ->
      Enum.each(pids, fn pid -> if Process.alive?(pid), do: send(pid, :stop) end)
    end)

    Enum.each(pids, &send(&1, {:token, token}))
    Enum.each(1..2, fn _ -> assert_receive :ready, 1_000 end)

    shared =
      wait_until(fn ->
        snapshot = Collector.snapshot(min_bytes: 1_000_000)

        Enum.find(snapshot.binaries, fn bin ->
          bin.size >= 1_200_000 and bin.process_holder_count >= 2
        end)
      end)

    assert shared
    assert shared.shared?
    assert shared.process_holder_count >= 2
  end

  defp wait_until(fun, attempts \\ 100)

  defp wait_until(_fun, 0), do: nil

  defp wait_until(fun, attempts) do
    case fun.() do
      nil ->
        Process.sleep(20)
        wait_until(fun, attempts - 1)

      false ->
        Process.sleep(20)
        wait_until(fun, attempts - 1)

      result ->
        result
    end
  end
end
