defmodule BinaryLease.RuntimeLocationTest do
  use ExUnit.Case, async: false

  alias BinaryLease.Runtime.EtsScanner
  alias BinaryLease.Runtime.Locator
  alias BinaryLease.TestSession

  test "locates an ETS subbinary amplification" do
    table = :"bl_ets_#{System.unique_integer([:positive])}"
    :ets.new(table, [:set, :public, :named_table])
    on_exit(fn -> if :ets.whereis(table) != :undefined, do: :ets.delete(table) end)

    big = :binary.copy("E", 2_000_000)
    <<token::binary-size(128), _::binary>> = big
    :ets.insert(table, {:vehicle, %{token: token}})

    [report] =
      EtsScanner.scan(
        only: [table],
        max_entries_per_table: 10,
        max_probes_per_table: 5,
        min_ref_bytes: 500_000
      )

    assert report.status == :ok
    assert report.retained_ref_bytes >= 2_000_000

    assert Enum.any?(report.hits, fn hit ->
             hit.byte_size == 128 and hit.retained_bytes >= 2_000_000 and
               hit.amplification > 1_000
           end)
  end

  test "locates subbinary retained in GenServer state" do
    big = :binary.copy("P", 1_800_000)
    <<token::binary-size(128), _::binary>> = big

    {:ok, pid} = TestSession.start_link()
    on_exit(fn -> if Process.alive?(pid), do: TestSession.stop(pid) end)

    assert :ok = TestSession.put(pid, :token, token)

    location =
      Locator.locate_process(pid,
        state?: true,
        messages?: false,
        dictionary?: false,
        min_ref_bytes: 500_000,
        max_path_probes: 5,
        timeout: 2_000
      )

    assert location.state.status == :ok

    assert Enum.any?(location.state.hits, fn hit ->
             hit.byte_size == 128 and hit[:retained_bytes] >= 1_800_000
           end)
  end

  test "compacting state detaches the parent binary" do
    big = :binary.copy("C", 1_600_000)
    <<token::binary-size(128), _::binary>> = big

    {:ok, pid} = TestSession.start_link(%{token: token})
    on_exit(fn -> if Process.alive?(pid), do: TestSession.stop(pid) end)

    result =
      BinaryLease.Runtime.Repair.compact_process(pid,
        apply: true,
        max_bytes: 4_096,
        timeout: 2_000
      )

    assert result.reclaimed_bytes >= 1_500_000

    location =
      Locator.locate_process(pid,
        state?: true,
        messages?: false,
        min_ref_bytes: 500_000,
        max_path_probes: 5
      )

    refute Enum.any?(location.state.hits, &(&1[:retained_bytes] >= 1_000_000))
  end
end
