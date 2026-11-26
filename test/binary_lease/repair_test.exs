defmodule BinaryLease.RepairTest do
  use ExUnit.Case, async: false

  alias BinaryLease.Runtime.Locator
  alias BinaryLease.Runtime.Repair

  test "dry run reports ETS copies without writing" do
    table = :"bl_repair_dry_#{System.unique_integer([:positive])}"
    :ets.new(table, [:set, :public, :named_table])
    on_exit(fn -> if :ets.whereis(table) != :undefined, do: :ets.delete(table) end)

    big = :binary.copy("D", 1_000_000)
    <<token::binary-size(128), _::binary>> = big
    :ets.insert(table, {:k, token})

    result = Repair.compact_ets(table, apply: false)
    assert result.changed == 1
    assert result.applied == 0

    [stored] = :ets.lookup(table, :k)
    {:k, bin} = stored
    refs = Locator.probe_term(fn -> bin end, min_ref_bytes: 500_000)
    assert length(refs.binary_refs) == 1
  end

  test "apply rewrites ETS entry and releases parent reference" do
    table = :"bl_repair_apply_#{System.unique_integer([:positive])}"
    :ets.new(table, [:set, :public, :named_table])
    on_exit(fn -> if :ets.whereis(table) != :undefined, do: :ets.delete(table) end)

    big = :binary.copy("A", 1_000_000)
    <<token::binary-size(128), _::binary>> = big
    :ets.insert(table, {:k, token})

    result = Repair.compact_ets(table, apply: true)
    assert result.changed == 1
    assert result.applied == 1

    [stored] = :ets.lookup(table, :k)
    {:k, bin} = stored
    assert byte_size(bin) == 128

    refs = Locator.probe_term(fn -> bin end, min_ref_bytes: 500_000)
    assert refs.binary_refs == []
  end
end
