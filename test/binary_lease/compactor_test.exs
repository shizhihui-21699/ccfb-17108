defmodule BinaryLease.CompactorTest do
  use ExUnit.Case, async: true

  alias BinaryLease.Runtime.Locator

  test "deep copies small retained slices" do
    big = :binary.copy("D", 2_000_000)
    <<slice::binary-size(128), _::binary>> = big
    term = %{token: slice, nested: {:ok, [slice]}}

    compacted = BinaryLease.detach(term, max_bytes: 4_096)

    assert compacted.token == slice
    assert byte_size(compacted.token) == 128
    assert :erts_debug.size(compacted.token) <= 128

    report = Locator.probe_term(fn -> compacted end, min_ref_bytes: 100_000)
    assert report.status == :ok
    assert report.binary_refs == []
  end

  test "leaves large binaries in zero-copy forwarding paths" do
    chunk = :binary.copy("Z", 2_000_000)
    assert BinaryLease.detach(chunk, max_bytes: 4_096) == chunk

    report = Locator.probe_term(fn -> chunk end, min_ref_bytes: 1_000_000)
    assert [%{size: size}] = report.binary_refs
    assert size >= 2_000_000
  end
end
