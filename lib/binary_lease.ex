defmodule BinaryLease do
  @moduledoc """
  Binary memory-retention investigation and governance toolkit.

  * `audit/2` — statically find sub-binaries sent to ETS, state and messages.
  * `snapshot/1` — per-process refc binary usage and shared IDs.
  * `diagnose/1` — snapshot plus process-state/message/ETS localization.
  * `detach/2` — deep-copy small binary leaves without copying large chunks.
  """

  alias BinaryLease.Compactor
  alias BinaryLease.Runtime.Collector
  alias BinaryLease.Runtime.Doctor
  alias BinaryLease.Runtime.EtsScanner
  alias BinaryLease.Runtime.GC
  alias BinaryLease.Runtime.Locator
  alias BinaryLease.Runtime.Repair
  alias BinaryLease.Static.Analyzer

  defdelegate audit(paths, opts \\ []), to: Analyzer, as: :audit_paths
  defdelegate audit_source(source, opts \\ []), to: Analyzer

  defdelegate snapshot(opts \\ []), to: Collector
  defdelegate diagnose(opts \\ []), to: Doctor

  defdelegate locate_process(pid, opts \\ []), to: Locator
  defdelegate scan_ets(opts \\ []), to: EtsScanner, as: :scan
  defdelegate compact_ets(table, opts \\ []), to: Repair

  defdelegate binary_bytes(pid \\ self()), to: GC
  defdelegate garbage_collect(pid \\ self(), opts \\ []), to: GC
  defdelegate maybe_gc(pid \\ self(), opts \\ []), to: GC
  defdelegate reclaim_self_state(state, opts \\ []), to: GC
  defdelegate hibernate?(pid \\ self(), opts \\ []), to: GC

  @doc "Copy one binary into an independent refc/heap binary."
  def copy(binary) when is_binary(binary), do: :binary.copy(binary)

  @doc "Deep-copy small binary leaves in a term."
  def detach(term, opts \\ []), do: Compactor.compact(term, opts)
end
