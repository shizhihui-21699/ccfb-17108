defmodule BinaryLease.Runtime.Repair do
  @moduledoc """
  Explicit, opt-in repair operations for retained small binaries.
  """

  alias BinaryLease.Compactor
  alias BinaryLease.Runtime.GC

  @doc """
  Copy small binary leaves in ETS objects.

  This is a dry run unless `apply: true` is given. Large binaries are left
  untouched by `BinaryLease.Compactor`; pass `:max_bytes` to tune the copy
  boundary. Bag tables use `:ets.delete_object/2` before reinserting.
  """
  def compact_ets(table, opts \\ []) do
    apply? = Keyword.get(opts, :apply, false)
    max_entries = Keyword.get(opts, :max_entries, 10_000)
    compact_opts = Keyword.take(opts, [:max_bytes, :copy?])

    with :ok <- check_writable(table, apply?) do
      acc = %{scanned: 0, changed: 0, applied: 0, errors: [], truncated: false}

      result =
        try do
          :ets.foldl(
            fn object, state ->
              if limit_reached?(state.scanned, max_entries) do
                throw({:binary_lease_limit, %{state | truncated: true}})
              end

              {compacted, compact_stats} =
                Compactor.compact_detailed(object, compact_opts)

              changed? = compact_stats.copied_binaries > 0
              state = %{state | scanned: state.scanned + 1}

              state =
                if changed? do
                  state = %{state | changed: state.changed + 1}

                  if apply? do
                    replace_object(table, object, compacted, state)
                  else
                    state
                  end
                else
                  state
                end

              state
            end,
            acc,
            table
          )
        catch
          {:binary_lease_limit, state} -> state
          kind, reason -> %{acc | errors: ["#{kind}: #{inspect(reason)}"]}
        end

      maybe_gc_after_apply(apply?, opts)
      Map.merge(result, %{table: inspect(table), applied?: apply?})
    end
  end

  @doc "Replace a process state with a compacted term. Requires `apply: true`."
  def compact_process(pid, opts \\ []) do
    if Keyword.get(opts, :apply, false) do
      GC.compact_process_state(pid, opts)
    else
      state = :sys.get_state(pid, Keyword.get(opts, :timeout, 5_000))

      {_compacted, stats} =
        Compactor.compact_detailed(state, Keyword.take(opts, [:max_bytes, :copy?]))

      %{
        pid: inspect(pid),
        dry_run: true,
        would_change?: stats.copied_binaries > 0,
        compact_stats: stats,
        state_bytes: :erlang.external_size(state)
      }
    end
  end

  defp check_writable(_table, false), do: :ok

  defp check_writable(table, true) do
    case :ets.info(table) do
      :undefined ->
        {:error, :undefined_table}

      info ->
        self = self()

        if info[:protection] == :public or info[:owner] == self do
          :ok
        else
          {:error, {:table_not_writable_from_this_process, info[:protection], info[:owner]}}
        end
    end
  end

  defp replace_object(table, old, new, state) do
    type = :ets.info(table, :type)

    case type do
      :set ->
        :ets.insert(table, new)

      :ordered_set ->
        :ets.insert(table, new)

      _bag ->
        :ets.delete_object(table, old)
        :ets.insert(table, new)
    end

    %{state | applied: state.applied + 1}
  rescue
    exception ->
      update_in(state.errors, &[Exception.message(exception) | &1])
  end

  defp limit_reached?(_count, :infinity), do: false
  defp limit_reached?(count, max) when is_integer(max), do: count >= max

  defp maybe_gc_after_apply(false, _opts), do: :ok

  defp maybe_gc_after_apply(true, opts) do
    if Keyword.get(opts, :gc?, true), do: :erlang.garbage_collect(self())
    :ok
  end
end
