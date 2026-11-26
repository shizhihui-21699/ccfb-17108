defmodule BinaryLease.Runtime.Collector do
  @moduledoc """
  Collects per-process references to reference-counted binaries.

  `Process.info(pid, :binary)` returns entries of the form
  `{id, size, refcount}`. The same `id` can be returned for several pids when
  a refc binary is shared, so this module keeps both per-process totals and a
  de-duplicated global view.
  """

  @default_min_bytes 65_536

  @type snapshot :: map()

  @spec snapshot(keyword()) :: snapshot()
  def snapshot(opts \\ []) do
    min_bytes = Keyword.get(opts, :min_bytes, @default_min_bytes)
    include_small_refs? = Keyword.get(opts, :include_small_refs?, false)

    collected =
      Process.list()
      |> Enum.map(&collect_process(&1, min_bytes, include_small_refs?))
      |> Enum.reject(&is_nil/1)

    processes =
      collected
      |> Enum.map(&elem(&1, 0))
      |> Enum.sort_by(& &1.retained_bytes, :desc)

    binaries = aggregate_binaries(collected)
    shared = Enum.filter(binaries, &(&1.process_holder_count >= 2))

    %{
      collected_at: DateTime.utc_now(),
      beam_memory: beam_memory(),
      word_size: :erlang.system_info(:wordsize),
      process_count: length(processes),
      binary_count: length(binaries),
      totals: %{
        process_attributed_bytes: Enum.sum(Enum.map(processes, & &1.retained_bytes)),
        unique_bytes: Enum.sum(Enum.map(binaries, & &1.size)),
        shared_bytes: Enum.sum(Enum.map(shared, & &1.size)),
        large_process_count: Enum.count(processes, &(&1.retained_bytes >= min_bytes))
      },
      binaries: Enum.sort_by(binaries, & &1.size, :desc),
      processes: processes,
      warnings: []
    }
  end

  @spec process_usage(pid(), keyword()) :: map() | nil
  def process_usage(pid, opts \\ []) do
    min_bytes = Keyword.get(opts, :min_bytes, @default_min_bytes)
    include_small_refs? = Keyword.get(opts, :include_small_refs?, false)

    case collect_process(pid, min_bytes, include_small_refs?) do
      {usage, _raw} -> usage
      nil -> nil
    end
  end

  defp collect_process(pid, min_bytes, include_small_refs?) when is_pid(pid) do
    keys = [
      :registered_name,
      :initial_call,
      :current_function,
      :status,
      :memory,
      :message_queue_len,
      :binary
    ]

    case Process.info(pid, keys) do
      nil ->
        nil

      info ->
        raw_refs = info[:binary] || []

        refs =
          for {id, size, refcount} <- raw_refs,
              include_small_refs? or size >= min_bytes do
            %{id: id, size: size, refcount: refcount}
          end

        usage = %{
          pid: pid,
          pid_label: inspect(pid),
          registered_name: normalize_name(info[:registered_name]),
          initial_call: format_mfa(info[:initial_call]),
          current_function: format_mfa(info[:current_function]),
          status: info[:status],
          memory_bytes: info[:memory],
          message_queue_len: info[:message_queue_len],
          ref_count: length(raw_refs),
          retained_bytes: raw_refs |> Enum.map(&elem(&1, 1)) |> Enum.sum(),
          large_refs: Enum.sort_by(refs, & &1.size, :desc)
        }

        {usage, raw_refs}
    end
  end

  defp aggregate_binaries(collected) do
    collected
    |> Enum.reduce(%{}, fn {proc, raw_refs}, acc ->
      Enum.reduce(raw_refs, acc, fn {id, size, refcount}, by_id ->
        entry =
          Map.get(by_id, id, %{
            id: id,
            size: size,
            refcount: refcount,
            process_holders: [],
            process_holder_count: 0
          })

        holders = [proc.pid_label | entry.process_holders] |> Enum.uniq()

        Map.put(by_id, id, %{
          entry
          | size: size,
            refcount: refcount,
            process_holders: holders,
            process_holder_count: length(holders)
        })
      end)
    end)
    |> Map.values()
    |> Enum.map(fn entry ->
      shared? = entry.process_holder_count >= 2

      entry
      |> Map.put(:shared?, shared?)
      |> Map.put(:holder_kinds, [:process])
    end)
  end

  defp beam_memory do
    :erlang.memory() |> Map.new()
  end

  defp normalize_name([]), do: nil
  defp normalize_name(name) when is_atom(name), do: name
  defp normalize_name(other), do: other

  defp format_mfa({m, f, a}) when is_atom(m) and is_atom(f) and is_integer(a) do
    "#{inspect(m)}.#{f}/#{a}"
  end

  defp format_mfa(other), do: inspect(other)
end
