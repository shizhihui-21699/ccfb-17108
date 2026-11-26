defmodule BinaryLease.Runtime.EtsScanner do
  @moduledoc """
  Scans ETS entries for small binary leaves that retain large refc binaries.
  """

  alias BinaryLease.Runtime.Locator
  alias BinaryLease.TermScanner

  @default_max_entries 50
  @default_max_hits_per_entry 20
  @default_max_probes_per_table 5

  @spec scan(keyword()) :: [map()]
  def scan(opts \\ []) do
    only = Keyword.get(opts, :only)
    exclude = Keyword.get(opts, :exclude, [])
    max_tables = Keyword.get(opts, :max_tables)

    tables =
      :ets.all()
      |> Enum.map(&table_metadata/1)
      |> Enum.reject(&is_nil/1)
      |> filter_only(only)
      |> filter_exclude(exclude)
      |> Enum.sort_by(& &1.memory_bytes, :desc)
      |> maybe_take(max_tables)

    Enum.map(tables, &scan_table(&1.ref, &1, opts))
  end

  @spec scan_table(:ets.table(), keyword()) :: map()
  def scan_table(table, opts \\ []) do
    meta = table_metadata(table) || %{ref: table, ref_label: inspect(table)}
    scan_table(table, meta, opts)
  end

  defp scan_table(table, meta, opts) do
    max_entries = Keyword.get(opts, :max_entries_per_table, @default_max_entries)
    max_hits = Keyword.get(opts, :max_hits_per_entry, @default_max_hits_per_entry)
    max_probes = Keyword.get(opts, :max_probes_per_table, @default_max_probes_per_table)
    probe? = Keyword.get(opts, :probe_paths?, true)

    acc = %{
      scanned_entries: 0,
      hits: [],
      ref_map: %{},
      probes_left: max_probes,
      truncated: false
    }

    result =
      try do
        :ets.foldl(
          fn object, state ->
            if state.scanned_entries >= max_entries do
              throw({:binary_lease_limit, state})
            end

            scan_object(object, table, state, max_hits, probe?, opts)
          end,
          acc,
          table
        )
      catch
        {:binary_lease_limit, state} -> state
        kind, reason -> %{error: {kind, reason}}
      end

    case result do
      %{error: {kind, reason}} ->
        Map.merge(meta, %{status: :error, reason: "#{kind}: #{inspect(reason)}"})

      state ->
        refs =
          state.ref_map
          |> Map.values()
          |> Enum.sort_by(& &1.size, :desc)

        Map.merge(meta, %{
          status: :ok,
          scanned_entries: state.scanned_entries,
          entry_limit: max_entries,
          truncated: state.scanned_entries >= max_entries,
          hit_count: length(state.hits),
          hits: Enum.reverse(state.hits),
          binary_refs: refs,
          retained_ref_bytes: Enum.sum(Enum.map(refs, & &1.size))
        })
    end
  end

  defp scan_object(object, table, state, max_hits, probe?, opts) do
    scan = TermScanner.scan(object, max_hits: max_hits)
    keypos = safe_info(table, :keypos, 1)
    key_label = key_label(object, keypos)

    {hits, ref_map, probes_left} =
      scan.hits
      |> Enum.reduce({[], state.ref_map, state.probes_left}, fn hit, {hits, refs, left} ->
        {probed_hit, new_refs, left} =
          if probe? and left > 0 and hit.copy_candidate do
            probe = Locator.probe_path(fn -> object end, hit.path_tokens, opts)

            case probe do
              %{status: :ok, refs: probe_refs} ->
                ref_map =
                  Enum.reduce(probe_refs, refs, fn ref, acc ->
                    Map.put_new(acc, ref.id, ref)
                  end)

                hit =
                  hit
                  |> Map.merge(Map.drop(probe, [:status, :refs]))
                  |> Map.delete(:path_tokens)

                {hit, ref_map, left - 1}

              _ ->
                {Map.delete(hit, :path_tokens), refs, left}
            end
          else
            {Map.delete(hit, :path_tokens), refs, left}
          end

        hit =
          probed_hit
          |> Map.put(:table, safe_table_name(table))
          |> Map.put(:key, key_label)

        {[hit | hits], new_refs, left}
      end)

    %{
      state
      | scanned_entries: state.scanned_entries + 1,
        hits: Enum.reverse(hits) ++ state.hits,
        ref_map: ref_map,
        probes_left: probes_left
    }
  end

  defp table_metadata(table) do
    case :ets.info(table) do
      :undefined ->
        nil

      info ->
        wordsize = :erlang.system_info(:wordsize)

        %{
          ref: info[:id] || table,
          ref_label: inspect(info[:id] || table),
          name: info[:name],
          owner: inspect(info[:owner]),
          protection: info[:protection],
          type: info[:type],
          keypos: info[:keypos],
          size: info[:size],
          memory_words: info[:memory],
          memory_bytes: (info[:memory] || 0) * wordsize,
          compressed: info[:compressed]
        }
    end
  end

  defp filter_only(tables, nil), do: tables

  defp filter_only(tables, only) when is_list(only) do
    wanted =
      Enum.flat_map(only, fn
        value when is_atom(value) -> [value]
        value when is_binary(value) -> [value]
        %Regex{} = re -> [re]
        _ -> []
      end)

    Enum.filter(tables, fn meta ->
      Enum.any?(wanted, fn
        %Regex{} = re -> Regex.match?(re, to_string(meta.name))
        name when is_atom(name) -> meta.name == name
        text when is_binary(text) -> to_string(meta.name) == text
      end)
    end)
  end

  defp filter_only(tables, pattern) when is_binary(pattern) or is_atom(pattern) do
    filter_only(tables, [pattern])
  end

  defp filter_exclude(tables, exclude) do
    excluded = Enum.map(exclude, & &1)
    Enum.reject(tables, &(&1.name in excluded or &1.ref in excluded))
  end

  defp maybe_take(tables, nil), do: tables
  defp maybe_take(tables, n) when is_integer(n) and n > 0, do: Enum.take(tables, n)

  defp key_label(object, keypos) when is_tuple(object) and keypos >= 1 do
    try do
      object |> elem(keypos - 1) |> inspect(limit: 200, printable_limit: 200)
    rescue
      _ -> nil
    end
  end

  defp key_label(_object, _keypos), do: nil

  defp safe_info(table, key, default) do
    case :ets.info(table, key) do
      :undefined -> default
      value when is_integer(value) -> value
      _ -> default
    end
  end

  defp safe_table_name(table) do
    case :ets.info(table, :name) do
      :undefined -> inspect(table)
      name when is_atom(name) -> name
      other -> inspect(other)
    end
  end
end
