defmodule BinaryLease.Compactor do
  @moduledoc """
  Deep-copy small binary leaves in arbitrary terms.

  A sliced binary can be tiny while its refc parent is megabytes large.
  `compact/2` rebuilds tuples, lists and maps while replacing only binary
  leaves up to `:max_bytes` with independent copies.

  Large binaries are deliberately passed through unchanged. File chunks and
  other zero-copy forwarding paths therefore keep their sharing behaviour.
  """

  @default_max_bytes 4096

  @type option ::
          {:max_bytes, non_neg_integer() | :infinity}
          | {:copy?, (binary() -> boolean())}

  @spec compact(term(), [option()]) :: term()
  def compact(term, opts \\ []) do
    {compacted, _stats} = compact_detailed(term, opts)
    compacted
  end

  @spec compact_detailed(term(), [option()]) :: {term(), map()}
  def compact_detailed(term, opts \\ []) do
    max_bytes = Keyword.get(opts, :max_bytes, @default_max_bytes)
    predicate = Keyword.get(opts, :copy?)

    copy? =
      case {max_bytes, predicate} do
        {:infinity, nil} -> fn _ -> true end
        {limit, nil} -> fn bin -> byte_size(bin) <= limit end
        {_limit, fun} when is_function(fun, 1) -> fun
      end

    stats = %{copied_binaries: 0, copied_bytes: 0, skipped_binaries: 0, skipped_bytes: 0}
    do_compact(term, copy?, stats)
  end

  @doc "Copy one binary into an independent binary."
  @spec copy_binary(binary()) :: binary()
  def copy_binary(bin) when is_binary(bin), do: :binary.copy(bin)

  defp do_compact(bin, copy?, stats) when is_binary(bin) do
    size = byte_size(bin)

    if copy?.(bin) do
      copied = :binary.copy(bin)

      {copied,
       %{
         stats
         | copied_binaries: stats.copied_binaries + 1,
           copied_bytes: stats.copied_bytes + size
       }}
    else
      {bin,
       %{
         stats
         | skipped_binaries: stats.skipped_binaries + 1,
           skipped_bytes: stats.skipped_bytes + size
       }}
    end
  end

  defp do_compact(tuple, copy?, stats) when is_tuple(tuple) do
    {list, stats} =
      tuple
      |> Tuple.to_list()
      |> Enum.map_reduce(stats, fn value, acc -> do_compact(value, copy?, acc) end)

    {List.to_tuple(list), stats}
  end

  defp do_compact([], _copy?, stats), do: {[], stats}

  defp do_compact([head | tail], copy?, stats) do
    {head, stats} = do_compact(head, copy?, stats)
    {tail, stats} = do_compact(tail, copy?, stats)
    {[head | tail], stats}
  end

  defp do_compact(map, copy?, stats) when is_map(map) do
    {pairs, stats} =
      map
      |> Map.to_list()
      |> Enum.map_reduce(stats, fn {key, value}, acc ->
        {key, acc} = do_compact(key, copy?, acc)
        {value, acc} = do_compact(value, copy?, acc)
        {{key, value}, acc}
      end)

    {Map.new(pairs), stats}
  end

  # Pids, ports, references, atoms, numbers and functions are opaque here.
  defp do_compact(other, _copy?, stats), do: {other, stats}
end
