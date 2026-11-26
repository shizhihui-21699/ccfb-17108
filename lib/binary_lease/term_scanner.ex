defmodule BinaryLease.TermScanner do
  @moduledoc false

  @default_max_depth 48
  @default_max_hits 200
  @default_max_nodes 100_000

  def scan(term, opts \\ []) do
    max_depth = Keyword.get(opts, :max_depth, @default_max_depth)
    max_hits = Keyword.get(opts, :max_hits, @default_max_hits)
    max_nodes = Keyword.get(opts, :max_nodes, @default_max_nodes)
    min_bytes = Keyword.get(opts, :min_bytes, 0)
    max_copy_bytes = Keyword.get(opts, :max_copy_bytes, 4096)

    state = %{
      hits: [],
      hit_count: 0,
      nodes: 0,
      max_depth: max_depth,
      max_hits: max_hits,
      max_nodes: max_nodes,
      min_bytes: min_bytes,
      max_copy_bytes: max_copy_bytes,
      truncated: false
    }

    state = walk(term, [], 0, state)

    %{
      binary_count: state.hit_count,
      node_count: state.nodes,
      truncated: state.truncated,
      hits: Enum.reverse(state.hits)
    }
  end

  def get_at_path(_term, []), do: nil

  def get_at_path(term, tokens) when is_list(tokens) do
    Enum.reduce_while(tokens, term, fn token, current ->
      case step(current, token) do
        {:ok, next} -> {:cont, next}
        :error -> {:halt, nil}
      end
    end)
  end

  defp step(tuple, {:elem, index}) when is_tuple(tuple) and index >= 0 do
    if index < tuple_size(tuple), do: {:ok, elem(tuple, index)}, else: :error
  end

  defp step(list, {:index, index}) when is_list(list) and index >= 0 do
    case Enum.fetch(list, index) do
      {:ok, value} -> {:ok, value}
      :error -> :error
    end
  end

  defp step(map, {:map_value, key}) when is_map(map) do
    case Map.fetch(map, key) do
      {:ok, value} -> {:ok, value}
      :error -> :error
    end
  end

  defp step(map, {:map_key, index}) when is_map(map) and index >= 0 do
    case Enum.fetch(Map.keys(map), index) do
      {:ok, key} -> {:ok, key}
      :error -> :error
    end
  end

  defp step(_term, _token), do: :error

  defp walk(_term, _path, depth, state)
       when state.truncated or depth > state.max_depth,
       do: maybe_truncate(state, depth > state.max_depth)

  defp walk(bin, path, _depth, state) when is_binary(bin) do
    state = %{state | nodes: state.nodes + 1}

    if byte_size(bin) >= state.min_bytes and state.hit_count < state.max_hits do
      hit = %{
        path: format_path(path),
        path_tokens: Enum.reverse(path),
        byte_size: byte_size(bin),
        copy_candidate: byte_size(bin) <= state.max_copy_bytes
      }

      %{state | hits: [hit | state.hits], hit_count: state.hit_count + 1}
    else
      maybe_truncate(state, state.hit_count >= state.max_hits)
    end
  end

  defp walk(tuple, path, depth, state) when is_tuple(tuple) do
    state = bump_node(state)

    tuple
    |> Tuple.to_list()
    |> Enum.with_index()
    |> Enum.reduce_while(state, fn value, acc ->
      {child, index} = value
      token = {:elem, index}
      next = walk(child, [token | path], depth + 1, acc)
      if next.truncated, do: {:halt, next}, else: {:cont, next}
    end)
  end

  defp walk([], _path, _depth, state), do: bump_node(state)

  defp walk([head | tail], path, depth, state) do
    state = bump_node(state)

    state =
      case walk(head, [{:index, 0} | path], depth + 1, state) do
        %{truncated: true} = state ->
          state

        state ->
          walk_list_tail(tail, path, depth, state, 1)
      end

    state
  end

  defp walk(map, path, depth, state) when is_map(map) do
    state = bump_node(state)

    map
    |> Map.to_list()
    |> Enum.with_index()
    |> Enum.reduce_while(state, fn {{key, value}, index}, acc ->
      key_path = [{:map_key, index} | path]
      value_path = [{:map_value, key} | path]

      next =
        acc
        |> then(&walk(key, key_path, depth + 1, &1))
        |> case do
          %{truncated: true} = s -> s
          s -> walk(value, value_path, depth + 1, s)
        end

      if next.truncated, do: {:halt, next}, else: {:cont, next}
    end)
  end

  defp walk(_other, _path, _depth, state), do: bump_node(state)

  defp walk_list_tail([], _path, _depth, state, _index), do: state

  defp walk_list_tail([head | tail], path, depth, state, index) do
    next = walk(head, [{:index, index} | path], depth + 1, state)

    if next.truncated do
      next
    else
      walk_list_tail(tail, path, depth, next, index + 1)
    end
  end

  # Improper list tail such as [head | not_a_list].
  defp walk_list_tail(other, path, depth, state, index) do
    walk(other, [{:index, index} | path], depth + 1, state)
  end

  defp bump_node(state) do
    nodes = state.nodes + 1

    if nodes >= state.max_nodes do
      %{state | nodes: nodes, truncated: true}
    else
      %{state | nodes: nodes}
    end
  end

  defp maybe_truncate(state, true), do: %{state | truncated: true}
  defp maybe_truncate(state, false), do: state

  defp format_path([]), do: "$"

  defp format_path(tokens_reversed) do
    tokens_reversed
    |> Enum.reverse()
    |> Enum.map_join("", &format_token/1)
  end

  defp format_token({:elem, index}), do: ".elem[#{index}]"
  defp format_token({:index, index}), do: "[#{index}]"
  defp format_token({:map_key, index}), do: ".key##{index}"

  defp format_token({:map_value, key}) when is_atom(key), do: ".#{key}"
  defp format_token({:map_value, key}), do: "[#{inspect(key, limit: 40)}]"
end
