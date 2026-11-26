defmodule BinaryLease.Static.Analyzer do
  @moduledoc """
  Intraprocedural static checks for sub-binaries reaching retention sinks.

  The analyzer is intentionally syntactic and conservative. It understands
  direct binary matches, `:binary.part`, simple aliases/composites, explicit
  copies and the common ETS/message/GenServer-state sinks.
  """

  alias BinaryLease.Static.Finding

  @default_paths ["lib"]
  @ignore_marker "binary-lease-ignore"

  @default_sanitizers MapSet.new([
                        {:binary, :copy, 1},
                        {:binary, :copy, 2},
                        {:binary, :bin_to_list, 1},
                        {BinaryLease, :copy, 1},
                        {BinaryLease, :detach, 1},
                        {BinaryLease, :detach, 2},
                        {BinaryLease.Compactor, :compact, 1},
                        {BinaryLease.Compactor, :compact, 2},
                        {Base, :encode16, 1},
                        {Base, :encode16, 2},
                        {Base, :encode64, 1},
                        {Base, :encode64, 2},
                        {Base, :url_encode64, 1},
                        {Base, :url_encode64, 2}
                      ])

  @extraction_calls MapSet.new([
                      {nil, :binary_part, 3},
                      {:erlang, :binary_part, 3},
                      {:binary, :part, 3},
                      {:binary, :split, 2},
                      {:binary, :split, 3}
                    ])

  def audit_paths(paths \\ @default_paths, opts \\ []) do
    paths = if paths == [], do: @default_paths, else: paths

    files =
      paths
      |> Enum.flat_map(&expand_path/1)
      |> Enum.uniq()
      |> Enum.sort()

    opts = prepare_opts(opts)

    {findings, errors} =
      files
      |> Enum.map(&audit_file(&1, opts))
      |> Enum.reduce({[], []}, fn result, {fs, es} ->
        case result do
          {:ok, file_findings} -> {file_findings ++ fs, es}
          {:error, error} -> {fs, [error | es]}
        end
      end)

    findings =
      findings
      |> Enum.uniq_by(&{&1.file, &1.line, &1.rule, &1.variable})
      |> Enum.sort_by(&{&1.file, &1.line, &1.rule, to_string(&1.variable)})

    %{files: files, findings: findings, errors: Enum.reverse(errors)}
  end

  def audit_file(path, opts \\ []) do
    with {:ok, source} <- File.read(path),
         {:ok, ast} <- parse(source) do
      lines = String.split(source, "\n")
      opts = opts |> prepare_opts() |> Keyword.put(:lines, lines)

      findings =
        ast
        |> extract_functions()
        |> Enum.flat_map(&analyze_function(&1, path, opts))
        |> reject_ignored(lines)

      {:ok, findings}
    else
      {:error, reason} ->
        {:error, %{file: path, reason: format_parse_error(reason)}}
    end
  end

  def audit_source(source, opts \\ []) do
    file = Keyword.get(opts, :file, "nofile.ex")

    with {:ok, ast} <- parse(source) do
      lines = String.split(source, "\n")
      opts = opts |> prepare_opts() |> Keyword.put(:lines, lines)

      findings =
        ast
        |> extract_functions()
        |> Enum.flat_map(&analyze_function(&1, file, opts))
        |> reject_ignored(lines)

      {:ok, findings}
    end
  end

  defp prepare_opts(opts) do
    extra_sanitizers =
      opts
      |> Keyword.get(:sanitizers, [])
      |> Enum.into(MapSet.new())

    sanitizers =
      opts
      |> Keyword.get(:sanitizers_set, @default_sanitizers)
      |> MapSet.union(extra_sanitizers)

    Keyword.put(opts, :sanitizers_set, sanitizers)
  end

  defp parse(source) do
    case Code.string_to_quoted(source,
           columns: true,
           token_metadata: true,
           emit_warnings: false
         ) do
      {:ok, ast} -> {:ok, ast}
      {:error, reason} -> {:error, reason}
    end
  end

  defp expand_path(path) do
    cond do
      File.regular?(path) and String.ends_with?(path, ".ex") ->
        [path]

      File.dir?(path) ->
        path
        |> Path.join("**/*.ex")
        |> Path.wildcard()
        |> Enum.reject(&(String.contains?(&1, "/_build/") or String.contains?(&1, "/deps/")))

      true ->
        []
    end
  end

  defp extract_functions(ast) do
    {_ast, functions} =
      Macro.traverse(ast, [], fn node, acc -> {node, acc} end, fn node, acc ->
        acc =
          case function_def?(node) do
            {_name, _arity, _line, _args, _body} -> [node | acc]
            _ -> acc
          end

        {node, acc}
      end)

    Enum.reverse(functions)
  end

  defp function_def?({kind, meta, [head, blocks]})
       when kind in [:def, :defp] and is_list(blocks) do
    {name, args} = function_name_and_args(head)
    arity = if is_list(args), do: length(args), else: 0
    body = Keyword.get(blocks, :do)
    {name, arity, Keyword.get(meta, :line, 0), args || [], body}
  end

  defp function_def?(_), do: nil

  defp function_name_and_args({:when, _, [head | _guards]}), do: function_name_and_args(head)
  defp function_name_and_args({name, _meta, args}) when is_atom(name), do: {name, args}
  defp function_name_and_args(_), do: {nil, []}

  defp analyze_function(node, file, opts) do
    case function_def?(node) do
      {name, arity, def_line, args, body} when not is_nil(body) ->
        state = %{
          file: file,
          function: "#{name}/#{arity}",
          def_line: def_line,
          taints: %{},
          findings: [],
          sink_depth: 0,
          opts: opts
        }

        state = bind_function_head(args, state)
        {_ast, state} = Macro.traverse(body, state, &pre/2, &post/2)
        Enum.reverse(state.findings)

      _ ->
        []
    end
  end

  defp pre(node, state) do
    if sink_call(node) do
      {node, %{state | sink_depth: state.sink_depth + 1}}
    else
      {node, state}
    end
  end

  defp post(node, state) do
    state = handle_assignment(node, state)
    state = check_call_sink(node, state)
    state = check_state_tuple(node, state)

    state =
      if sink_call(node) do
        %{state | sink_depth: max(state.sink_depth - 1, 0)}
      else
        state
      end

    {node, state}
  end

  defp handle_assignment({:=, meta, [lhs, rhs]}, state) do
    line = Keyword.get(meta, :line, 0)
    rhs_taint = taint_of(rhs, state, line)

    state =
      case lhs do
        {:<<>>, _, segments} ->
          put_segment_taints(state, segments, line, expr_label(rhs))

        _ ->
          state
      end

    bound = bound_variables(lhs)

    cond do
      rhs_taint == :safe ->
        Enum.reduce(bound, state, &delete_taint(&2, &1))

      match?(%{}, rhs_taint) ->
        Enum.reduce(bound, state, fn var, acc ->
          if Map.has_key?(acc.taints, var) do
            acc
          else
            put_taint(acc, var, Map.put(rhs_taint, :variable, var))
          end
        end)

      true ->
        state
    end
  end

  defp handle_assignment(_node, state), do: state

  defp bind_function_head(args, state) do
    Enum.reduce(args, state, fn arg, acc ->
      arg = unwrap_default(arg)

      {_ast, acc} =
        Macro.prewalk(arg, acc, fn
          {:=, _meta, [_lhs, _rhs]} = node, s ->
            {node, handle_assignment(node, s)}

          {:<<>>, meta, segments} = node, s ->
            line = Keyword.get(meta, :line, s.def_line)
            {node, put_segment_taints(s, segments, line, "function argument")}

          node, s ->
            {node, s}
        end)

      acc
    end)
  end

  defp unwrap_default({:\\, _meta, [arg, _default]}), do: arg
  defp unwrap_default(arg), do: arg

  defp put_segment_taints(state, segments, line, outer) do
    Enum.reduce(segments, state, fn segment, acc ->
      case binary_segment_binding(segment) do
        {:ok, var, size} ->
          put_taint(acc, var, %{
            variable: var,
            line: line,
            source: :binary_match,
            size: size,
            outer: outer,
            confidence:
              cond do
                not is_integer(size) -> :medium
                size <= 64 -> :low
                true -> :high
              end
          })

        :ignore ->
          acc
      end
    end)
  end

  defp check_call_sink(node, state) do
    case sink_call(node) do
      nil ->
        state

      sink ->
        node_line = line(node)

        sink.argument_indexes
        |> Enum.flat_map(fn index ->
          case call_argument(node, index) do
            nil -> []
            arg -> find_taints(arg, state, node_line)
          end
        end)
        |> Enum.uniq_by(fn {var, taint} -> {var, taint.line, taint.source} end)
        |> Enum.reduce(state, fn {var, taint}, acc ->
          add_finding(acc, sink, var, taint, node_line)
        end)
    end
  end

  defp check_state_tuple(_node, %{sink_depth: depth} = state) when depth > 0, do: state

  defp check_state_tuple(node, state) do
    case state_tuple_expression(node) do
      {state_ast, kind} ->
        line = line(node) || line(state_ast)

        state_ast
        |> find_taints(state, line)
        |> Enum.reduce(state, fn {var, taint}, acc ->
          sink = %{
            rule: :process_state_subbinary,
            sink: kind,
            argument_indexes: []
          }

          add_finding(acc, sink, var, taint, line)
        end)

      nil ->
        state
    end
  end

  defp state_tuple_expression({first, state_ast}) when is_atom(first) and first in [:noreply] do
    {state_ast, "{:noreply, state}"}
  end

  defp state_tuple_expression({:{}, _meta, [first | rest]}) when is_atom(first) do
    case {first, rest} do
      {:noreply, [state_ast | _]} -> {state_ast, "{:noreply, state, ...}"}
      {:reply, [_reply, state_ast | _]} -> {state_ast, "{:reply, reply, state, ...}"}
      {:ok, [state_ast | _]} -> {state_ast, "{:ok, state, ...}"}
      {:stop, [_reason, state_ast]} -> {state_ast, "{:stop, reason, state}"}
      {:stop, [_reason, _reply, state_ast]} -> {state_ast, "{:stop, reason, reply, state}"}
      _ -> nil
    end
  end

  defp state_tuple_expression(_), do: nil

  defp sink_call(node) do
    case call_info(node) do
      {mod, fun, args, _line} ->
        arity = length(args)

        cond do
          mod == :ets and fun in [:insert, :insert_new] and arity >= 2 ->
            %{
              rule: :ets_subbinary,
              sink: ":#{inspect(mod)}.#{fun}/#{arity}",
              argument_indexes: [1]
            }

          fun == :send and arity == 2 and mod in [nil, Kernel, :erlang] ->
            %{rule: :message_subbinary, sink: "send/2", argument_indexes: [1]}

          mod == :erlang and fun == :send and arity in [2, 3] ->
            %{rule: :message_subbinary, sink: ":erlang.send/#{arity}", argument_indexes: [1]}

          mod == Process and fun == :send and arity == 3 ->
            %{rule: :message_subbinary, sink: "Process.send/3", argument_indexes: [1]}

          mod in [GenServer, :gen_server] and fun in [:call, :cast] and arity >= 2 ->
            %{
              rule: :message_subbinary,
              sink: "#{inspect(mod)}.#{fun}/#{arity}",
              argument_indexes: [1]
            }

          mod == Process and fun == :put and arity == 2 ->
            %{
              rule: :process_dictionary_subbinary,
              sink: "Process.put/2",
              argument_indexes: [1]
            }

          mod == :erlang and fun == :put and arity == 2 ->
            %{
              rule: :process_dictionary_subbinary,
              sink: ":erlang.put/2",
              argument_indexes: [1]
            }

          true ->
            nil
        end

      _ ->
        nil
    end
  end

  defp call_argument(node, index) do
    case call_info(node) do
      {_mod, _fun, args, _line} -> Enum.at(args, index)
      _ -> nil
    end
  end

  defp call_info({{:., meta, [module_ast, fun]}, call_meta, args})
       when is_atom(fun) and is_list(args) do
    {resolve_module(module_ast), fun, args,
     Keyword.get(call_meta, :line, Keyword.get(meta, :line, 0))}
  end

  defp call_info({fun, meta, args}) when is_atom(fun) and is_list(args) do
    {nil, fun, args, Keyword.get(meta, :line, 0)}
  end

  defp call_info(_), do: nil

  defp resolve_module({:__aliases__, _meta, parts}), do: Module.concat(parts)
  defp resolve_module(mod) when is_atom(mod), do: mod
  defp resolve_module(_), do: nil

  defp taint_of(expr, state, line) do
    cond do
      safe_call?(expr, state) ->
        :safe

      extraction_call?(expr, state) ->
        extraction_taint(expr, line)

      true ->
        case find_taints(expr, state, line) do
          [{_var, taint} | _] -> taint
          [] -> nil
        end
    end
  end

  defp find_taints(ast, state, fallback_line)

  defp find_taints(ast, state, fallback_line) do
    cond do
      safe_call?(ast, state) ->
        []

      extraction_call?(ast, state) ->
        [{{:extraction, line(ast)}, extraction_taint(ast, line(ast) || fallback_line)}]

      variable?(ast) ->
        var = elem(ast, 0)

        case Map.fetch(state.taints, var) do
          {:ok, taint} -> [{var, taint}]
          :error -> []
        end

      true ->
        ast_children(ast)
        |> Enum.flat_map(&find_taints(&1, state, fallback_line))
    end
  end

  defp safe_call?(node, state) do
    case call_info(node) do
      {mod, fun, args, _line} ->
        arity = length(args)
        sanitizers = Keyword.get(state.opts, :sanitizers_set, @default_sanitizers)
        MapSet.member?(sanitizers, {mod, fun, arity})

      _ ->
        false
    end
  end

  defp extraction_call?(node, _state) do
    case call_info(node) do
      {mod, fun, args, _line} ->
        MapSet.member?(@extraction_calls, {mod, fun, length(args)})

      _ ->
        false
    end
  end

  defp extraction_taint(node, line) do
    %{
      variable: :extraction,
      line: line,
      source: :binary_part,
      size: nil,
      outer: expr_label(node),
      confidence: :medium
    }
  end

  defp ast_children(list) when is_list(list), do: list

  defp ast_children(tuple) when is_tuple(tuple) do
    tuple
    |> Tuple.to_list()
    |> Enum.flat_map(fn
      list when is_list(list) -> list
      other -> [other]
    end)
  end

  defp ast_children(_), do: []

  defp variable?({name, meta, context})
       when is_atom(name) and is_list(meta) and is_atom(context) do
    not String.starts_with?(Atom.to_string(name), "_")
  end

  defp variable?(_), do: false

  defp bound_variables(pattern) do
    pattern
    |> do_bound_variables([])
    |> Enum.reverse()
    |> Enum.uniq()
  end

  defp do_bound_variables({:^, _, [_pinned]}, acc), do: acc

  defp do_bound_variables({name, meta, context}, acc)
       when is_atom(name) and name != :_ and is_list(meta) and is_atom(context) do
    if String.starts_with?(Atom.to_string(name), "_"), do: acc, else: [name | acc]
  end

  defp do_bound_variables(list, acc) when is_list(list) do
    Enum.reduce(list, acc, &do_bound_variables/2)
  end

  defp do_bound_variables(tuple, acc) when is_tuple(tuple) do
    tuple
    |> Tuple.to_list()
    |> Enum.reduce(acc, &do_bound_variables/2)
  end

  defp do_bound_variables(_other, acc), do: acc

  defp binary_segment_binding(segment) do
    {var, spec} = unwrap_type(segment)

    with {name, _meta, ctx} <- var,
         true <- is_atom(name) and is_atom(ctx) and name != :_,
         true <- binary_type?(spec) do
      {:ok, name, segment_size(spec)}
    else
      _ -> :ignore
    end
  end

  defp unwrap_type({:"::", _meta, [var, spec]}), do: {var, spec}
  defp unwrap_type(segment), do: {segment, nil}

  defp binary_type?(nil), do: false

  defp binary_type?({:binary, _, _}), do: true
  defp binary_type?({:bytes, _, _}), do: true

  defp binary_type?({:-, _, [left, right]}), do: binary_type?(left) or binary_type?(right)
  defp binary_type?(_), do: false

  defp segment_size(nil), do: nil

  defp segment_size({:size, _, [size]}) when is_integer(size), do: size
  defp segment_size({:-, _, [left, right]}), do: segment_size(left) || segment_size(right)
  defp segment_size(_), do: nil

  defp put_taint(state, var, taint) do
    %{state | taints: Map.put(state.taints, var, taint)}
  end

  defp delete_taint(state, var) do
    %{state | taints: Map.delete(state.taints, var)}
  end

  defp add_finding(state, sink, var, taint, line) do
    severity =
      if taint[:source] == :binary_match and is_nil(taint[:size]) do
        # An unbounded `rest::binary` is often the real file/payload chunk and
        # may be intentionally forwarded zero-copy. Keep it visible but do not
        # make it a strict CI failure; annotate it once reviewed.
        :info
      else
        :warning
      end

    suggestion = suggestion(sink.rule, taint)

    finding = %Finding{
      rule: sink.rule,
      severity: severity,
      file: state.file,
      line: line || taint.line || state.def_line,
      column: nil,
      module: nil,
      function: state.function,
      variable: if(var == :extraction, do: "<binary extraction>", else: var),
      source: taint.source,
      sink: sink.sink,
      message: message(sink.rule, var),
      suggestion: suggestion,
      confidence: taint[:confidence] || :medium,
      metadata: %{taint_line: taint.line, size: taint.size}
    }

    key = {finding.line, finding.rule, finding.variable}

    if Enum.any?(state.findings, &({&1.line, &1.rule, &1.variable} == key)) do
      state
    else
      %{state | findings: [finding | state.findings]}
    end
  end

  defp message(:ets_subbinary, var),
    do: "sub-binary `#{var}` is stored in ETS and may retain a large parent binary"

  defp message(:message_subbinary, var),
    do: "sub-binary `#{var}` is sent as a message and may share a large parent"

  defp message(:process_state_subbinary, var),
    do: "sub-binary `#{var}` is placed in long-lived process state and may retain a large parent"

  defp message(:process_dictionary_subbinary, var),
    do: "sub-binary `#{var}` is stored in the process dictionary and may retain a large parent"

  defp suggestion(rule, taint) do
    size_hint = if is_integer(taint[:size]), do: " (#{taint.size} bytes)", else: ""

    case rule do
      :ets_subbinary ->
        "Copy the bounded field before insert: `:ets.insert(tab, {k, :binary.copy(field)})`, or compact small leaves with `BinaryLease.detach/1`#{size_hint}."

      :process_state_subbinary ->
        "Store `:binary.copy(field)` in state, or return compacted state and hibernate/GC at an idle safe point. Do not copy large zero-copy chunks."

      :message_subbinary ->
        "Copy only bounded extracted fields before send; leave large file chunks refc-shared for zero-copy forwarding."

      :process_dictionary_subbinary ->
        "Put `:binary.copy(field)` in the process dictionary or avoid using it for binary-derived state."
    end
  end

  defp reject_ignored(findings, lines) do
    Enum.reject(findings, fn finding ->
      marker_on_line?(lines, finding.line) or marker_on_line?(lines, finding.line - 1)
    end)
  end

  defp marker_on_line?(_lines, line) when line <= 0, do: false

  defp marker_on_line?(lines, line) do
    lines |> Enum.at(line - 1, "") |> String.contains?(@ignore_marker)
  end

  defp line({_name, meta, _args}) when is_list(meta), do: Keyword.get(meta, :line)
  defp line(_node), do: nil

  defp expr_label(expr) do
    expr
    |> Macro.to_string()
    |> String.slice(0, 160)
  end

  defp format_parse_error({line, error, token}) do
    "line #{line}: #{inspect(error)} #{inspect(token)}"
  end

  defp format_parse_error(other), do: inspect(other)
end
