defmodule BinSentry.Analyzer do
  @moduledoc """
  静态审计:基于 AST 的启发式分析,找出"子二进制流入长期存储/跨进程边界"的写法。

  ## 检测规则

  **污点源(产生子二进制的写法):**

    * 位串模式匹配中带 `::binary` / `::bitstring` 段:
      `<<vin::binary-size(17), _::binary>> = packet`
    * 切分函数:`:binary.part/2,3`、`:binary.split/2,3`、`binary_part/2,3`、
      `:binary.first/1`、`:binary.last/1`

  **汇聚点(子二进制一旦进入就会钉住原始大包的地方):**

    * ETS:`:ets.insert/2`、`:ets.insert_new/2`、`:ets.update_counter/3`、`:ets.update_element/3`
    * 消息:`send/2`、`Process.send/3,4`、`GenServer.cast/2`、`GenServer.call/3`、`:gen_server.cast/2`
    * 进程状态:GenServer 回调返回的 `{:reply, _, state}`、`{:noreply, state}`、`{:ok, state}`
    * `:persistent_term.put/2`

  ## 局限性(启发式,宁多报不漏报)

    * 变量作用域按整个 `def` 处理,不精确跟踪分支与重绑定;
    * 不跟踪跨函数数据流(切包在 A 函数、入库在 B 函数需人工确认);
    * `String.*` 系列函数返回新二进制(已拷贝),不算污点源;
    * 用 `<<sub::binary>>` 重新构造二进制也是一次拷贝,不算汇聚。

  修复建议统一为:在边界处 `BinSentry.Guard.compact/1` 或 `:binary.copy/1`。
  """

  defmodule Finding do
    @moduledoc "一条审计发现。"
    defstruct [:file, :line, :sink, :var, :message]

    @type t :: %__MODULE__{
            file: String.t(),
            line: non_neg_integer(),
            sink: atom(),
            var: atom() | nil,
            message: String.t()
          }
  end

  @producers [
    {:binary, :part},
    {:binary, :split},
    {:binary, :first},
    {:binary, :last},
    {:erlang, :binary_part}
  ]

  @ets_sinks [:insert, :insert_new, :update_counter, :update_element]

  @doc "审计单个 `.ex` 文件,返回 `[Finding.t()]`。"
  @spec audit_file(Path.t()) :: [Finding.t()]
  def audit_file(path) do
    path
    |> File.read!()
    |> audit_string(path)
  end

  @doc "审计一段源码字符串。"
  @spec audit_string(String.t(), String.t()) :: [Finding.t()]
  def audit_string(source, file \\ "nofile") do
    ast = Code.string_to_quoted!(source, file: file, columns: true)

    ast
    |> extract_defs()
    |> Enum.flat_map(fn def_ast -> audit_def(def_ast, file) end)
  end

  ## ---- 第一遍:收集污点变量 ----

  defp audit_def(def_ast, file) do
    tainted = collect_tainted(def_ast)
    collect_findings(def_ast, tainted, file)
  end

  # 提取顶层 def/defp(带 body 的)
  defp extract_defs(ast) do
    {_ast, defs} =
      Macro.prewalk(ast, [], fn
        {kind, _, _} = node, acc when kind in [:def, :defp] -> {node, [node | acc]}
        node, acc -> {node, acc}
      end)

    Enum.reverse(defs)
  end

  defp collect_tainted(def_ast) do
    {_ast, tainted} =
      Macro.prewalk(def_ast, MapSet.new(), fn
        # 位串语法中的 ::binary 段变量
        {:<<>>, _, segments} = node, acc ->
          vars =
            segments
            |> Enum.flat_map(&binary_segment_vars/1)
            |> MapSet.new()

          {node, MapSet.union(acc, vars)}

        # 切分函数调用:赋值目标被污染在第二遍 sink 检测时处理,
        # 这里处理 `x = :binary.part(...)` 形式
        {:=, _, [lhs, rhs]} = node, acc ->
          if producer_call?(rhs) do
            {node, MapSet.union(acc, vars_in(lhs))}
          else
            {node, acc}
          end

        node, acc ->
          {node, acc}
      end)

    tainted
  end

  ## ---- 第二遍:汇聚点检测 ----

  defp collect_findings(def_ast, tainted, file) do
    {_ast, findings} =
      Macro.prewalk(def_ast, [], fn
        # ETS 汇聚
        {{:., _, [:ets, fun]}, meta, args} = node, acc when fun in @ets_sinks ->
          {node, maybe_finding(acc, file, meta, args, :"ets.#{fun}", tainted)}

        # 消息汇聚:本地 send/2
        {:send, meta, [_to, msg]} = node, acc ->
          {node, maybe_finding(acc, file, meta, [msg], :send, tainted)}

        # 消息汇聚:GenServer.cast/call、Process.send、:gen_server.*
        {{:., _, [mod, fun]}, meta, args} = node, acc
        when fun in [:cast, :call, :send, :send_after, :reply] ->
          if messaging_module?(mod) do
            {node, maybe_finding(acc, file, meta, args, :"#{mod_name(mod)}.#{fun}", tainted)}
          else
            {node, acc}
          end

        # :persistent_term.put
        {{:., _, [:persistent_term, :put]}, meta, args} = node, acc ->
          {node, maybe_finding(acc, file, meta, args, :"persistent_term.put", tainted)}

        # 进程状态:{:reply, _, state} / {:noreply, state} / {:ok, state}
        {:{}, meta, [:reply, _reply, state]} = node, acc ->
          {node, maybe_finding(acc, file, meta, [state], :process_state, tainted)}

        {:noreply, state} = node, acc ->
          {node, maybe_finding(acc, file, meta_of(state), [state], :process_state, tainted)}

        {:ok, state} = node, acc ->
          {node, maybe_finding(acc, file, meta_of(state), [state], :process_state, tainted)}

        node, acc ->
          {node, acc}
      end)

    Enum.reverse(findings)
  end

  defp meta_of({_, meta, _}) when is_list(meta), do: meta
  defp meta_of(_), do: []

  defp maybe_finding(acc, file, meta, args, sink, tainted) do
    case leaky_arg(args, tainted) do
      nil ->
        acc

      {:var, name} ->
        line = Keyword.get(meta, :line, 0)

        [
          %Finding{
            file: file,
            line: line,
            sink: sink,
            var: name,
            message:
              "变量 #{name} 是子二进制(引用整个原始包),流入 #{sink} 会钉住原始二进制;" <>
                " 请在边界处 BinSentry.Guard.compact/1 或 :binary.copy/1"
          }
          | acc
        ]

      :direct ->
        line = Keyword.get(meta, :line, 0)

        [
          %Finding{
            file: file,
            line: line,
            sink: sink,
            var: nil,
            message:
              "切分表达式(:binary.part 等)的结果直接流入 #{sink},会钉住原始二进制;" <>
                " 请在边界处 BinSentry.Guard.compact/1 或 :binary.copy/1"
          }
          | acc
        ]
    end
  end

  # 参数里是否含有污点变量或直接的切分调用
  defp leaky_arg(args, tainted) do
    Enum.find_value(List.wrap(args), fn arg ->
      {_ast, hit} =
        Macro.prewalk(arg, nil, fn
          _node, hit when hit != nil ->
            {nil, hit}

          # 净化点::binary.copy / Guard.compact 切断引用,子树不再检查
          node, nil ->
            cond do
              sanitizer_call?(node) -> {nil, nil}
              reconstructed?(node) -> {nil, nil}
              tainted_var?(node, tainted) -> {node, {:var, elem(node, 0)}}
              producer_call?(node) -> {node, :direct}
              true -> {node, nil}
            end
        end)

      hit
    end)
  end

  defp tainted_var?({name, _, ctx}, tainted) when is_atom(name) and is_atom(ctx) do
    MapSet.member?(tainted, name)
  end

  defp tainted_var?(_, _), do: false

  # :binary.copy/1、BinSentry.Guard.compact(_term) 是显式净化
  defp sanitizer_call?({{:., _, [:binary, :copy]}, _, _}), do: true

  defp sanitizer_call?({{:., _, [{:__aliases__, _, parts}, fun]}, _, _}) do
    List.last(parts) == :Guard and fun in [:compact, :compact_term]
  end

  defp sanitizer_call?(_), do: false

  # <<sub::binary>> 重新构造会拷贝数据,不算滞留
  defp reconstructed?({:<<>>, _, _}), do: true
  defp reconstructed?(_), do: false

  ## ---- 工具函数 ----

  # 位串段中带 binary/bitstring 类型标注的变量
  defp binary_segment_vars({:"::", _, [value, spec]}) do
    if binary_spec?(spec), do: vars_in(value), else: MapSet.new()
  end

  defp binary_segment_vars(_), do: MapSet.new()

  # 类型标注里是否出现 binary/bitstring/bytes/bits
  # (标注在 AST 里是 {:binary, meta, ctx} 三元素形式,也可能是裸原子)
  defp binary_spec?(spec) do
    {_ast, found} =
      Macro.prewalk(spec, false, fn
        {name, _, _} = node, _acc when name in [:binary, :bitstring, :bytes, :bits] ->
          {node, true}

        node, _acc when node in [:binary, :bitstring, :bytes, :bits] ->
          {node, true}

        node, acc ->
          {node, acc}
      end)

    found
  end

  # 表达式里的所有变量名
  defp vars_in(ast) do
    {_ast, vars} =
      Macro.prewalk(ast, MapSet.new(), fn
        {name, _, ctx} = node, acc when is_atom(name) and is_atom(ctx) ->
          if name == :_ or match?({:__aliases__, _}, {name, ctx}) do
            {node, acc}
          else
            {node, MapSet.put(acc, name)}
          end

        node, acc ->
          {node, acc}
      end)

    vars
  end

  # 是否为切分函数调用(污点源)
  defp producer_call?({{:., _, [mod, fun]}, _, _}) when is_atom(mod) do
    {mod, fun} in @producers
  end

  defp producer_call?({:binary_part, _, _}), do: true
  defp producer_call?(_), do: false

  defp messaging_module?({:__aliases__, _, parts}), do: List.last(parts) in [:GenServer, :Process]
  defp messaging_module?(mod) when is_atom(mod), do: mod in [:gen_server, :gen_statem, Process]
  defp messaging_module?(_), do: false

  defp mod_name({:__aliases__, _, parts}), do: List.last(parts)
  defp mod_name(mod), do: mod
end
