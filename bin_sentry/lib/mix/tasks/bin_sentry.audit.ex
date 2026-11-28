defmodule Mix.Tasks.BinSentry.Audit do
  @shortdoc "静态审计:找出子二进制流入 ETS/进程状态/消息的写法"
  @moduledoc """
  扫描源码,报告子二进制滞留风险点。

      mix bin_sentry.audit                 # 扫描 lib/**/*.ex
      mix bin_sentry.audit lib/foo.ex ...  # 扫描指定文件
      mix bin_sentry.audit --strict        # 有发现时以非零码退出(接 CI)
  """

  use Mix.Task

  @impl true
  def run(args) do
    {opts, paths, _} = OptionParser.parse(args, strict: [strict: :boolean])
    paths = if paths == [], do: Path.wildcard("lib/**/*.ex"), else: paths

    findings =
      paths
      |> Enum.flat_map(fn path ->
        try do
          BinSentry.Analyzer.audit_file(path)
        rescue
          e ->
            Mix.shell().error("跳过 #{path}: #{Exception.message(e)}")
            []
        end
      end)
      |> Enum.sort_by(&{&1.file, &1.line})

    if findings == [] do
      Mix.shell().info("✓ 未发现子二进制滞留风险点(共扫描 #{length(paths)} 个文件)")
    else
      Mix.shell().error("发现 #{length(findings)} 个子二进制滞留风险点:\n")

      for f <- findings do
        Mix.shell().error("  #{f.file}:#{f.line} [#{f.sink}] #{f.message}")
      end

      Mix.shell().info("""

      修复建议:
        * 入库/入状态/发消息前用 BinSentry.Guard.compact/1 切断对原始大包的引用
        * 大分片零拷贝路径不受影响(Guard 默认只拷 ≤1KB 的切片)
        * 配合 mix bin_sentry.scan 在运行时验证治理效果
      """)

      if opts[:strict], do: exit({:shutdown, 1})
    end
  end
end
