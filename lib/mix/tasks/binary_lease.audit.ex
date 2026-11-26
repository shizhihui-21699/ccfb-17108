defmodule Mix.Tasks.BinaryLease.Audit do
  use Mix.Task

  @shortdoc "Statically find sub-binaries reaching ETS, state and messages"

  @moduledoc """
  Scans Elixir source for binary-match/`:binary.part` values that flow into
  ETS inserts, messages, the process dictionary or long-lived callback state.

      mix binary_lease.audit [paths ...] [--format text|json] [--strict]

  Put `# binary-lease-ignore` on the finding line or the line above it to
  acknowledge an intentional zero-copy path.
  """

  @switches [format: :string, strict: :boolean]

  def run(args) do
    {opts, paths, _invalid} = OptionParser.parse(args, strict: @switches)
    format = Keyword.get(opts, :format, "text")
    strict? = Keyword.get(opts, :strict, false)

    result = BinaryLease.audit(if(paths == [], do: ["lib"], else: paths), [])

    output =
      case format do
        "json" -> BinaryLease.Report.format_static(result, :json)
        "text" -> BinaryLease.Report.format_static(result, :text)
        other -> Mix.raise("unsupported --format #{inspect(other)} (expected text or json)")
      end

    Mix.shell().info(output)

    if result.errors != [] do
      Mix.shell().error("#{length(result.errors)} file(s) could not be parsed")
    end

    warning? = Enum.any?(result.findings, &(&1.severity == :warning))

    if strict? and (warning? or result.errors != []) do
      System.stop(1)
    end
  end
end
