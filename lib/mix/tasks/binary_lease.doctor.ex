defmodule Mix.Tasks.BinaryLease.Doctor do
  use Mix.Task

  @shortdoc "Collect per-process refc binary usage and locate large holders"

  @moduledoc """
  Prints a runtime binary-retention report for the current BEAM node.

      mix binary_lease.doctor
      mix binary_lease.doctor --format json > binary-report.json
      mix binary_lease.doctor --top 20 --min-bytes 1048576
      mix binary_lease.doctor --only sessions --max-entries 100

  To inspect a running production node, attach a remote shell and call
  `BinaryLease.diagnose/1` there, or invoke this module through RPC.
  """

  @switches [
    format: :string,
    top: :integer,
    min_bytes: :integer,
    max_entries: :integer,
    only: :string,
    ets: :boolean,
    locate: :boolean,
    dictionary: :boolean,
    messages: :boolean
  ]

  def run(args) do
    {opts, _paths, _invalid} = OptionParser.parse(args, strict: @switches)

    format = Keyword.get(opts, :format, "text")

    diagnosis_opts =
      []
      |> maybe_put(:top, opts[:top])
      |> maybe_put(:min_bytes, opts[:min_bytes])
      |> maybe_put(:max_entries_per_table, opts[:max_entries])
      |> Keyword.put(:ets?, Keyword.get(opts, :ets, true))
      |> Keyword.put(:locate?, Keyword.get(opts, :locate, true))
      |> Keyword.put(:dictionary?, Keyword.get(opts, :dictionary, false))
      |> Keyword.put(:messages?, Keyword.get(opts, :messages, false))
      |> maybe_put(:only, only_opt(opts[:only]))

    report = BinaryLease.diagnose(diagnosis_opts)

    output =
      case format do
        "json" -> BinaryLease.Report.format_runtime(report, :json)
        "text" -> BinaryLease.Report.format_runtime(report, :text)
        other -> Mix.raise("unsupported --format #{inspect(other)} (expected text or json)")
      end

    Mix.shell().info(output)
  end

  defp maybe_put(opts, _key, nil), do: opts
  defp maybe_put(opts, key, value), do: Keyword.put(opts, key, value)

  defp only_opt(nil), do: nil
  defp only_opt(value), do: [value]
end
