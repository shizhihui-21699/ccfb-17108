defmodule BinaryLease.Runtime.Doctor do
  @moduledoc """
  High-level runtime diagnosis: process stats, top holder locations and ETS.
  """

  alias BinaryLease.Runtime.Collector
  alias BinaryLease.Runtime.EtsScanner
  alias BinaryLease.Runtime.Locator

  @default_top 10

  def diagnose(opts \\ []) do
    top = Keyword.get(opts, :top, @default_top)
    locate? = Keyword.get(opts, :locate?, true)
    scan_ets? = Keyword.get(opts, :ets?, true)
    min_bytes = Keyword.get(opts, :min_bytes, 65_536)

    snapshot = Collector.snapshot(opts)

    candidates =
      snapshot.processes
      |> Enum.filter(&(&1.retained_bytes >= min_bytes))
      |> Enum.take(top)

    locations =
      if locate? do
        Enum.map(candidates, fn usage ->
          Locator.locate_process(usage.pid, opts)
        end)
      else
        []
      end

    ets_reports =
      if scan_ets? do
        EtsScanner.scan(opts)
      else
        []
      end

    snapshot
    |> Map.put(:locations, locations)
    |> Map.put(:ets, ets_reports)
    |> Map.put(:diagnostic_options, %{top: top, locate?: locate?, ets?: scan_ets?})
  end
end
