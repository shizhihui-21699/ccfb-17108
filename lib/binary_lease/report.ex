defmodule BinaryLease.Report do
  @moduledoc """
  Text and JSON formatting for static and runtime reports.
  """

  alias BinaryLease.Static.Finding

  def format_static(result, format \\ :text)

  def format_static(result, :json) do
    result
    |> sanitize()
    |> JSON.encode!()
  end

  def format_static(result, :text) do
    counts = Enum.frequencies_by(result.findings, & &1.severity)

    header = [
      "binary_lease static audit",
      "  files: #{length(result.files)}",
      "  findings: #{length(result.findings)} " <>
        "(warning=#{Map.get(counts, :warning, 0)}, info=#{Map.get(counts, :info, 0)})",
      "  parse errors: #{length(result.errors)}",
      ""
    ]

    findings =
      result.findings
      |> Enum.map(&format_finding/1)
      |> Enum.intersperse("\n")

    errors =
      Enum.map(result.errors, fn error ->
        "PARSE ERROR #{error.file}: #{error.reason}"
      end)

    [header, findings, "\n", errors]
    |> IO.iodata_to_binary()
  end

  def format_runtime(report, format \\ :text)

  def format_runtime(report, :json) do
    report
    |> sanitize()
    |> JSON.encode!()
  end

  def format_runtime(report, :text) do
    [
      format_runtime_summary(report),
      format_top_binaries(report),
      format_top_processes(report),
      format_locations(report),
      format_ets(report)
    ]
    |> Enum.reject(&(&1 == ""))
    |> Enum.join("\n")
  end

  def format_finding(%Finding{} = f) do
    [
      "[#{f.severity}] #{f.rule} #{f.file}:#{f.line} #{f.function}",
      "  #{f.message}",
      "  suggestion: #{f.suggestion}",
      "  confidence: #{f.confidence}"
    ]
    |> Enum.join("\n")
  end

  def human_bytes(nil), do: "?"
  def human_bytes(n) when is_integer(n) and n < 1024, do: "#{n} B"

  def human_bytes(n) when is_integer(n) do
    units = ["KiB", "MiB", "GiB", "TiB"]

    {value, unit} =
      Enum.reduce_while(units, {n / 1024, hd(units)}, fn unit, {value, _} ->
        if value < 1024, do: {:halt, {value, unit}}, else: {:cont, {value / 1024, unit}}
      end)

    "#{:erlang.float_to_binary(value, decimals: 2)} #{unit}"
  end

  def sanitize(%DateTime{} = value), do: DateTime.to_iso8601(value)
  def sanitize(%Finding{} = value), do: value |> Map.from_struct() |> sanitize()

  def sanitize(map) when is_map(map) do
    map
    |> Enum.map(fn {key, value} -> {sanitize_key(key), sanitize(value)} end)
    |> Map.new()
  end

  def sanitize(list) when is_list(list), do: Enum.map(list, &sanitize/1)
  def sanitize(pid) when is_pid(pid), do: inspect(pid)
  def sanitize(ref) when is_reference(ref), do: inspect(ref)
  def sanitize(port) when is_port(port), do: inspect(port)
  def sanitize(tuple) when is_tuple(tuple), do: tuple |> Tuple.to_list() |> sanitize()
  def sanitize(value), do: value

  defp sanitize_key(key) when is_atom(key), do: Atom.to_string(key)
  defp sanitize_key(key), do: key |> sanitize() |> to_string()

  defp format_runtime_summary(report) do
    t = report.totals

    """
    binary_lease runtime snapshot
      processes: #{report.process_count}
      process-attributed refc bytes: #{human_bytes(t.process_attributed_bytes)} (shared ids counted per holder)
      unique refc bytes seen from processes: #{human_bytes(t.unique_bytes)}
      shared across >=2 processes: #{human_bytes(t.shared_bytes)}
      beam binary allocator: #{human_bytes(report.beam_memory[:binary])}
    """
  end

  defp format_top_binaries(report) do
    rows =
      report.binaries
      |> Enum.take(10)
      |> Enum.map(fn b ->
        holders = b.process_holders |> Enum.take(4) |> Enum.join(",")

        "  #{human_bytes(b.size) |> String.pad_leading(12)} holders=#{b.process_holder_count} " <>
          "rc=#{b.refcount} id=#{b.id} #{holders}"
      end)

    if rows == [], do: "", else: ["Top refc binaries:", rows] |> List.flatten() |> Enum.join("\n")
  end

  defp format_top_processes(report) do
    rows =
      report.processes
      |> Enum.take(15)
      |> Enum.map(fn p ->
        name = if p.registered_name, do: inspect(p.registered_name), else: p.pid_label

        "  #{human_bytes(p.retained_bytes) |> String.pad_leading(12)} " <>
          "heap=#{human_bytes(p.memory_bytes) |> String.pad_leading(10)} q=#{p.message_queue_len} " <>
          "#{name} #{p.current_function || p.initial_call}"
      end)

    if rows == [],
      do: "",
      else: ["", "Top process holders:", rows] |> List.flatten() |> Enum.join("\n")
  end

  defp format_locations(%{locations: locations}) when is_list(locations) and locations != [] do
    blocks =
      locations
      |> Enum.map(fn loc ->
        hits =
          [:state, :dictionary, :messages]
          |> Enum.flat_map(fn kind ->
            report = Map.get(loc, kind)

            case report do
              %{status: :ok, hits: hits} -> Enum.map(hits, &{kind, &1})
              _ -> []
            end
          end)
          |> Enum.filter(&((elem(&1, 1)[:retained_bytes] || 0) > 0))
          |> Enum.sort_by(fn {_kind, hit} -> hit[:retained_bytes] end, :desc)
          |> Enum.take(8)
          |> Enum.map(fn {kind, hit} ->
            "    #{kind} #{hit.path} term=#{human_bytes(hit.byte_size)} " <>
              "retains=#{human_bytes(hit[:retained_bytes])} x#{hit[:amplification]}"
          end)

        if hits == [] do
          nil
        else
          name = loc.registered_name || loc.pid_label
          ["  #{name} #{loc.current_function}", hits] |> List.flatten() |> Enum.join("\n")
        end
      end)
      |> Enum.reject(&is_nil/1)

    if blocks == [],
      do: "",
      else: ["", "Located retention amplifiers:", blocks] |> Enum.join("\n")
  end

  defp format_locations(_), do: ""

  defp format_ets(%{ets: tables}) when is_list(tables) and tables != [] do
    rows =
      tables
      |> Enum.filter(&(&1[:status] == :ok and (&1[:retained_ref_bytes] || 0) > 0))
      |> Enum.take(15)
      |> Enum.map(fn t ->
        hits =
          t.hits
          |> Enum.filter(&((&1[:retained_bytes] || 0) > 0))
          |> Enum.take(3)
          |> Enum.map(fn h ->
            "      #{h.path} term=#{human_bytes(h.byte_size)} retains=#{human_bytes(h[:retained_bytes])} x#{h[:amplification]}"
          end)

        [
          "  #{inspect(t.name)} #{t.ref_label} entries=#{t.scanned_entries}/#{t.size} " <>
            "ets_memory=#{human_bytes(t.memory_bytes)} retained=#{human_bytes(t.retained_ref_bytes)}",
          hits
        ]
      end)

    if rows == [], do: "", else: ["", "ETS retention:", rows] |> List.flatten() |> Enum.join("\n")
  end

  defp format_ets(_), do: ""
end
