defmodule BinaryLease.Watchdog do
  @moduledoc """
  Periodic, opt-in binary-retention watcher.

  The watchdog is report-only by default. Automatic remote GC is deliberately
  gated by `gc?: true`; state compaction additionally requires
  `compact_states?: true` and an allow-list. This keeps the operational timing
  decision explicit instead of adding GC pressure to busy terminal sessions.
  """

  use GenServer

  alias BinaryLease.Runtime.Collector
  alias BinaryLease.Runtime.GC
  alias BinaryLease.Runtime.Repair

  @default_interval_ms 60_000
  @default_threshold 64 * 1024 * 1024
  @default_cooldown_ms 5 * 60_000
  @default_top_n 20

  def start_link(opts \\ []) do
    name = Keyword.get(opts, :name, __MODULE__)
    GenServer.start_link(__MODULE__, opts, name: name)
  end

  def report(server \\ __MODULE__), do: GenServer.call(server, :report)

  def run_once(server \\ __MODULE__), do: GenServer.call(server, :run_once, 30_000)

  @impl true
  def init(opts) do
    state = %{
      interval_ms: Keyword.get(opts, :interval_ms, @default_interval_ms),
      threshold: Keyword.get(opts, :binary_threshold, @default_threshold),
      cooldown_ms: Keyword.get(opts, :cooldown_ms, @default_cooldown_ms),
      top_n: Keyword.get(opts, :top_n, @default_top_n),
      gc?: Keyword.get(opts, :gc?, false),
      compact_states?: Keyword.get(opts, :compact_states?, false),
      allowed_names: opts |> Keyword.get(:allowed_names, []) |> MapSet.new(),
      last_gc: %{},
      last_report: nil,
      last_actions: []
    }

    schedule(state.interval_ms)
    {:ok, state}
  end

  @impl true
  def handle_call(:report, _from, state), do: {:reply, state.last_report, state}

  @impl true
  def handle_call(:run_once, _from, state) do
    {report, actions, state} = collect_and_act(state)
    {:reply, %{report: report, actions: actions}, %{state | last_report: report}}
  end

  @impl true
  def handle_info(:tick, state) do
    {report, actions, state} = collect_and_act(state)

    if actions != [] do
      :logger.warning("binary_lease watchdog found retained binaries",
        totals: report.totals,
        actions: actions
      )
    end

    schedule(state.interval_ms)
    {:noreply, %{state | last_report: report, last_actions: actions}}
  end

  defp collect_and_act(state) do
    report = Collector.snapshot(min_bytes: state.threshold)

    candidates =
      report.processes
      |> Enum.filter(&(&1.retained_bytes >= state.threshold))
      |> Enum.take(state.top_n)

    now = System.monotonic_time(:millisecond)

    {actions, last_gc} =
      Enum.map_reduce(candidates, state.last_gc, fn usage, last_gc ->
        name = usage.registered_name

        cond do
          not state.gc? ->
            {{:over_threshold, usage.pid_label, usage.retained_bytes}, last_gc}

          not cooldown_due?(last_gc, usage.pid, now, state.cooldown_ms) ->
            {{:cooldown, usage.pid_label}, last_gc}

          true ->
            action = GC.garbage_collect(usage.pid)
            last_gc = Map.put(last_gc, usage.pid, now)

            maybe_compact =
              if state.compact_states? and allowed?(name, state.allowed_names) do
                Repair.compact_process(usage.pid, apply: true)
              else
                :not_compacted
              end

            {{:gc, action, maybe_compact}, last_gc}
        end
      end)

    {report, actions, %{state | last_gc: last_gc}}
  end

  defp cooldown_due?(last_gc, pid, now, cooldown) do
    case Map.fetch(last_gc, pid) do
      :error -> true
      {:ok, previous} -> now - previous >= cooldown
    end
  end

  defp allowed?(_name, allowed) when map_size(allowed) == 0, do: false
  defp allowed?(name, allowed) when is_atom(name), do: MapSet.member?(allowed, name)
  defp allowed?(_name, _allowed), do: false

  defp schedule(interval), do: Process.send_after(self(), :tick, interval)
end
