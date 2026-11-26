defmodule BinaryLease.Runtime.GC do
  @moduledoc """
  Safe garbage-collection and hibernation policy helpers.

  Refc binaries do not materially grow a process heap, so a long-lived process
  that only allocates a few heap words per packet may never GC even while its
  dead sub-binaries retain megabytes. These helpers make the trade-off explicit:

  * force a process GC only when measured retained binary bytes cross a limit;
  * compact small binary leaves in state before asking for another GC;
  * prefer GenServer `:hibernate`/idle timeouts on quiet sessions over a timer
    that wakes busy processes.
  """

  alias BinaryLease.Compactor
  alias BinaryLease.Runtime.Collector

  @default_binary_threshold 1_048_576
  @default_min_interval_ms 30_000

  @spec binary_bytes(pid()) :: non_neg_integer()
  def binary_bytes(pid \\ self()) do
    case Collector.process_usage(pid, min_bytes: 0) do
      nil -> 0
      usage -> usage.retained_bytes
    end
  end

  @spec garbage_collect(pid(), keyword()) :: map()
  def garbage_collect(pid \\ self(), _opts \\ []) do
    before = binary_bytes(pid)
    result = if pid == self(), do: :erlang.garbage_collect(), else: :erlang.garbage_collect(pid)
    after_bytes = binary_bytes(pid)

    %{
      pid: inspect(pid),
      result: result,
      before_bytes: before,
      after_bytes: after_bytes,
      reclaimed_bytes: max(before - after_bytes, 0)
    }
  end

  @spec maybe_gc(pid(), keyword()) :: :skipped | map()
  def maybe_gc(pid \\ self(), opts \\ []) do
    threshold = Keyword.get(opts, :binary_threshold, @default_binary_threshold)
    bytes = binary_bytes(pid)

    if bytes >= threshold do
      garbage_collect(pid, opts)
    else
      :skipped
    end
  end

  @doc """
  Compact small binaries in the current state and optionally GC twice.

  Call this at a callback boundary after the original packet variable is no
  longer used. Returns `{compacted_state, report}`.
  """
  @spec reclaim_self_state(term(), keyword()) :: {term(), map()}
  def reclaim_self_state(state, opts \\ []) do
    threshold = Keyword.get(opts, :binary_threshold, @default_binary_threshold)
    compact_opts = Keyword.take(opts, [:max_bytes, :copy?])

    before = binary_bytes(self())
    :erlang.garbage_collect()
    after_transient_gc = binary_bytes(self())

    {compacted, compacted?} =
      if after_transient_gc >= threshold or Keyword.get(opts, :always_compact?, false) do
        {Compactor.compact(state, compact_opts), true}
      else
        {state, false}
      end

    if compacted? do
      :erlang.garbage_collect()
    end

    after_compact = binary_bytes(self())

    report = %{
      before_bytes: before,
      after_transient_gc_bytes: after_transient_gc,
      after_compact_bytes: after_compact,
      transient_reclaimed_bytes: max(before - after_transient_gc, 0),
      compacted?: compacted?,
      state_reclaimed_bytes: max(after_transient_gc - after_compact, 0)
    }

    {compacted, report}
  end

  @doc """
  Replace a live GenServer state with a compacted copy.

  This uses `:sys.replace_state/2`; it is a deliberate operational action, not
  something a read-only snapshot should do automatically.
  """
  @spec compact_process_state(pid(), keyword()) :: map()
  def compact_process_state(pid, opts \\ []) do
    timeout = Keyword.get(opts, :timeout, 5_000)
    before = binary_bytes(pid)
    state = :sys.get_state(pid, timeout)
    compacted = Compactor.compact(state, Keyword.take(opts, [:max_bytes, :copy?]))

    :sys.replace_state(pid, fn _old -> compacted end, timeout)
    gc = garbage_collect(pid)
    after_bytes = binary_bytes(pid)

    %{
      pid: inspect(pid),
      before_bytes: before,
      after_bytes: after_bytes,
      reclaimed_bytes: max(before - after_bytes, 0),
      gc: gc
    }
  end

  @doc """
  Returns `:hibernate` when this process has enough binary retention to justify
  a hibernate/GC cycle.
  """
  @spec hibernate?(pid(), keyword()) :: boolean()
  def hibernate?(pid \\ self(), opts \\ []) do
    threshold = Keyword.get(opts, :binary_threshold, @default_binary_threshold)
    max_queue = Keyword.get(opts, :max_message_queue, 0)

    case Process.info(pid, [:message_queue_len]) do
      nil ->
        false

      info ->
        info[:message_queue_len] <= max_queue and binary_bytes(pid) >= threshold
    end
  end

  @doc """
  GenServer idle timeout chosen from measured retention.

  A small timeout is returned only when retention is high; otherwise the
  default idle timeout is used. This avoids hibernating a busy hot path.
  """
  @spec idle_timeout(keyword()) :: timeout()
  def idle_timeout(opts \\ []) do
    pid = Keyword.get(opts, :pid, self())
    active_ms = Keyword.get(opts, :active_ms, 5_000)
    idle_ms = Keyword.get(opts, :idle_ms, 60_000)

    if binary_bytes(pid) >= Keyword.get(opts, :binary_threshold, @default_binary_threshold) do
      active_ms
    else
      idle_ms
    end
  end

  @doc "Hibernate into an MFA. This function does not return."
  @spec hibernate(module(), atom(), [term()]) :: no_return()
  def hibernate(module, function, args) do
    :erlang.hibernate(module, function, args)
  end

  @doc """
  Cheap in-memory cooldown check for periodic GC decisions.

  The timestamp is supplied by the caller (usually monotonic milliseconds).
  """
  @spec due_for_gc?(non_neg_integer() | nil, non_neg_integer(), keyword()) :: boolean()
  def due_for_gc?(last_gc_ms, now_ms, opts \\ []) do
    min_interval = Keyword.get(opts, :min_interval_ms, @default_min_interval_ms)
    is_nil(last_gc_ms) or now_ms - last_gc_ms >= min_interval
  end
end
