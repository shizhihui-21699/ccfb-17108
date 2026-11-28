defmodule BinSentry.Janitor do
  @moduledoc """
  周期治理:定期扫描 refc 二进制高占用进程,按需手动 GC,并给出 hibernate 建议。

  ## 为什么需要它

  引用计数二进制只有在**所有引用它的进程都 GC 之后**才会释放。
  长寿进程(会话进程、连接进程)如果平时分配很少,可能几分钟都不触发一次 GC,
  早已丢弃的引用一直占着大包——这就是"分配很少的长寿进程"问题。

  ## 治理策略的权衡

    * **手动 GC(`:erlang.garbage_collect/1`)**:可以跨进程触发,立即回收
      已丢弃的引用;但对**仍持有子二进制在状态里**的进程无效——那要靠
      `BinSentry.Guard` 在边界上切断引用。
    * **hibernate**:只能由进程自己调用(`:erlang.hibernate/3` 或 GenServer
      返回 `:hibernate`),Janitor 无法强制;它会清空堆并全量 GC,适合
      空闲会话进程。建议配合 `GenServer.start_link(..., hibernate_after: ms)`
      或回调返回 `{:noreply, state, :hibernate}`。
    * **GC 参数**:`spawn_opt(fullsweep_after: n)` 让进程更频繁地全量清扫,
      适合偶尔处理大包的 worker。

  Janitor 只做安全的事:扫描 → 排除名单过滤 → 手动 GC → 记录回收量。
  支持 `:dry_run` 只报告不动手,建议先以 dry_run 上线观察。

  ## 选项

    * `:interval` - 扫描周期 ms,默认 30_000
    * `:min_binary_bytes` - 进程 refc 二进制超过该字节才处理,默认 1_000_000
    * `:action` - `:gc`(默认)| `:report`
    * `:dry_run` - true 时只记录不 GC,默认 false
    * `:exclude` - 排除的注册名或 pid 列表(如零拷贝转发进程),默认 []
    * `:high_watermark` - `:erlang.memory(:binary)` 超过该值立即触发扫描并告警,默认 nil
  """

  use GenServer

  require Logger

  alias BinSentry.Runtime

  defstruct interval: 30_000,
            min_binary_bytes: 1_000_000,
            action: :gc,
            dry_run: false,
            exclude: [],
            high_watermark: nil,
            stats: %{runs: 0, gc_count: 0, reclaimed_bytes: 0},
            last_report: nil

  @type report :: %{
          at: DateTime.t(),
          swept: [map()],
          reclaimed_bytes: non_neg_integer()
        }

  ## ---- API ----

  def start_link(opts \\ []) do
    GenServer.start_link(__MODULE__, opts, name: Keyword.get(opts, :name, __MODULE__))
  end

  @doc "立即触发一次扫描(异步)。"
  def sweep_now(server \\ __MODULE__), do: GenServer.cast(server, :sweep)

  @doc "最近一次扫描报告。"
  def last_report(server \\ __MODULE__), do: GenServer.call(server, :last_report)

  @doc "累计统计。"
  def stats(server \\ __MODULE__), do: GenServer.call(server, :stats)

  ## ---- GenServer ----

  @impl true
  def init(opts) do
    state = struct(__MODULE__, Map.new(opts))
    schedule(state.interval)
    {:ok, state}
  end

  @impl true
  def handle_info(:sweep, state) do
    state = do_sweep(state)
    schedule(state.interval)
    {:noreply, state}
  end

  @impl true
  def handle_cast(:sweep, state), do: {:noreply, do_sweep(state)}

  @impl true
  def handle_call(:last_report, _from, state), do: {:reply, state.last_report, state}
  def handle_call(:stats, _from, state), do: {:reply, state.stats, state}

  ## ---- 内部实现 ----

  defp schedule(interval), do: Process.send_after(self(), :sweep, interval)

  defp do_sweep(state) do
    if over_watermark?(state) do
      Logger.warning(
        "[BinSentry.Janitor] binary memory #{:erlang.memory(:binary)} bytes over watermark " <>
          "#{state.high_watermark}, sweeping"
      )
    end

    before_mem = :erlang.memory(:binary)

    targets =
      [pids: Process.list() -- [self()], min_binary_bytes: state.min_binary_bytes]
      |> Runtime.top_holders()
      |> Enum.reject(&excluded?(&1, state.exclude))

    swept =
      for stat <- targets do
        action = if state.dry_run or state.action == :report, do: :report, else: state.action

        if action == :gc do
          :erlang.garbage_collect(stat.pid)
        end

        %{
          pid: stat.pid,
          name: stat.name,
          binary_bytes: stat.binary_bytes,
          action: action
        }
      end

    reclaimed = max(before_mem - :erlang.memory(:binary), 0)

    report = %{
      at: DateTime.utc_now(),
      swept: swept,
      reclaimed_bytes: reclaimed
    }

    stats = %{
      runs: state.stats.runs + 1,
      gc_count: state.stats.gc_count + if(state.dry_run, do: 0, else: length(swept)),
      reclaimed_bytes: state.stats.reclaimed_bytes + reclaimed
    }

    %{state | stats: stats, last_report: report}
  end

  defp over_watermark?(%{high_watermark: nil}), do: false
  defp over_watermark?(%{high_watermark: wm}), do: :erlang.memory(:binary) > wm

  defp excluded?(stat, exclude) do
    stat.pid in exclude or (stat.name != nil and stat.name in exclude)
  end
end
