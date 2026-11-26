defmodule BinaryLease.TestSession do
  @moduledoc false
  use GenServer

  def start_link(initial \\ %{}) do
    GenServer.start_link(__MODULE__, initial)
  end

  def put(pid, key, value) do
    GenServer.call(pid, {:put, key, value})
  end

  def stop(pid) do
    GenServer.stop(pid)
  end

  @impl true
  def init(state), do: {:ok, state}

  @impl true
  def handle_call({:put, key, value}, _from, state) do
    state = Map.put(state, key, value)
    {:reply, :ok, state}
  end
end
