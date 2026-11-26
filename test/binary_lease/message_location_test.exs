defmodule BinaryLease.MessageLocationTest do
  use ExUnit.Case, async: false

  alias BinaryLease.Runtime.Locator

  test "locates a retained slice inside a process message queue" do
    parent = self()

    pid =
      spawn(fn ->
        send(parent, :ready)

        receive do
          :stop -> :ok
        end
      end)

    assert_receive :ready, 1_000

    big = :binary.copy("M", 1_400_000)
    <<token::binary-size(128), _::binary>> = big
    send(pid, {:token, token})

    wait_until(fn ->
      Process.info(pid, :message_queue_len) == {:message_queue_len, 1}
    end)

    location =
      Locator.locate_process(pid,
        state?: false,
        messages?: true,
        max_message_queue: 5,
        min_ref_bytes: 500_000,
        max_path_probes: 5
      )

    assert location.messages.status == :ok

    assert Enum.any?(location.messages.hits, fn hit ->
             hit.byte_size == 128 and hit[:retained_bytes] >= 1_400_000
           end)

    send(pid, :stop)
  end

  defp wait_until(fun, attempts \\ 50)

  defp wait_until(_fun, 0), do: false

  defp wait_until(fun, attempts) do
    if fun.() do
      true
    else
      Process.sleep(20)
      wait_until(fun, attempts - 1)
    end
  end
end
