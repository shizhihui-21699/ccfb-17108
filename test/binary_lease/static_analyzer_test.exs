defmodule BinaryLease.StaticAnalyzerTest do
  use ExUnit.Case, async: true

  alias BinaryLease.Static.Analyzer

  test "finds binary fields flowing to ETS, messages and state" do
    source = """
    defmodule Fleet.Session do
      def handle_info({:packet, packet}, state) do
        <<vin::binary-size(17), token::binary-size(128), rest::binary>> = packet
        :ets.insert(:sessions, {vin, token})
        send(state.parent, {:token, token})
        new_state = %{state | vin: vin, token: token}
        {:noreply, new_state}
      end
    end
    """

    assert {:ok, findings} = Analyzer.audit_source(source)

    assert Enum.any?(findings, &(&1.rule == :ets_subbinary and &1.variable == :vin))
    assert Enum.any?(findings, &(&1.rule == :ets_subbinary and &1.variable == :token))
    assert Enum.any?(findings, &(&1.rule == :message_subbinary and &1.variable == :token))

    assert Enum.any?(
             findings,
             &(&1.rule == :process_state_subbinary and &1.variable == :new_state)
           )
  end

  test "tracks binary patterns directly in function heads" do
    source = """
    defmodule Head do
      def handle(<<token::binary-size(128), _::binary>>, state) do
        :ets.insert(:t, {:token, token})
        {:noreply, state}
      end
    end
    """

    assert {:ok, findings} = Analyzer.audit_source(source)
    assert Enum.any?(findings, &(&1.rule == :ets_subbinary and &1.variable == :token))
  end

  test "tracks :binary.part and aliases" do
    source = """
    defmodule Part do
      def store(packet) do
        token = :binary.part(packet, 10, 128)
        aliased = token
        :ets.insert(:t, {nil, aliased})
      end
    end
    """

    assert {:ok, [finding]} = Analyzer.audit_source(source)
    assert finding.rule == :ets_subbinary
    assert finding.variable == :aliased
    assert finding.source == :binary_part
  end

  test "does not flag fields copied with known sanitizers" do
    source = """
    defmodule Safe do
      def store(packet) do
        <<token::binary-size(128), _::binary>> = packet
        :ets.insert(:t, :binary.copy(token))
        send(self(), BinaryLease.detach(%{token: token}))
        {:noreply, %{token: :binary.copy(token)}}
      end
    end
    """

    assert {:ok, []} = Analyzer.audit_source(source)
  end

  test "comment marker suppresses intentional zero-copy finding" do
    source = """
    defmodule Forward do
      def forward(packet) do
        <<chunk::binary-size(1024), _::binary>> = packet
        # binary-lease-ignore-next-line chunk is forwarded zero-copy
        send(:file_worker, chunk)
      end
    end
    """

    # Marker is on line before send; marker text itself contains marker.
    assert {:ok, []} = Analyzer.audit_source(source)
  end
end
