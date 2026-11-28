defmodule BinSentry.AnalyzerTest do
  use ExUnit.Case, async: true

  alias BinSentry.Analyzer

  test "检出:模式匹配切片直接进 ETS" do
    findings =
      Analyzer.audit_string("""
      defmodule Gateway do
        def handle_packet(packet) do
          <<vin::binary-size(17), token::binary-size(16), _::binary>> = packet
          :ets.insert(:sessions, {vin, token})
        end
      end
      """)

    assert length(findings) == 1
    assert hd(findings).sink == :"ets.insert"
    assert hd(findings).var in [:vin, :token]
  end

  test "检出:binary_part 结果直接入库(无中间变量)" do
    findings =
      Analyzer.audit_string("""
      defmodule Gateway do
        def handle(packet) do
          :ets.insert(:sessions, {:key, :binary.part(packet, 0, 17)})
        end
      end
      """)

    assert [%{sink: :"ets.insert", var: nil}] = findings
  end

  test "检出:切片进入 GenServer 状态" do
    findings =
      Analyzer.audit_string("""
      defmodule Session do
        use GenServer

        def handle_info({:packet, packet}, state) do
          <<token::binary-size(16), _::binary>> = packet
          {:noreply, %{state | token: token}}
        end

        def handle_call(:get, _from, state) do
          {:reply, state.token, state}
        end
      end
      """)

    assert Enum.any?(findings, &(&1.sink == :process_state and &1.var == :token))
  end

  test "检出:切片通过 send / GenServer.cast 传递" do
    findings =
      Analyzer.audit_string("""
      defmodule Router do
        def forward(pid, packet) do
          <<chunk::binary-size(128), _::binary>> = packet
          send(pid, {:data, chunk})
          GenServer.cast(pid, {:data, chunk})
        end
      end
      """)

    sinks = Enum.map(findings, & &1.sink)
    assert :send in sinks
    assert :"GenServer.cast" in sinks
  end

  test "检出:binary.split 结果进 persistent_term" do
    findings =
      Analyzer.audit_string("""
      defmodule Cfg do
        def load(raw) do
          [key, val] = :binary.split(raw, ":")
          :persistent_term.put(:cfg, {key, val})
        end
      end
      """)

    assert Enum.any?(findings, &(&1.sink == :"persistent_term.put"))
  end

  test "放行:边界处 :binary.copy 后入库" do
    findings =
      Analyzer.audit_string("""
      defmodule Gateway do
        def handle_packet(packet) do
          <<vin::binary-size(17), token::binary-size(16), _::binary>> = packet
          :ets.insert(:sessions, {:binary.copy(vin), :binary.copy(token)})
        end
      end
      """)

    assert findings == []
  end

  test "放行:大分片零拷贝转发(重新构造二进制不算泄漏)" do
    findings =
      Analyzer.audit_string("""
      defmodule Relay do
        def forward(pid, chunk) do
          send(pid, {:chunk, chunk})
        end
      end
      """)

    assert findings == []
  end

  test "放行:String 函数产生的是新二进制" do
    findings =
      Analyzer.audit_string("""
      defmodule Parser do
        def handle(packet) do
          vin = String.slice(packet, 0, 17)
          :ets.insert(:sessions, {:vin, vin})
        end
      end
      """)

    assert findings == []
  end
end
