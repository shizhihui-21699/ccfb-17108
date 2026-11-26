defmodule BinaryLease.Runtime.Locator do
  @moduledoc """
  Locates binary leaves in process state, dictionary and messages.

  Terms are loaded inside a short-lived task. The task reports scan data and
  refc IDs but never returns the inspected term, preventing the diagnostic
  call itself from becoming another long-lived holder.
  """

  alias BinaryLease.Runtime.Collector
  alias BinaryLease.TermScanner

  @default_timeout 2_000
  @default_max_queue 20
  @default_max_path_probes 10
  @default_min_ref_bytes 4_096

  @spec locate_process(pid() | binary(), keyword()) :: map()
  def locate_process(pid_or_label, opts \\ [])

  def locate_process(label, opts) when is_binary(label) do
    case pid_from_label(label) do
      {:ok, pid} -> locate_process(pid, opts)
      :error -> %{pid_label: label, error: :invalid_pid}
    end
  end

  def locate_process(pid, opts) when is_pid(pid) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    max_queue = Keyword.get(opts, :max_message_queue, @default_max_queue)
    include_state? = Keyword.get(opts, :state?, true)
    include_dictionary? = Keyword.get(opts, :dictionary?, false)
    include_messages? = Keyword.get(opts, :messages?, false)

    usage = Collector.process_usage(pid, opts)

    base = %{
      pid: pid,
      pid_label: inspect(pid),
      registered_name: usage && usage.registered_name,
      current_function: usage && usage.current_function,
      retained_bytes: usage && usage.retained_bytes,
      message_queue_len: usage && usage.message_queue_len
    }

    if is_nil(usage) do
      Map.merge(base, %{error: :not_alive})
    else
      state_loader = fn -> sys_get_state(pid, timeout) end

      dictionary_loader = fn ->
        case Process.info(pid, :dictionary) do
          {:dictionary, dict} -> dict
          _ -> []
        end
      end

      messages_loader = fn ->
        case Process.info(pid, :messages) do
          {:messages, messages} -> messages
          _ -> []
        end
      end

      state_report =
        if include_state?,
          do: probe_location(:state, state_loader, opts),
          else: :skipped

      dictionary_report =
        if include_dictionary?,
          do: probe_location(:dictionary, dictionary_loader, opts),
          else: :skipped

      messages_report =
        cond do
          not include_messages? ->
            :skipped

          usage.message_queue_len > max_queue ->
            %{status: :skipped, reason: :queue_too_large, queue_len: usage.message_queue_len}

          true ->
            probe_location(:messages, messages_loader, opts)
        end

      Map.merge(base, %{
        state: enrich_report(state_report, state_loader, opts),
        dictionary: enrich_report(dictionary_report, dictionary_loader, opts),
        messages: enrich_report(messages_report, messages_loader, opts)
      })
    end
  end

  @spec probe_term((-> term()), keyword()) :: map()
  def probe_term(loader, opts \\ []) when is_function(loader, 0) do
    timeout = Keyword.get(opts, :timeout, @default_timeout)
    min_ref_bytes = Keyword.get(opts, :min_ref_bytes, @default_min_ref_bytes)

    task =
      Task.async(fn ->
        try do
          term = loader.()
          external_bytes = safe_external_size(term)
          scan = TermScanner.scan(term, opts)
          refs = self_refs(min_ref_bytes)

          %{
            status: :ok,
            external_bytes: external_bytes,
            node_count: scan.node_count,
            binary_count: scan.binary_count,
            truncated: scan.truncated,
            hits: scan.hits,
            binary_refs: refs
          }
        rescue
          exception -> %{status: :error, reason: Exception.message(exception)}
        catch
          kind, reason -> %{status: :error, reason: "#{kind}: #{inspect(reason)}"}
        end
      end)

    case Task.yield(task, timeout) do
      {:ok, result} ->
        result

      {:exit, reason} ->
        %{status: :error, reason: inspect(reason)}

      nil ->
        Task.shutdown(task, :brutal_kill)
        %{status: :error, reason: :timeout}
    end
  rescue
    exception ->
      %{status: :error, reason: Exception.message(exception)}
  end

  defp probe_location(kind, loader, opts) do
    result = probe_term(loader, opts)
    Map.put(result, :kind, kind)
  end

  defp enrich_report(%{status: :ok, hits: hits} = report, loader, opts) do
    max_probes = Keyword.get(opts, :max_path_probes, @default_max_path_probes)

    probed =
      hits
      |> Enum.filter(& &1.copy_candidate)
      |> Enum.take(max_probes)
      |> Enum.map(fn hit ->
        case probe_path(loader, hit.path_tokens, opts) do
          %{status: :ok} = probe -> Map.merge(hit, Map.delete(probe, [:status]))
          _ -> hit
        end
      end)

    %{report | hits: hits |> merge_probes(probed) |> Enum.map(&Map.delete(&1, :path_tokens))}
  end

  defp enrich_report(report, _loader, _opts), do: report

  defp merge_probes(hits, probed) do
    by_path = Map.new(probed, &{&1.path, &1})

    Enum.map(hits, fn hit ->
      case Map.fetch(by_path, hit.path) do
        {:ok, probe} -> Map.merge(hit, Map.drop(probe, [:path, :copy_candidate]))
        :error -> hit
      end
    end)
  end

  @spec probe_path((-> term()), [term()], keyword()) :: map()
  def probe_path(loader, tokens, opts) do
    min_ref_bytes = Keyword.get(opts, :min_ref_bytes, @default_min_ref_bytes)
    timeout = Keyword.get(opts, :timeout, @default_timeout)

    task =
      Task.async(fn ->
        try do
          bin = extract_path_binary(loader, tokens)

          if is_binary(bin) do
            :erlang.garbage_collect(self())
            _ = byte_size(bin)

            refs = self_refs(min_ref_bytes)

            retained_bytes = Enum.sum(Enum.map(refs, & &1.size))

            %{
              status: :ok,
              term_bytes: byte_size(bin),
              retained_bytes: retained_bytes,
              amplification: Float.round(retained_bytes / max(byte_size(bin), 1), 2),
              refs: refs
            }
          else
            %{status: :error, reason: :not_binary_at_path}
          end
        rescue
          exception -> %{status: :error, reason: Exception.message(exception)}
        catch
          kind, reason -> %{status: :error, reason: "#{kind}: #{inspect(reason)}"}
        end
      end)

    case Task.yield(task, timeout) do
      {:ok, result} -> result
      {:exit, reason} -> %{status: :error, reason: inspect(reason)}
      nil -> %{status: :error, reason: :timeout}
    end
  end

  defp extract_path_binary(loader, tokens) do
    term = loader.()
    TermScanner.get_at_path(term, tokens)
  end

  defp sys_get_state(pid, timeout) do
    sys_timeout =
      if is_integer(timeout) and timeout > 500, do: timeout - 200, else: timeout

    :sys.get_state(pid, sys_timeout)
  end

  defp safe_external_size(term) do
    :erlang.external_size(term)
  rescue
    _ -> nil
  end

  defp self_refs(min_bytes) do
    {:binary, refs} = Process.info(self(), :binary)

    for {id, size, refcount} <- refs, size >= min_bytes do
      %{id: id, size: size, refcount: refcount}
    end
  end

  defp pid_from_label("#PID<" <> rest) do
    rest |> String.trim_trailing(">") |> pid_from_label()
  end

  defp pid_from_label(label) do
    case Regex.run(~r/^(\d+)\.(\d+)\.(\d+)$/, label) do
      [_, a, b, c] ->
        try do
          {:ok, :c.pid(String.to_integer(a), String.to_integer(b), String.to_integer(c))}
        rescue
          _ -> :error
        end

      _ ->
        :error
    end
  end
end
