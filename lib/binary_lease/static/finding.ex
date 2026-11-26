defmodule BinaryLease.Static.Finding do
  @moduledoc "A static binary-retention finding."

  @enforce_keys [:rule, :severity, :file, :line, :message]
  defstruct [
    :rule,
    :severity,
    :file,
    :line,
    :column,
    :module,
    :function,
    :variable,
    :source,
    :sink,
    :message,
    :suggestion,
    confidence: :medium,
    metadata: %{}
  ]
end
