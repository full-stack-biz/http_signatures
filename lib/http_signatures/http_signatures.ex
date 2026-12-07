# Pleroma: A lightweight social networking server
# SPDX-FileCopyrightText: 2017-2026 Pleroma Authors <https://pleroma.social/>
# SPDX-License-Identifier: LGPL-3.0-only

# https://tools.ietf.org/html/draft-cavage-http-signatures-08
defmodule HTTPSignatures do
  @moduledoc """
  HTTP Signatures library.

  Signs and validates draft-cavage signatures, and validates RFC 9421 ones in
  `validate_conn/1`. To sign with RFC 9421, see `HTTPSignatures.RFC9421`.
  """

  require Logger

  alias HTTPSignatures.RFC9421

  @doc "Split raw signature string into a Map of individual components."
  @spec split_signature(binary()) :: map()
  def split_signature(sig) do
    default = %{"headers" => "date"}

    sig =
      sig
      |> String.trim()
      |> String.split(",")
      |> Enum.reduce(default, fn part, acc ->
        [key | rest] = String.split(part, "=")
        value = Enum.join(rest, "=")
        Map.put(acc, key, String.trim(value, "\""))
      end)

    Map.put(sig, "headers", String.split(sig["headers"], ~r/\s/))
  end

  @doc "Validate a draft-cavage signature."
  @spec validate(map(), map(), any()) :: boolean()
  def validate(_headers, _signature, public_key)
      when elem(public_key, 0) in [:ed_pub, :"ML-DSAPublicKey"] do
    Logger.error("#{__MODULE__}: Ed25519 and ML-DSA keys need an RFC 9421 signature")
    false
  end

  def validate(headers, signature, public_key) do
    headers = stringify_keys(headers)

    # Request-target isn't supposed to be in request headers coming from the outside,
    # it is supposed to be added by the validate_conn/1 caller prior to calling us.
    with :ok <- validate_required_headers(headers, signature["headers"]),
         :ok <- validate_signature_params(signature) do
      sigstring =
        build_signing_string(
          headers,
          signature["headers"],
          signature["created"],
          signature["expires"]
        )

      Logger.debug("Signature: #{signature["signature"]}")
      Logger.debug("Sigstring: #{sigstring}")

      {:ok, sig} = Base.decode64(signature["signature"])
      :public_key.verify(sigstring, :sha256, sig, public_key)
    else
      {:error, :host_header} ->
        Logger.error("#{__MODULE__}: required header Host not found in signature headers")
        false

      {:error, :request_target_header} ->
        Logger.error(
          "#{__MODULE__}: required header (request-target) or @request-target not found in signature headers"
        )

        false

      {:error, reason} ->
        Logger.error("#{__MODULE__}: invalid signature parameter #{reason}")
        false
    end
  end

  @doc "Fetch public key and validate signature."
  @spec validate_conn(Plug.Conn.t()) :: boolean()
  def validate_conn(conn) do
    adapter = Application.get_env(:http_signatures, :adapter)

    with {:ok, public_key} <- adapter.fetch_public_key(conn) do
      case validate_conn(conn, public_key) do
        true ->
          true

        false ->
          maybe_refetch_key_and_retry(conn, adapter)
      end
    else
      e ->
        Logger.debug("Could not validate against known public keys: #{inspect(e)}")
        false
    end
  end

  @doc "Validate signature using specified public key."
  @spec validate_conn(Plug.Conn.t(), any()) :: boolean()
  def validate_conn(conn, public_key) do
    if rfc9421?(conn) do
      RFC9421.validate(conn, RFC9421.parse(conn), public_key)
    else
      headers = Enum.into(conn.req_headers, %{})
      signature = split_signature(headers["signature"])
      validate(headers, signature, public_key)
    end
  end

  @doc """
  Get signature for conn in split form.

  A request with a `Signature-Input` header has an RFC 9421 signature, see
  `HTTPSignatures.RFC9421.parse/1`. Any other has a draft-cavage one.
  """
  @spec signature_for_conn(Plug.Conn.t()) :: map()
  def signature_for_conn(conn) do
    headers = Enum.into(conn.req_headers, %{})

    cond do
      rfc9421?(conn) -> RFC9421.parse(conn)
      is_binary(headers["signature"]) -> split_signature(headers["signature"])
      true -> %{}
    end
  end

  defp rfc9421?(conn), do: List.keymember?(conn.req_headers, "signature-input", 0)

  @spec build_signing_string(map(), list()) :: String.t()
  def build_signing_string(headers, used_headers) do
    headers = stringify_keys(headers)
    build_signing_string(headers, used_headers, headers["(created)"], headers["(expires)"])
  end

  @spec build_signing_string(map(), list(), any(), any()) :: String.t()
  defp build_signing_string(headers, used_headers, created, expires) do
    headers = stringify_keys(headers)

    used_headers
    |> Enum.map_join("\n", fn
      "(created)" -> "(created): #{created || headers["(created)"]}"
      "(expires)" -> "(expires): #{expires || headers["(expires)"]}"
      header -> "#{header}: #{headers[to_string(header)]}"
    end)
  end

  @doc "Create rsa-sha256 signature."
  @spec sign(any(), String.t(), map()) :: String.t()
  def sign(private_key, key_id, headers) do
    headers = stringify_keys(headers)
    header_names = Enum.sort(Map.keys(headers))

    sigstring =
      build_signing_string(
        headers,
        header_names,
        headers["(created)"],
        headers["(expires)"]
      )

    signature =
      :public_key.sign(sigstring, :sha256, private_key)
      |> Base.encode64()

    [
      keyId: key_id,
      algorithm: signature_algorithm(header_names),
      headers: Enum.join(header_names, " "),
      signature: signature,
      created: headers["(created)"],
      expires: headers["(expires)"]
    ]
    |> Enum.filter(fn {_, v} -> v != nil end)
    |> Enum.map_join(",", &format_signature_param/1)
  end

  defp stringify_keys(headers), do: Map.new(headers, fn {k, v} -> {to_string(k), v} end)

  defp format_signature_param({key, value}) when key in [:created, :expires],
    do: "#{key}=#{value}"

  defp format_signature_param({key, value}), do: "#{key}=\"#{value}\""

  defp signature_algorithm(headers) do
    if special_signature_header?(headers), do: "hs2019", else: "rsa-sha256"
  end

  defp empty?(nil), do: true
  defp empty?(""), do: true
  defp empty?(_), do: false

  defp has_header?(header_name, req_headers, sig_headers),
    do: header_name in sig_headers && !empty?(req_headers[header_name])

  defp has_request_target?(req_headers, sig_headers) do
    has_header?("(request-target)", req_headers, sig_headers) ||
      has_header?("@request-target", req_headers, sig_headers)
  end

  defp special_signature_header?(sig_headers),
    do: "(created)" in sig_headers || "(expires)" in sig_headers

  defp validate_signature_params(signature) do
    sig_headers = signature["headers"] || []

    with :ok <- validate_special_header_algorithm(signature, sig_headers),
         :ok <- validate_created_param(signature, sig_headers) do
      validate_expires_param(signature, sig_headers)
    end
  end

  defp validate_special_header_algorithm(signature, sig_headers) do
    if special_signature_header?(sig_headers) &&
         disallowed_special_algorithm?(signature["algorithm"]) do
      {:error, :special_header_algorithm}
    else
      :ok
    end
  end

  defp disallowed_special_algorithm?(algorithm) when is_binary(algorithm) do
    algorithm = String.downcase(algorithm)
    Enum.any?(["rsa", "hmac", "ecdsa"], &String.starts_with?(algorithm, &1))
  end

  defp disallowed_special_algorithm?(_), do: false

  defp validate_created_param(signature, sig_headers) do
    if "(created)" in sig_headers do
      signature["created"]
      |> parse_integer_timestamp()
      |> validate_created_timestamp()
    else
      :ok
    end
  end

  defp validate_expires_param(signature, sig_headers) do
    if "(expires)" in sig_headers do
      signature["expires"]
      |> parse_timestamp()
      |> validate_expires_timestamp()
    else
      :ok
    end
  end

  defp parse_integer_timestamp(value) when is_integer(value), do: {:ok, value}

  defp parse_integer_timestamp(value) when is_binary(value) do
    case Integer.parse(value) do
      {timestamp, ""} -> {:ok, timestamp}
      _ -> :error
    end
  end

  defp parse_integer_timestamp(_), do: :error

  defp parse_timestamp(value) when is_integer(value), do: {:ok, value}

  defp parse_timestamp(value) when is_float(value), do: {:ok, value}

  defp parse_timestamp(value) when is_binary(value) do
    case Float.parse(value) do
      {timestamp, ""} -> {:ok, timestamp}
      _ -> :error
    end
  end

  defp parse_timestamp(_), do: :error

  defp validate_created_timestamp({:ok, timestamp}) do
    if timestamp <= System.system_time(:second), do: :ok, else: {:error, :created_in_future}
  end

  defp validate_created_timestamp(:error), do: {:error, :created_param}

  defp validate_expires_timestamp({:ok, timestamp}) do
    if timestamp >= System.system_time(:second), do: :ok, else: {:error, :expires_in_past}
  end

  defp validate_expires_timestamp(:error), do: {:error, :expires_param}

  defp validate_required_headers(req_headers, sig_headers) do
    sig_headers = sig_headers || []

    cond do
      not has_header?("host", req_headers, sig_headers) -> {:error, :host_header}
      not has_request_target?(req_headers, sig_headers) -> {:error, :request_target_header}
      true -> :ok
    end
  end

  defp retryable_signature_failure?(conn) do
    headers = Enum.into(conn.req_headers, %{})
    signature = signature_for_conn(conn)

    if rfc9421?(conn),
      do: RFC9421.check(conn, signature) == :ok,
      else: validate_required_headers(headers, signature["headers"]) == :ok
  end

  defp maybe_refetch_key_and_retry(conn, adapter) do
    if retryable_signature_failure?(conn) do
      refetch_key_and_retry(conn, adapter)
    else
      false
    end
  end

  @spec refetch_key_and_retry(Plug.Conn.t(), any()) :: boolean()
  defp refetch_key_and_retry(conn, adapter) do
    Logger.debug("Could not validate, trying to refetch any relevant keys")

    with {:ok, public_key} <- adapter.refetch_public_key(conn) do
      validate_conn(conn, public_key)
    else
      e ->
        Logger.debug("Failed to refetch public key: #{inspect(e)}")
        false
    end
  end
end
