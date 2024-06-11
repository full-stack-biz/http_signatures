# Pleroma: A lightweight social networking server
# SPDX-FileCopyrightText: 2017-2019 Pleroma Authors <https://pleroma.social/>
# SPDX-License-Identifier: LGPL-3.0-only

# https://tools.ietf.org/html/draft-cavage-http-signatures-08
defmodule HTTPSignatures do
  @moduledoc """
  HTTP Signatures library.
  """

  require Logger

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

  def validate(headers, signature, public_key) do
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
  end

  def validate_conn(conn) do
    adapter = Application.get_env(:http_signatures, :adapter)

    with {:ok, public_key} <- adapter.fetch_public_key(conn) do
      if validate_conn(conn, public_key) do
        true
      else
        Logger.debug("Could not validate, trying to refetch any relevant keys")

        with {:ok, public_key} <- adapter.refetch_public_key(conn) do
          validate_conn(conn, public_key)
        end
      end
    else
      e ->
        Logger.debug("Could not validate against known public keys: #{inspect(e)}")
        false
    end
  end

  def validate_conn(conn, public_key) do
    headers = Enum.into(conn.req_headers, %{})
    signature = split_signature(headers["signature"])
    validate(headers, signature, public_key)
  end

  @doc "Get signature for conn in split form."
  def signature_for_conn(conn) do
    with headers <- Enum.into(conn.req_headers, %{}),
         signature when is_binary(signature) <- headers["signature"] do
      split_signature(signature)
    else
      _ ->
        %{}
    end
  end

  def build_signing_string(headers, used_headers, created, expires) do
    used_headers
    |> Enum.map_join("\n", fn
      "(created)" -> "(created): #{created}"
      "(expires)" -> "(expires): #{expires}"
      header -> "#{header}: #{headers[header]}"
    end)
  end

  def sign(private_key, key_id, headers) do
    sigstring =
      build_signing_string(
        headers,
        Enum.sort(Map.keys(headers)),
        headers["(created)"],
        headers["(expires)"]
      )

    signature =
      :public_key.sign(sigstring, :sha256, private_key)
      |> Base.encode64()

    [
      keyId: key_id,
      algorithm: "rsa-sha256",
      headers: Map.keys(headers) |> Enum.sort() |> Enum.join(" "),
      signature: signature,
      created: headers["(created)"],
      expires: headers["(expires)"]
    ]
    |> Enum.filter(fn {_, v} -> v != nil end)
    |> Enum.map_join(",", fn {k, v} -> "#{k}=\"#{v}\"" end)
  end
end
