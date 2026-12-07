# SPDX-FileCopyrightText: 2026 Pleroma Authors <https://pleroma.social/>
# SPDX-License-Identifier: LGPL-3.0-only

defmodule HTTPSignatures.RFC9421 do
  @moduledoc """
  Signs and validates requests with HTTP Message Signatures
  ([RFC 9421](https://www.rfc-editor.org/rfc/rfc9421)).

  The key decides the algorithm, and an `alg` parameter that names another one is refused:

  | `alg` | Private key | Public key |
  |---|---|---|
  | `rsa-v1_5-sha256` | `:RSAPrivateKey` record | `:RSAPublicKey` record |
  | `ed25519` | `{:ed_pri, :ed25519, public, private}` | `{:ed_pub, :ed25519, public}` |
  | `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87` | `:"ML-DSAPrivateKey"` record | `:"ML-DSAPublicKey"` record |

  ML-DSA follows [httpsig-pq](https://c2sp.org/httpsig-pq) and needs an OTP built against
  OpenSSL 3.5 or later: `:mldsa44 in :crypto.supports(:public_keys)`.

  A valid signature covers the method and the whole target, and was created in the last 12
  hours. It says nothing about the body: the caller checks that `content-digest` is among the
  signature's `"headers"` and matches the body.

  Only the first signature of a request is read, and components with parameters, such as
  `"content-digest";req`, are refused.

  The scheme is `conn.scheme`. Behind a proxy that terminates TLS, set it to `:https` first
  (for example with `Plug.RewriteOn`), or signatures over `@target-uri` do not validate.
  """

  require Logger

  @max_age 12 * 3600
  @clock_skew 300

  # Structured Fields (RFC 8941), limited to the canonical form. The signature covers the text
  # of the Signature-Input member, so text that could be read in two ways must not parse.
  @string ~S("[\x20-\x21\x23-\x5B\x5D-\x7E]*")
  @key ~S([a-z*][a-z0-9_.*-]*)

  @doc """
  Signs a request and returns its `signature-input` and `signature` headers.

  The signature covers the method, the target URI and all of `headers`, whose names are in
  lower case. `opts` can have `:created` (default: now) and `:expires`, in Unix time.
  """
  @spec sign(tuple(), String.t(), String.t(), String.t(), [{String.t(), String.t()}], keyword()) ::
          [{String.t(), String.t()}]
  def sign(private_key, key_id, method, url, headers, opts \\ []) do
    uri = URI.parse(url)

    request = %{
      method: String.upcase(method),
      scheme: uri.scheme,
      host: uri.host,
      port: uri.port,
      request_path: uri.path || "/",
      query_string: uri.query || "",
      req_headers: headers
    }

    components = ["@method", "@target-uri" | headers |> Enum.map(&elem(&1, 0)) |> Enum.uniq()]
    created = Keyword.get_lazy(opts, :created, fn -> System.os_time(:second) end)
    expires = if opts[:expires], do: ";expires=#{opts[:expires]}", else: ""

    input =
      "(#{Enum.map_join(components, " ", &~s("#{&1}"))})" <>
        ~s(;created=#{created}#{expires};keyid="#{key_id}";alg="#{algorithm(private_key)}")

    {:ok, base} = signature_base(request, components, input)
    signature = :public_key.sign(base, digest_type(private_key), private_key)

    [
      {"signature-input", "sig1=" <> input},
      {"signature", "sig1=:#{Base.encode64(signature)}:"}
    ]
  end

  @doc """
  Reads the first signature of a request, in the form of `HTTPSignatures.split_signature/1`.

  Returns an empty map when it is missing or malformed. `"signature"` is the decoded binary.
  """
  @spec parse(map()) :: map()
  def parse(conn) do
    with {:ok, signature_input} <- field(conn, "signature-input"),
         [_, label, input, components, params] <-
           Regex.run(
             ~r/\A(#{@key})=(\((#{@string}(?: #{@string})*)\)((?:;#{@key}=(?:\d{1,15}|#{@string}))*))[ \t]*(?:,|\z)/,
             signature_input
           ),
         {:ok, signatures} <- field(conn, "signature"),
         [_, encoded] <-
           Regex.run(
             ~r/(?:\A|,)[ \t]*#{Regex.escape(label)}=:([A-Za-z0-9+\/=]*):[ \t]*(?:,|\z)/,
             signatures
           ),
         {:ok, signature} <- Base.decode64(encoded) do
      params = parse_params(params)

      %{
        "format" => :rfc9421,
        "input" => input,
        "headers" => ~r/#{@string}/ |> Regex.scan(components) |> Enum.map(&unquote_string/1),
        "keyId" => params["keyid"],
        "algorithm" => params["alg"],
        "created" => params["created"],
        "expires" => params["expires"],
        "signature" => signature
      }
    else
      _ -> %{}
    end
  end

  defp parse_params(params) do
    ~r/;(#{@key})=(?:(\d+)|(#{@string}))/
    |> Regex.scan(params)
    |> Map.new(fn
      [_, key, integer] -> {key, String.to_integer(integer)}
      [_, key, "", string] -> {key, unquote_string([string])}
    end)
  end

  defp unquote_string([string]), do: String.trim(string, "\"")

  @doc "Validates a signature from `parse/1`. `now` is in Unix time."
  @spec validate(map(), map(), any(), integer()) :: boolean()
  def validate(conn, signature, public_key, now \\ System.os_time(:second)) do
    with :ok <- check(conn, signature, now),
         :ok <- check_algorithm(signature["algorithm"], algorithm(public_key)),
         {:ok, base} <- signature_base(conn, signature["headers"], signature["input"]) do
      :public_key.verify(base, digest_type(public_key), signature["signature"], public_key)
    else
      {:error, reason} ->
        Logger.error("#{__MODULE__}: invalid signature: #{reason}")
        false
    end
  end

  @doc "Checks what a signature covers and its age, which do not depend on the key."
  @spec check(map(), map(), integer()) :: :ok | {:error, atom()}
  def check(conn, signature, now \\ System.os_time(:second))

  def check(conn, %{"format" => :rfc9421, "headers" => components} = signature, now) do
    cond do
      components != Enum.uniq(components) -> {:error, :repeated_component}
      "@method" not in components -> {:error, :method_not_signed}
      not covers_target?(conn, components) -> {:error, :target_not_signed}
      true -> check_age(signature["created"], signature["expires"], now)
    end
  end

  def check(_conn, _signature, _now), do: {:error, :malformed}

  defp check_age(created, _expires, _now) when not is_integer(created),
    do: {:error, :created_missing}

  defp check_age(created, _expires, now) when created > now + @clock_skew,
    do: {:error, :created_in_future}

  defp check_age(created, _expires, now) when created < now - @max_age, do: {:error, :too_old}
  defp check_age(_created, nil, _now), do: :ok
  defp check_age(_created, expires, now) when is_integer(expires) and expires >= now, do: :ok
  defp check_age(_created, _expires, _now), do: {:error, :expired}

  defp covers_target?(conn, components) do
    path_and_query? =
      "@request-target" in components or
        ("@path" in components and (conn.query_string == "" or "@query" in components))

    "@target-uri" in components or ("@authority" in components and path_and_query?)
  end

  defp check_algorithm(_named, nil), do: {:error, :unsupported_key}
  defp check_algorithm(nil, _of_key), do: :ok
  defp check_algorithm(algorithm, algorithm), do: :ok
  defp check_algorithm(_named, _of_key), do: {:error, :algorithm_mismatch}

  defp algorithm(key) when elem(key, 0) in [:RSAPrivateKey, :RSAPublicKey], do: "rsa-v1_5-sha256"
  defp algorithm({:ed_pri, :ed25519, _public, _private}), do: "ed25519"
  defp algorithm({:ed_pub, :ed25519, _public}), do: "ed25519"

  defp algorithm(key) when elem(key, 0) in [:"ML-DSAPrivateKey", :"ML-DSAPublicKey"] do
    case elem(key, 1) do
      :mldsa44 -> "ml-dsa-44"
      :mldsa65 -> "ml-dsa-65"
      :mldsa87 -> "ml-dsa-87"
    end
  end

  defp algorithm(_key), do: nil

  # Ed25519 and ML-DSA sign the message itself. Given :sha256, OTP would sign its hash.
  defp digest_type(key) when elem(key, 0) in [:RSAPrivateKey, :RSAPublicKey], do: :sha256
  defp digest_type(_key), do: :none

  # RFC 9421, section 2.5
  defp signature_base(request, components, input) do
    Enum.reduce_while(components, {:ok, ""}, fn name, {:ok, base} ->
      case component(request, name) do
        {:ok, value} -> {:cont, {:ok, base <> ~s("#{name}": #{value}\n)}}
        :error -> {:halt, {:error, :component_missing}}
      end
    end)
    |> case do
      {:ok, base} -> {:ok, base <> ~s("@signature-params": #{input})}
      error -> error
    end
  end

  defp component(request, "@method"), do: {:ok, request.method}
  defp component(request, "@scheme"), do: {:ok, to_string(request.scheme)}
  defp component(request, "@authority"), do: {:ok, authority(request)}
  defp component(request, "@path"), do: {:ok, request.request_path}
  defp component(request, "@query"), do: {:ok, "?" <> request.query_string}

  defp component(%{query_string: ""} = request, "@request-target"),
    do: {:ok, request.request_path}

  defp component(request, "@request-target"),
    do: {:ok, "#{request.request_path}?#{request.query_string}"}

  defp component(request, "@target-uri") do
    {:ok, target} = component(request, "@request-target")
    {:ok, "#{request.scheme}://#{authority(request)}#{target}"}
  end

  defp component(_request, "@" <> _unsupported), do: :error
  defp component(request, name), do: field(request, name)

  defp authority(request) do
    authority =
      case field(request, "host") do
        {:ok, host} -> host
        :error -> "#{request.host}:#{request.port}"
      end

    default_port = if to_string(request.scheme) == "https", do: ":443", else: ":80"
    authority |> String.downcase() |> String.replace_suffix(default_port, "")
  end

  defp field(request, name) do
    case for {^name, value} <- request.req_headers, do: String.trim(value) do
      [] -> :error
      values -> {:ok, Enum.join(values, ", ")}
    end
  end
end
