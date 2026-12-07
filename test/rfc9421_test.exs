# SPDX-FileCopyrightText: 2026 Pleroma Authors <https://pleroma.social/>
# SPDX-License-Identifier: LGPL-3.0-only

defmodule HTTPSignatures.RFC9421Test do
  use ExUnit.Case

  import ExUnit.CaptureLog

  alias HTTPSignatures.RFC9421

  @moduletag :capture_log

  @rsa_private hd(:public_key.pem_decode(File.read!("test/private.key")))
               |> :public_key.pem_entry_decode()
  @rsa_public hd(:public_key.pem_decode(File.read!("test/public.key")))
              |> :public_key.pem_entry_decode()

  @url "https://example.com/inbox?a=1"
  @digest {"content-digest", "sha-256=:dGVzdA==:"}
  @now 1_800_000_000

  # OTP has ML-DSA only when built against OpenSSL 3.5 or later
  @mldsa Enum.filter([:mldsa44, :mldsa65, :mldsa87], &(&1 in :crypto.supports(:public_keys)))

  defp conn(url, headers, method \\ "POST") do
    uri = URI.parse(url)

    %Plug.Conn{
      method: method,
      scheme: String.to_existing_atom(uri.scheme),
      host: uri.host,
      port: uri.port,
      request_path: uri.path,
      query_string: uri.query || "",
      req_headers: headers
    }
  end

  defp signed_conn(private_key, opts \\ []) do
    opts = Keyword.put_new(opts, :created, @now)
    conn(@url, [@digest | RFC9421.sign(private_key, "key", "post", @url, [@digest], opts)])
  end

  # A request signed over any Signature-Input, including those sign/6 does not produce
  defp conn_with_input(input, lines) do
    base = Enum.join(lines ++ [~s("@signature-params": #{input})], "\n")
    signature = Base.encode64(:public_key.sign(base, :sha256, @rsa_private))

    conn(@url, [
      @digest,
      {"signature-input", "sig1=#{input}"},
      {"signature", "sig1=:#{signature}:"}
    ])
  end

  defp valid?(conn, public_key, now \\ @now),
    do: RFC9421.validate(conn, HTTPSignatures.signature_for_conn(conn), public_key, now)

  defp put_header(conn, name, value),
    do: %{conn | req_headers: List.keystore(conn.req_headers, name, 0, {name, value})}

  defp keys(:rsa), do: {@rsa_public, @rsa_private, "rsa-v1_5-sha256"}

  defp keys(:ed25519) do
    {public, private} = :crypto.generate_key(:eddsa, :ed25519)
    {{:ed_pub, :ed25519, public}, {:ed_pri, :ed25519, public, private}, "ed25519"}
  end

  defp keys(mldsa) do
    {public, private} = :public_key.generate_key(mldsa)
    "mldsa" <> level = Atom.to_string(mldsa)
    {public, private, "ml-dsa-" <> level}
  end

  for type <- [:rsa, :ed25519 | @mldsa] do
    test "signs and validates with #{type}, and refuses any change" do
      {public, private, alg} = keys(unquote(type))
      conn = signed_conn(private)

      assert %{"keyId" => "key", "algorithm" => ^alg, "created" => @now, "headers" => components} =
               HTTPSignatures.signature_for_conn(conn)

      assert components == ["@method", "@target-uri", "content-digest"]
      assert valid?(conn, public)

      refute valid?(%{conn | method: "PUT"}, public)
      refute valid?(%{conn | request_path: "/other"}, public)
      refute valid?(%{conn | query_string: "a=2"}, public)
      refute valid?(%{conn | host: "other.example"}, public)
      refute valid?(put_header(conn, "content-digest", "sha-256=:b3RoZXI=:"), public)
      refute valid?(put_header(conn, "signature", "sig1=:AAAA:"), public)

      [{_, input}] = Enum.filter(conn.req_headers, &(elem(&1, 0) == "signature-input"))
      no_alg = String.replace(input, ~s(;alg="#{alg}"), "")
      refute valid?(put_header(conn, "signature-input", no_alg), public)
    end
  end

  if @mldsa == [:mldsa44, :mldsa65, :mldsa87] do
    test "validates the httpsig-pq test vectors" do
      # c2sp.org/httpsig-pq@v1.0.1, whose one JSON block holds the vectors
      [_, json] = "test/httpsig-pq.md" |> File.read!() |> String.split("```json\n")
      %{"vectors" => vectors} = json |> String.split("\n```") |> hd() |> Jason.decode!()
      assert length(vectors) == 3

      for vector <- vectors do
        "ml-dsa-" <> level = vector["algorithm"]
        type = String.to_existing_atom("mldsa" <> level)
        public = {:"ML-DSAPublicKey", type, Base.decode64!(vector["public_key_base64"])}
        "Signature-Input: " <> input = vector["serialized_signature_input"]

        conn =
          conn(
            "https://example.com/foo?param=Value&Pet=dog",
            [
              {"host", "example.com"},
              {"date", "Mon, 06 Jul 2026 20:00:00 GMT"},
              {"signature-input", input},
              {"signature", "sig1=:#{vector["deterministic_signature_base64"]}:"}
            ],
            "GET"
          )

        assert valid?(conn, public, 1_783_368_000)
        refute valid?(%{conn | request_path: "/bar"}, public, 1_783_368_000)
      end
    end

    test "refuses an alg parameter that is not the key's algorithm" do
      {_, private, _} = keys(:mldsa44)
      {other_public, _, _} = keys(:mldsa65)
      refute valid?(signed_conn(private), other_public)
      refute valid?(signed_conn(private), @rsa_public)
    end

    test "draft-cavage does not validate with an ML-DSA or Ed25519 key" do
      headers = %{"(request-target)" => "post /inbox", "host" => "example.com"}

      signature =
        @rsa_private |> HTTPSignatures.sign("key", headers) |> HTTPSignatures.split_signature()

      for type <- [:mldsa44, :ed25519] do
        {public, _, _} = keys(type)
        assert false == HTTPSignatures.validate(headers, signature, public)
      end
    end
  end

  test "refuses a signature that is too old, from the future or expired" do
    conn = signed_conn(@rsa_private)
    assert valid?(conn, @rsa_public, @now + 12 * 3600)
    refute valid?(conn, @rsa_public, @now + 12 * 3600 + 1)
    assert valid?(conn, @rsa_public, @now - 300)
    refute valid?(conn, @rsa_public, @now - 301)

    expiring = signed_conn(@rsa_private, expires: @now + 60)
    assert valid?(expiring, @rsa_public, @now + 60)
    refute valid?(expiring, @rsa_public, @now + 61)
  end

  test "requires created, the method and the whole target to be signed" do
    method = ~s("@method": POST)
    authority = ~s("@authority": example.com)
    path = ~s("@path": /inbox)
    query = ~s("@query": ?a=1)
    target = ~s("@request-target": /inbox?a=1)
    uri = ~s("@target-uri": #{@url})
    created = ";created=#{@now}"

    valid = [
      {~s[("@method" "@target-uri")#{created}], [method, uri]},
      {~s[("@method" "@authority" "@path" "@query")#{created}], [method, authority, path, query]},
      {~s[("@method" "@authority" "@request-target")#{created}], [method, authority, target]}
    ]

    invalid = [
      {~s[("@method" "@target-uri")], [method, uri]},
      {~s[("@target-uri")#{created}], [uri]},
      {~s[("@method" "@authority")#{created}], [method, authority]},
      {~s[("@method" "@path" "@query")#{created}], [method, path, query]},
      {~s[("@method" "@authority" "@path")#{created}], [method, authority, path]}
    ]

    for {input, lines} <- valid, do: assert(valid?(conn_with_input(input, lines), @rsa_public))
    for {input, lines} <- invalid, do: refute(valid?(conn_with_input(input, lines), @rsa_public))
  end

  test "refuses components that are repeated, missing, unknown or have parameters" do
    created = ";created=#{@now}"
    lines = [~s("@method": POST), ~s("@target-uri": #{@url})]

    for {component, line} <- [
          {~s("@method"), ~s("@method": POST)},
          {~s("x-missing"), ~s("x-missing": )},
          {~s("@unknown"), ~s("@unknown": )},
          {~s("content-digest";req), ~s("content-digest";req: sha-256=:dGVzdA==:)}
        ] do
      input = ~s[("@method" "@target-uri" #{component})#{created}]
      refute valid?(conn_with_input(input, lines ++ [line]), @rsa_public)
    end
  end

  test "a malformed Signature-Input is not read as another signature" do
    conn = signed_conn(@rsa_private)

    for input <- ["", "sig1", "sig1=()", ~s[sig1=("@method"], ~s[sig1=("@method");created=x]] do
      conn = put_header(conn, "signature-input", input)
      refute valid?(conn, @rsa_public)
      assert false == HTTPSignatures.validate_conn(conn, @rsa_public)
    end

    cavage = HTTPSignatures.sign(@rsa_private, "key", %{host: "example.com"})
    assert %{} == conn |> put_header("signature", cavage) |> HTTPSignatures.signature_for_conn()
  end

  test "joins repeated fields and takes the authority from Host, without the default port" do
    headers = [{"x-a", "1, 2"}]
    signed = RFC9421.sign(@rsa_private, "key", "POST", @url, headers, created: @now)
    received = [{"host", "Example.com:443"}, {"x-a", " 1"}, {"x-a", "2 "} | signed]

    assert valid?(conn("https://internal:4000/inbox?a=1", received), @rsa_public)
  end

  test "validate_conn/1 detects the format, and refetches a key only for a fresh signature" do
    now = System.os_time(:second)
    actor = %{"actor" => "https://example.org/users/refetch_fail"}

    for {created, refetched?} <- [{now, true}, {now - 13 * 3600, false}] do
      conn = %{signed_conn(@rsa_private, created: created) | params: actor}
      assert HTTPSignatures.validate_conn(conn, @rsa_public) == refetched?

      log = capture_log(fn -> assert false == HTTPSignatures.validate_conn(conn) end)
      assert log =~ "Failed to refetch public key" == refetched?
    end
  end
end
