<!--
SPDX-FileCopyrightText: 2017-2019 Pleroma Authors <https://pleroma.social/>
SPDX-License-Identifier: LGPL-3.0-only
-->

# HttpSignatures

**Elixir library for manipulating and validating HTTP signatures.**

## Installation

The package can be installed by adding `http_signatures` to your list
of dependencies in `mix.exs`:

```elixir
def deps do
  [
    {:http_signatures, "~> 0.1.0"}
  ]
end
```

You will need to write an adapter module that compiles with the
`HTTPSignatures.Adapter` behaviour.  This is used to fetch the public
keys when verifying signatures.  The adapter is configured like so:

```
config :http_signatures, adapter: YourAdapter
```

## Formats

| Format | Keys |
|---|---|
| [draft-cavage](https://datatracker.ietf.org/doc/html/draft-cavage-http-signatures-08) | RSA |
| [RFC 9421](https://www.rfc-editor.org/rfc/rfc9421) | RSA, Ed25519, ML-DSA-44/65/87 ([httpsig-pq](https://c2sp.org/httpsig-pq)) |

`HTTPSignatures.validate_conn/1` reads both: a request with a `Signature-Input` header is
validated as RFC 9421. Sign with `HTTPSignatures.sign/3` (draft-cavage) or
`HTTPSignatures.RFC9421.sign/6`.

## Documentation

Published at [https://hexdocs.pm/http_signatures](https://hexdocs.pm/http_signatures).
