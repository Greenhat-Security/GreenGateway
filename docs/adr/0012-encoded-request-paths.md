# ADR-0012: Percent-Encoded Request Paths, One Route At A Time

## Status

Accepted

## Context

The gateway refuses every request path that contains a percent sign, with `403 unsafe_path`. That closes a whole class of bypass: a gateway and an upstream that decode a path differently disagree about which resource a request names, and the rule that protects one spelling does not match the other.

It also refuses ordinary traffic. A file called `annual report.pdf`, a user addressed by email and a path in any language other than English all arrive percent-encoded. Every usability round found an evaluator whose own API could not be put behind the gateway for this reason.

## Decision

An upstream route may set `allow_encoded_path: true`. It is off by default, and nothing changes for a route that does not set it.

For a request that route classification sends to such a route, the gateway computes one canonical spelling of the path (`gateway_config::encoded_path::canonical_encoded_path`):

1. An escape is accepted only when it stands for a space, for one of `@ : + , =`, or for part of a well-formed UTF-8 character outside ASCII.
2. Every other escape refuses the request as before. That covers an escaped slash, backslash, dot, semicolon, percent sign, question mark or hash, any control character, and any letter or digit. Letters and digits have a literal spelling, so an escape of one has no purpose but to avoid a match.
3. In the canonical spelling a space and a non-ASCII byte stay escaped, in upper-case hex. The escapes of `@ : + , =` are decoded. So `/caf%c3%a9` and `/caf%C3%A9` are one path, and so are `/u/ada%40example.com` and `/u/ada@example.com`.
4. A space is accepted only inside a segment. A segment that begins or ends with one is refused, since some servers drop such a space and `/files/private%20/secrets` would then reach `/files/private/` past a rule written for that prefix. The structural checks then run with escaped spaces removed. Some servers drop trailing spaces from a segment, so `/..%20/` is refused as `/../` is, and a segment made only of spaces as an empty one.
5. The canonical spelling must select the same upstream route as the bytes the client sent. Decoding `%40` can lengthen the prefix a path matches. A request that would be judged as one route's and forwarded to another's is refused.

Rate limiting and authorization judge the canonical spelling. The upstream receives the path exactly as the client sent it: the gateway decides who may ask, and does not rewrite what was asked.

The policy evaluator accepts a path in the canonical spelling and no other escape, so simulation, replay and policy tests can ask about such a path.

The option cannot be combined with `forward_cookie_session`, `body_limit_profile`, `grpc` or `websocket`. Each of those was reviewed against exact paths. In cluster mode the option is part of the configuration every replica must agree on, but only when it is on, so a deployment that does not use it upgrades as before.

## Consequences

- A rule pattern is written in the canonical spelling. `/users/ada@example.com/**` matches both spellings of the `@`. A space or a non-ASCII character is written as its upper-case escape, as in `/files/My%20Report` or `/files/caf%C3%A9`. A pattern in any other spelling (`%c3%a9`, `%40`, a raw space or a raw `é`) is accepted and never matches, because nothing rewrites a pattern. The rule editor warns about such a pattern and offers the canonical spelling; a policy edited as a file gets no such warning, and validation does not refuse it, since that would stop a gateway whose existing policy holds such a rule from loading it.
- The gateway still does not decode a path for the upstream, resolve dot segments or merge slashes. Those requests stay refused on every route.
- An upstream that treats `%20` and a literal space, or two Unicode normal forms, as the same resource is consistent with the gateway: the gateway keeps both escaped and never sends a literal space. An upstream that folds letter case is addressed by `case_insensitive` on a deny rule, not by this option.
- An upstream that decodes twice is not protected by this option. `%2520` is refused, since it carries an escaped percent sign.
- Audit records keep the path as the client sent it.
- gRPC and WebSocket routes, the single `UPSTREAM_URL` route, MCP and the gateway's own endpoints keep refusing every encoded path.
