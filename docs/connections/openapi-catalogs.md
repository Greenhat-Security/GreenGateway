# Turning API documents into tools

How GreenGateway reads an OpenAPI, Swagger 2.0 or Google Discovery document, which operations it can publish as tools, and how to change what agents see. To import one in the admin UI, start with the [admin guide](admin-guide.md#import-a-catalog).

| You want to | Read |
| --- | --- |
| Import a Swagger 2.0 document | [Swagger 2.0](#importing-swagger-20-documents) |
| Import a Google API | [Google Discovery](#importing-google-discovery-documents) |
| Know why an operation can't be published | [Why an operation does not bind](#why-an-operation-does-not-bind) |
| Publish only the operations that read | [Selecting read operations](#selecting-read-operations) |
| Rename tools, hide arguments or join several calls | [Overlays](#openapi-overlays) |

## Importing Swagger 2.0 Documents

Managed OpenAPI Connections accept Swagger 2.0 documents, in JSON or YAML, in
preview, registration and refresh, beside OpenAPI 3.x. A document is read as
Swagger 2.0 when it has a `swagger` field and no `openapi` field, and its
`swagger` value must be the string `"2.0"`: quote it in YAML, where an
unquoted `2.0` is a number and is refused. A document that declares `openapi`
is always read as OpenAPI 3.x, exactly as before. The legacy tools-file import
(`/v1/admin/tools/openapi/preview` and `/register`) remains OpenAPI 3.x only.

GreenGateway converts the document to the OpenAPI 3.0 document it describes
and generates tools from that, so the tools, security alternatives and
bindings are the ones a hand conversion would produce. The stored
specification, its digest and the 2 MiB limit all apply to the document you
submitted; registration stores it unchanged, and refresh and overlay edits
convert it again.

| Swagger 2.0 | Converted to |
| --- | --- |
| `definitions` | `components.schemas`; every `#/definitions/` reference is rewritten to `#/components/schemas/` |
| `query`, `header` and `path` parameters | parameters with a `schema`; array `collectionFormat` `csv`, `multi`, `ssv` and `pipes` become explicit `style`/`explode` |
| a `query` or `formData` parameter that carries the operation's credential (see below) | nothing: it is left out of that operation, with a `credential_parameter_not_mapped` warning |
| one `body` parameter | `requestBody`, one content entry per `consumes` media type |
| `formData` parameters | a form `requestBody` (`application/x-www-form-urlencoded`, or `multipart/form-data` when the operation consumes it or has a `file` field) |
| response `schema` | response content, one entry per `produces` media type |
| `#/parameters/` and `#/responses/` references | inlined into each operation |
| `securityDefinitions` | `components.securitySchemes`: `basic` becomes HTTP basic, `apiKey` keeps `in: header` or `in: query`, and the `oauth2` flows `implicit`, `password`, `application` and `accessCode` become `implicit`, `password`, `clientCredentials` and `authorizationCode` |
| `host`, `basePath`, `schemes` | `servers`, which generated tools do not use |
| `discriminator`, `type: file`, `x-nullable` | their OpenAPI 3.0 forms |
| a JSON Schema `type` list in a schema | `[T, "null"]` (in either order) becomes `type: T` with `nullable: true` and `[T]` becomes `type: T`, `"null"` becomes `nullable: true` with `enum: [null]`, and two or more other types become an `anyOf` of one `type` each, plus `nullable: true` when `null` is listed |

Response headers, `examples`, `externalDocs` and vendor extensions outside
schemas are documentation and are not carried over. A `type` list whose
entries are not all JSON Schema type names, or whose keywords the schema
already uses (an `enum` beside `"null"`, an `anyOf` beside several types), is
copied unchanged.

An operation's credential parameters carry the credential its security names,
which the Connection supplies. They follow the operation's effective
security: its own `security`, else the document's. An empty `security` list,
or requirements that name no scheme, leave every parameter in. Otherwise a
`query` or `formData` parameter is a credential parameter, and is left out of
the operation, when its name is `access_token` (RFC 6750) or `token` and one
of the named schemes is `oauth2`, or when its name and `in` are those of a
named `apiKey` scheme. Names are trimmed and compared case-insensitively. A
left-out parameter is never a tool argument, never required and never sent,
so a caller cannot supply a credential beside or instead of the one the
Connection sends. This covers APIs that document their access token as a
parameter, as Slack's Web API does with `token`. Path and header parameters
stay as they are; generated tools never send header parameters. A path-level
parameter that is a credential parameter for any operation of its path is
copied into each operation that keeps it instead.

Converted schemes bind exactly as their OpenAPI 3.0 forms do. An
`application` flow binds to an `oauth2_client_credentials` Connection with the
same token URL and scopes, and `apiKey` in a header binds to
`header_api_key`. The user-consent flows (`accessCode`, `implicit`,
`password`) bind only to a per-caller `delegated_issuer_token` Connection
that requests the required scopes, and `basic` and query API keys are
reported as incompatible; see
[Security binding and read-only selection](#security-binding-and-read-only-selection).

The preview response of a converted document carries a `conversion` object
with `source_format` `swagger_2_0` and a `warnings` list; an OpenAPI 3.x
preview has no `conversion` field. Each warning has a `code`, a fixed
`message`, an `operation_omitted` flag, and, where they apply, the `method`
and `path_template` of the operation and a `subject` (the field, parameter,
location, security definition or base path concerned, cut to 256 bytes).
Review them before registering:

- `base_path_not_in_paths`: generated tools call the Connection's endpoint
  plus the operation path, and the document's `basePath` is not added. Put it
  in the Connection's `base_path` (for an API with `basePath: /api`, set
  `base_path` to `/api`).
- `credential_parameter_not_mapped`: the parameter named in `subject` carries
  the operation's credential, as described above, and was left out of the
  operation. The operation itself is kept. A form whose every field is a
  credential parameter leaves the operation without a request body.
- `request_body_not_mapped`: the operation's request body has no JSON media
  type, as with every `formData` body. Generated tools send JSON bodies only,
  so its fields are not tool arguments and the tool sends no body, exactly as
  for an OpenAPI 3.x form body. Leave such tools unselected unless the
  upstream accepts the call without them.
- `consumes_defaulted`, `produces_defaulted`: neither the operation nor the
  document declares a media type, so body parameters or response schemas are
  treated as `application/json`. Reported once per document.
- `security_definition_not_converted`: the definition is incomplete (for
  example an `oauth2` flow without its URLs or scopes) or has no OpenAPI 3.0
  form. It is left out, so operations that require it bind as incompatible.
- `unsupported_document_field`, `unsupported_path_item_field`: a field that
  is not part of Swagger 2.0, such as an OpenAPI 3.x `servers` or a `trace`
  operation, was ignored.
- `warnings_truncated`: the list stopped at its bound; fix the reported
  problems and preview again.

These codes leave the operation out of the converted document, so no tool is
generated for it, and set `operation_omitted`: `unsupported_operation_field`
(for example an OpenAPI 3.x `requestBody` inside a Swagger operation),
`invalid_parameter` (no usable name, location, body schema or items),
`unsupported_parameter_location`, `unsupported_parameter_field` (for example
an OpenAPI 3.x `schema` on a query parameter), `unsupported_collection_format`
(`tsv`, a nested array format, or anything but `csv` on a path or header),
`file_parameter_outside_form`, `multiple_body_parameters` and
`body_and_form_parameters`. A problem in a path item's own `parameters` leaves
out every operation of that path.

The whole document is refused, and preview or registration fails as for any
invalid specification, when `swagger` is not the string `"2.0"`, a structural
field has the wrong type, a reference is remote, a local reference points
anywhere but `#/definitions/`, `#/parameters/` or `#/responses/` (or a path
item uses `$ref`), a `#/parameters/` or `#/responses/` reference names no
component or points into one instead of at it, the document has more than
4,096 operations, conversion would copy more than 262,144 nodes more than
once (inlined references, path-level body fields, schemas repeated under
several media types), or schemas nest deeper than 256 levels. A
`#/definitions/` reference is rewritten without being resolved; the generator
then treats a missing target exactly as it treats a missing
`#/components/schemas/` target in an OpenAPI 3.x document.

Registration publishes only the `selected_tool_names` you confirm. To keep a
Connection to read operations, select only the tools whose
`upstream.method` is `GET` or `HEAD` in the preview; see
[Selecting read operations](#selecting-read-operations).

Upgrade and rollback: releases before this one cannot generate tools from a
Swagger 2.0 document. A replica on an earlier release keeps serving the tools
already published for such a catalog, but cannot refresh it (it reports
`degraded/catalog_stale`), and if the Connection also has an overlay it cannot
rebuild the overlay's source plan from the stored document: it fails at
startup, and a running one holds its Connection reconciliation unavailable.

In cluster mode this is enforced: storing a catalog converted from a Swagger
2.0 document (registering one, refreshing to one, or putting an overlay over
one) is the gated operation `connections.openapi_swagger2_catalog`, admitted
only while every live replica, draining ones included, advertises the
`openapi_swagger2_catalogs` capability. While an earlier replica is live the
write is refused with `409` and reason `capability_not_advertised`, nothing is
stored, and the refusal is audited as `cluster.operation_refused`; finish the
rollout, or wait for the earlier replicas' rows to go stale, and retry. A
refresh learns that its document is Swagger 2.0 only after fetching it, so an
admitted refresh fetches it again. Preview, OpenAPI 3.x documents and deleting
an overlay never ask. See
[operation gating](../deployment/postgres.md#membership-and-maintenance).

In standalone mode there is no other replica to wait for. In either mode,
before rolling back to an earlier release, re-register those Connections with
an OpenAPI 3.x document (or delete their overlays first, so the earlier
release can still start).

Upgrading from a release that already imports Swagger 2.0: that release kept
credential parameters as tool arguments and copied JSON Schema `type` lists
unchanged. A catalog it stored keeps serving exactly as stored, on every
replica, until a registration, refresh or overlay edit generates it again
from the stored document; the tools that change keep their names and are
counted in `changed_count`. Nothing gates this, because both releases
advertise `openapi_swagger2_catalogs`, so during a rolling upgrade run
Swagger 2.0 registrations, refreshes and overlay edits on upgraded replicas:
one that an earlier replica handles stores the credential parameters again.
Before upgrading, remove every reference to a credential parameter from the
overlays of Swagger 2.0 catalogs. A credential never belongs in an overlay,
and once the parameter is gone an overlay tool's `parameters` entry for it
makes registrations, refreshes and overlay edits fail, while an enum or label
source whose request `query` supplies it cannot rebuild its source plan, so
an upgraded replica fails at startup. An overlay written against a schema's
`type` list compiles against its OpenAPI 3.0 form from the next refresh or
edit.

Rolling back to that earlier release serves the stored catalogs as they are,
and its next refresh adds the credential parameters back. Before rolling
back, remove any enum or label source added since the upgrade whose source
tool had a required credential parameter: the earlier release requires it
again, cannot rebuild that source plan and fails at startup.

## Importing Google Discovery Documents

Managed OpenAPI Connections also accept Google Discovery documents (the REST
descriptions Google publishes at URLs such as
`https://gmail.googleapis.com/$discovery/rest?version=v1`) in preview,
registration and refresh. A document is read as a Discovery document when it
has neither an `openapi` nor a `swagger` field and has a `discoveryVersion`
or a `kind` starting with `discovery#`. Its `discoveryVersion` must then be
`v1`, its `kind`, when present, `discovery#restDescription`, and its
`protocol`, when present, `rest`; anything else is refused. The legacy
tools-file import remains OpenAPI 3.x only.

As for Swagger 2.0, GreenGateway converts the document to the OpenAPI 3.0
document it describes and generates tools from that; the stored
specification, its digest and the 2 MiB limit apply to the document you
submitted, and refresh and overlay edits convert it again.

| Discovery | Converted to |
| --- | --- |
| every method in `methods`, `resources.*.methods` and nested `resources` | one operation at `/` plus the method `path`, with the method `id` (for example `gmail.users.messages.list`) as its `operationId`, so the generated tool has that name |
| `path` and `query` parameters | parameters with a `schema`; `minimum`, `maximum` and `default`, which Discovery writes as strings, become numbers and booleans; `type: any` becomes a schema without a type; a `repeated` query parameter becomes an array with `style: form` and `explode: true` |
| `schemas` | `components.schemas`; every `$ref` (a schema name in Discovery) is rewritten to `#/components/schemas/{name}`, and a property's `required: true` moves into its parent's `required` list |
| `request` | a required `application/json` request body |
| `response` | the `200` response's `application/json` content (a method without one gets a `200` without content) |
| method `scopes` | requirements on one `oauth2` scheme named `Oauth2`, one alternative per scope, because any one listed scope grants the method; the scheme's descriptions come from `auth.oauth2.scopes` |
| `rootUrl`, `servicePath` | `servers`, which generated tools do not use |

Discovery documents name scopes but no OAuth 2.0 endpoints. The converted
scheme is an `authorizationCode` flow with Google's published authorization
and token endpoints, so that it is a complete OpenAPI 3.0 scheme; nothing on
this path contacts them. It binds as any user-consent flow of an OpenAPI 3.x
document does: never to a client-credentials or other shared credential
(reason `oauth2_without_client_credentials`), and to a per-caller
`delegated_issuer_token` Connection when the Connection requests one of the
method's scopes; see
[Security binding and read-only selection](#security-binding-and-read-only-selection).
A method without `scopes` declares no security and binds to a Connection
without authentication.

The document-level `parameters` of a Discovery document are Google's system
parameters (`key`, `access_token`, `oauth_token`, `alt`, `fields`,
`prettyPrint`, `quotaUser`, `uploadType`, `$.xgafv` and others). They are
never tool arguments, so no caller can supply a key or token through a tool
and no tool changes the response format; each is named in a
`global_parameter_not_mapped` warning. Documentation-only fields
(`enumDescriptions`, `annotations`, icons, links and similar) are not carried
over.

The preview's `conversion` object has `source_format` `google_discovery_v1`
and the same warning shape as for Swagger 2.0. Discovery documents add these
codes:

- `base_path_not_in_paths`: the document has a `servicePath` (for example
  `drive/v3/`). Generated paths do not include it; put it in the
  Connection's `base_path` (`/drive/v3`). Gmail's `servicePath` is empty and
  its method paths start with `gmail/v1/`.
- `global_parameter_not_mapped`, described above.
- `unsupported_schema_keyword`: a schema keyword with no OpenAPI 3.0 form,
  such as `variant`, was dropped, so the gateway does not check it. Reported
  once per keyword.
- `media_upload_not_mapped`: the method also accepts a media upload at a
  separate `/upload/` path. The tool sends only the JSON request.
- `unsupported_document_field`: an unknown top-level field was ignored.

These codes leave the method out, so no tool is generated for it, and set
`operation_omitted`: `unsupported_path_expansion` (a `{+name}` or other URI
template expansion, common in Google Cloud APIs, which OpenAPI 3.0 cannot
express), `repeated_path_parameter`, `recursive_request_schema` (the request
schema refers to itself, as Gmail's `Message` does through `MessagePart`, so
`users.messages.send`, `insert`, `import` and the draft methods are left out;
the generator cannot expand such a schema), `duplicate_operation` (an
earlier method has the same HTTP method and path), `unsupported_http_method`,
`invalid_method_definition` (no usable `path` or `httpMethod`, `scopes` that
are not a list, or a path starting with `/` while the document has a
`servicePath`), `unsupported_operation_field` (a method field that is not
part of the Discovery format), `invalid_parameter` (including a path
parameter the path does not use), `unsupported_parameter_location` and
`unsupported_parameter_field`. A method that uses only these constructs in
its response is kept: responses are not expanded at generation.

The whole document is refused when its version, kind or protocol is not the
one above, a structural field has the wrong type, a `$ref` names no schema of
the document (a remote reference included), a `minimum` or `maximum` is not
a number, the document has more than 4,096 methods, or resources or schemas
nest deeper than 256 levels.

To keep a Connection to read operations, request read-only scopes on a
delegated Connection and select only the tools whose `upstream.method` is
`GET` in the preview: for Gmail, for example, `gmail.users.messages.list`,
`gmail.users.messages.get`, `gmail.users.threads.list` and
`gmail.users.threads.get`; see
[Selecting read operations](#selecting-read-operations). A tool with a
request body, such as `gmail.users.threads.modify`, sends its whole argument
object as the body, path and query arguments included, as every generated
tool does until an [overlay](#openapi-overlays) names it; naming it in an
overlay switches it to `body_args_json`, which sends only the body fields.

Upgrade, rollback and cluster mode work as for Swagger 2.0, with their own
gated operation: releases before this one cannot generate tools from a
Discovery document, and a release with Swagger 2.0 import but without
Discovery import cannot either. In cluster mode, storing a catalog converted
from a Discovery document (registering one, refreshing to one, or putting an
overlay over one) is `connections.openapi_discovery_catalog`, admitted only
while every live replica, draining ones included, advertises
`openapi_discovery_catalogs`; otherwise it is refused with `409` and reason
`capability_not_advertised` (or `503` without a roster), nothing is stored,
and the refusal is audited as `cluster.operation_refused`. Before rolling
back, re-register those Connections with an OpenAPI 3.x document, or delete
their overlays first.

Discovery `repeated` query inputs such as Gmail's `labelIds` and
`metadataHeaders` accept arrays of scalar values. Each item becomes one
separately URL-encoded occurrence of the parameter, in input order. An empty
optional array emits zero occurrences. Required arrays need at least one item.
Each repeated parameter accepts up to 128 items and a query name of up to 256 bytes.

Before publishing tools with these mappings in cluster mode, upgrade every
live replica. The `connections.openapi_repeated_query` gate checks for
`openapi_repeated_query` on registration, refresh and overlay edits that
publish a repeated parameter. The standalone-to-cluster import checks the
roster before copying catalog entries that use this mapping. Before rolling
back to a build that predates
this capability, re-register just the tools with scalar query mappings or
delete the affected catalogs. An older replica refuses to load a persisted
tool with the new mapping field.

## Security binding and read-only selection

A preview binds every generated operation, whatever format it was imported
from, to the Connection's one credential. Each operation lists its security
alternatives in document order (an alternative is the set of schemes one
entry of its `security` list requires together); the first alternative the
credential satisfies is selected and returned in `security_confirmations`,
and registration must confirm exactly that selection. An operation that no
alternative binds is listed in `incompatibilities` with reason
`no_compatible_security_alternative` and cannot be registered.

| Connection `authentication` | Binds these schemes |
| --- | --- |
| any | an operation that declares no security, or an empty alternative (`{}`) |
| `header_api_key` | `apiKey` `in: header` with the Connection's header name (compared without case) |
| `static_bearer` | `http` `bearer` |
| `oauth2_client_credentials` | `oauth2` with a `clientCredentials` flow whose `tokenUrl` is the Connection's `token_url` and whose required scopes are all in the Connection's `scopes` |
| `delegated_issuer_token` | `oauth2` with an `authorizationCode`, `implicit` or `password` flow, and `openIdConnect`, when every required scope is in the Connection's `requested_scopes` |

An alternative that requires two schemes at once never binds: a Connection
sends one credential.

### User-consent schemes and per-caller Connections

The user-consent OAuth 2.0 flows (`authorizationCode`, `implicit` and
`password`, which Swagger 2.0 calls `accessCode`, `implicit` and `password`,
and the flow a Google Discovery document's scopes convert to) and
`openIdConnect` describe a token issued for a user. A credential shared by
every caller can never be that token, so they bind only to a Connection whose
credential is obtained for each caller. In this release that is
`delegated_issuer_token`: the gateway sends each caller's own token, obtained
from the Connection's issuer as described under
[Delegated issuer tokens](delegated-tokens.md), and nobody else's. A
`google_domain_wide_delegation` Connection is per caller too, but no managed
OpenAPI tool sends its credential, so no catalog is registered on one; see
[Google domain-wide delegation](google-delegation.md).

- The document's `authorizationUrl`, `tokenUrl`, `refreshUrl` and
  `openIdConnectUrl` are never contacted and never compared with the
  Connection: the token comes from the Connection's `token_exchange_url`.
- The gateway does not read the token the issuer returns, so the scopes the
  Connection requests in every exchange are the only evidence of what the
  token allows. An alternative binds only when every scope it requires is in
  `requested_scopes`, compared exactly. Configure the issuer to issue no more
  than the requested scopes; the issuer, and then the upstream, decide what
  the token can really do.
- An `openIdConnect` requirement without scopes binds to any delegated
  Connection. The scheme must name a non-empty `openIdConnectUrl`.
- A user-consent flow must be well formed: every one of them the scheme
  declares must be an object with a `scopes` map, and every scope an
  operation requires must be declared by one of them. Otherwise the scheme
  is reported as `invalid_security_scheme` for every credential.
- A scheme that declares a `clientCredentials` flow and a user-consent flow
  binds to either kind of Connection. A scheme with only a
  `clientCredentials` flow describes a token for the client itself and never
  binds to a delegated Connection (`requires_oauth2_client_credentials`).

On a delegated Connection a catalog is registered from an uploaded
specification: fetching one from the upstream has no caller to exchange for
and is refused with `caller_assertion_not_enforced`, as is a refresh that
fetches from a discovery `path`; a refresh of a catalog without one reads the
stored specification. Its tools refuse a call that names nobody or a service
token with `delegated_token_no_principal`, composite tools in the catalog are
refused when they run, and an overlay's enum and label sources are refused;
see [Which calls are served](delegated-tokens.md#which-calls-are-served).

### Why an operation does not bind

Every `no_compatible_security_alternative` entry of the preview carries a
`security_alternatives` list: for each alternative, in document order, the
`scheme_names` it requires (sorted, as a confirmation names them), a
`reason` code, a fixed `message` that never contains document or Connection
content, and, for `missing_scopes`, the `missing_scopes` the Connection does
not request. At most 16 alternatives are explained;
`unexplained_security_alternatives` counts the rest.

```json
{
  "tool_name": "gmail.users.messages.trash",
  "reason": "no_compatible_security_alternative",
  "security_alternatives": [
    {
      "scheme_names": ["Oauth2"],
      "reason": "missing_scopes",
      "message": "the Connection does not request every scope the operation requires",
      "missing_scopes": ["https://mail.google.com/"]
    },
    {
      "scheme_names": ["Oauth2"],
      "reason": "missing_scopes",
      "message": "the Connection does not request every scope the operation requires",
      "missing_scopes": ["https://www.googleapis.com/auth/gmail.modify"]
    }
  ]
}
```

| Reason | Meaning |
| --- | --- |
| `multiple_schemes` | The alternative requires several schemes at once. |
| `missing_security_scheme` | The document does not define the scheme. |
| `invalid_security_scheme` | The scheme or the requirement naming it is malformed, or requires a scope its flows do not declare. |
| `api_key_query`, `api_key_cookie` | An API key in the query string or a cookie; only header API keys are supported. |
| `api_key_unsupported_location` | The API key's `in` is not one OpenAPI defines. |
| `http_basic`, `http_unsupported_scheme` | HTTP authentication other than `bearer`. |
| `oauth2_without_supported_flow` | An `oauth2` scheme that declares none of the flows OpenAPI defines. |
| `mutual_tls`, `unsupported_security_scheme_type` | Mutual TLS as a scheme, or a type OpenAPI does not define. |
| `requires_header_api_key` | A header API key, and the Connection is not `header_api_key`. |
| `api_key_header_mismatch` | A header API key in another header than the Connection's. |
| `requires_static_bearer` | HTTP bearer, and the Connection is not `static_bearer`. |
| `requires_oauth2_client_credentials` | Only a `clientCredentials` flow, and the Connection is not `oauth2_client_credentials`. |
| `token_url_mismatch` | The `clientCredentials` `tokenUrl` is not the Connection's `token_url`. |
| `missing_scopes` | The Connection does not request every required scope; `missing_scopes` names them. |
| `oauth2_without_client_credentials` | A user-consent `oauth2` scheme, and the Connection's credential is shared by every caller. |
| `open_id_connect` | An `openIdConnect` scheme, and the Connection's credential is shared by every caller. |

### Parameters a tool cannot send

A generated tool has arguments for path and query parameters, and for the
request body. A parameter that the document puts in a header or a cookie gets
no argument, whatever format was imported. If the API requires it, it is
likely to refuse every call of that tool.

Before you register anything, both import screens show a warning that names
these parameters. In the API it is the preview's `unmapped_parameters`, with
up to 256 entries:

| Field | Meaning |
| --- | --- |
| `tool_name`, `method`, `path_template` | The tool, and the operation it was made from |
| `name`, `location` | The parameter, and where the document puts it: `header` or `cookie` |
| `required` | Whether the document says that the API needs it |

A Connection's preview leaves the member out when there is nothing to report.

If a required one is listed:

- **A header with the same value for every call**, such as an API version or a
  tenant key: store the value as a secret, and have the Connection send it as an
  [additional header](operator-guide.md#additional-secret-headers-and-identity-aware-proxies).
- **A header that is the API's credential:** set it as the Connection's
  [credential](one-credential-per-api.md). It can stay on the list, because the
  preview does not know what the Connection sends.
- **A cookie, or a header that differs per call:** don't register the tool. The
  gateway has no way to send it.

### Selecting read operations

To give agents read access only, narrow the Connection first and the catalog
second:

1. Request read-only scopes on a delegated Connection, and have the issuer
   grant no more. Operations that require another scope are then listed with
   `missing_scopes` and cannot be registered. For Gmail, a delegated
   Connection with `requested_scopes`
   `["https://www.googleapis.com/auth/gmail.readonly"]` binds
   `gmail.users.getProfile`, `gmail.users.messages.list`,
   `gmail.users.messages.get`, `gmail.users.threads.list` and
   `gmail.users.threads.get`, and lists `modify`, `trash`, `untrash` and
   `delete` with the `https://mail.google.com/` or `gmail.modify` scope they
   lack. For a Slack-style Swagger 2.0 document whose `accessCode` flow
   declares `channels:history` and `chat:write`, requesting only
   `channels:history` binds the history read and not the message post.
2. Select only the tools whose `upstream.method` is `GET` or `HEAD` in
   `selected_tool_names`. Registration publishes nothing else, whatever
   binds. A document's scopes are its author's claim, so this step matters
   even when the scopes look read-only.
3. Keep tool policy and `rules[]` for what the scopes cannot express: they
   apply per principal before any exchange.

Upgrade and rollback: earlier releases bind none of these schemes, refuse to
register a catalog on a delegated Connection, and withdraw such a catalog from
the tool list while keeping it in storage, so no stored catalog starts serving
on upgrade and an earlier replica does not fail on one. In a rolling upgrade
only upgraded replicas list and serve a delegated Connection's catalog
tools; a call that reaches an earlier replica fails as for a tool that does
not exist there. Register and edit such catalogs through upgraded replicas.
After a rollback the catalog stays stored, unserved, until the upgrade is
repeated.

### Verify the full Slack and Gmail documents

The following acceptance tests upload the unmodified provider documents to a
temporary gateway through its admin preview and registration endpoints. Each
test checks the SHA-256 of its input and the names in the published catalog.
The inputs are the following immutable public snapshots.

| Document | SHA-256 | Read operations selected |
| --- | --- | --- |
| [Slack Web API Swagger 2.0](https://raw.githubusercontent.com/slackapi/slack-api-specs/dfea73e06d146c368d7f94b52ac90796dc4e27e1/web-api/slack_web_openapi_v2.json) | `742a5c977180a829df8767cf57bc417d99b3713583aee83741efb9c08ca731e7` | `users_info`, `users_list` |
| [Gmail v1 Discovery](https://raw.githubusercontent.com/googleapis/discovery-artifact-manager/b54f57986191f04556a56ce2d90e8b1fe5dd8a0f/discoveries/gmail.v1.json) | `f651441dcc942f428d92768e8b20c94a28ff82bf485b79872d9eef267a894225` | `gmail.users.messages.get`, `gmail.users.messages.list`, `gmail.users.threads.get`, `gmail.users.threads.list` |

The Gmail test also registers all six `gmail.users.threads.*` methods on a
separate, temporary Connection with the synthetic `https://mail.google.com/`
scope. It includes `delete`, `modify`, `trash` and `untrash` in that catalog.
The test makes no Gmail requests.

With the repository build tools on your path, this command fetches the two
snapshots, verifies them and runs both acceptance tests on Windows, macOS or
Linux:

```sh
python scripts/provider_document_acceptance.py --fetch
```

The command caches verified files in `target/provider-documents/`. Repeat it
without `--fetch` to use the cached snapshots without contacting the providers. To supply your own local copies,
set `GATEWAY_TEST_SLACK_SWAGGER_FILE` and `GATEWAY_TEST_GMAIL_DISCOVERY_FILE` to their file
paths before running it. Explicit paths always take precedence. Use
`--verify-only` to check the files without compiling or running the gateway.
The default CI suite leaves these tests ignored.

The full Slack snapshot is 1,237,332 bytes before JSON envelope escaping. A
gateway receiving that upload needs a request body limit above the default
1 MiB. The acceptance gateway uses `MAX_BODY_SIZE=2097152`. The separate
2 MiB document limit also applies.

## OpenAPI Overlays

An OpenAPI overlay is one versioned document stored beside a managed
Connection's generated catalog. It can narrow and clarify generated tools, but
cannot add an upstream method, path, credential, or non-catalog write. The
compiled definitions are stored in the catalog, so restart and replica replay
use the same reviewed result. Editing an overlay does not change the Connection
ETag; the overlay has its own quoted strong ETag
`"overlay:{connection_id}:c{connection_revision}:r{catalog_revision}:o{overlay_revision}"`.
Overlay revision `0` means no overlay is stored. The catalog component is
monotonic across overlay mutations, while the Connection component also moves
when a kind replacement removes and later recreates the OpenAPI catalog. Thus a
pre-delete or pre-replacement ETag cannot become valid again. A full Connection
DELETE followed by a new POST creates a replacement Connection resource and is
governed by the Connection resource's own precondition contract.

This release accepts tool rename, tool titles, tool and parameter descriptions, explicit MCP tool annotations, parameter titles, visibility, document- and source-label disambiguation, body serialization, and declarative request/response transforms, plus bounded composite tools with compensation, dynamic enum bindings, and compile-time label sources.

Use `title` for the MCP tool's top-level display title and `annotations` for explicit MCP client hints: `title`, `readOnlyHint`, `destructiveHint`, `idempotentHint`, and `openWorldHint`. GreenGateway passes annotations published by an upstream MCP server through unchanged and exposes overlay-declared annotations on generated and composite tools. It never infers `readOnlyHint` from an HTTP method: a generated GET without an explicit overlay annotation remains unannotated. A composite cannot declare `readOnlyHint: true` when any step or compensation is non-GET. These values are advisory client metadata only; RBAC, direct rules, enabled state, and Connection policy remain authoritative.

Overlay keys always use the generated name shown by OpenAPI preview, even when
the tool is renamed for agents. Operation IDs are case-sensitive. In
particular, Twenty generates `UpdateOneCompany`, not `updateOneCompany`; using
the latter returns an unknown-generated-tool problem with the correct name.
Only generated tools named under `tools.*` are overlaid. Every other tool keeps
its original definition and `whole_args_json` body byte-for-byte.

Use this workflow:

1. Preview the OpenAPI document with the candidate `overlay` field. Review the
   compiled tool names, descriptions, schemas, body modes, warnings, label
   reports, and resolved enum values. Preview resolves sources but does not
   persist the overlay or install a refresh schedule.
2. `GET /v1/admin/connections/{id}/overlay` and retain its overlay ETag. A
   Connection with no overlay reports revision `0` and an `o0` ETag.
3. `PUT /v1/admin/connections/{id}/overlay` with that exact ETag in `If-Match`.
   Missing and stale preconditions return `428` and `412`. Validation or
   compilation failure returns `422` with every bounded `problems` entry and
   writes neither the overlay nor a partial catalog.
4. Review the returned overlay and catalog revisions, per-tool label reports,
   warnings, and source status. Registration and later Refresh operations use
   the stored overlay and rederive renamed tools from their generated names.
5. To remove the overlay, send `DELETE` with its exact ETag. The gateway
   republishes the bare generated catalog and deletes the overlay atomically.

The gateway persists a bounded canonical snapshot of initial and label-source
reports with the overlay. Overlay GET preserves those compile-time label facts
and projects each enum entry from the exact in-memory state this replica serves,
so `sources` agrees with tools/list, tools/call, and inventory after a timer
refresh. The read performs no source fetch and no durable write. Dynamic value
rows are bound to the Connection and credential revisions, the overlay revision,
and a digest of the complete source declaration. Reusing a source ID, changing
tenants, or changing a credential therefore cannot resurrect values from the
source's previous meaning.

Reading requires `admin:connections:read`; PUT and DELETE require
`admin:connections:write`. A source declaration that supplies a raw
`request.path` always also requires `admin:connections:secrets:write`, because
the Connection may gain HTTP, additional-header, or mTLS authority before a
later resolve and the GET is not constrained by the OpenAPI document. A source that names
`request.tool` is constrained to a generated GET operation instead. Refresh
continues to require `admin:connections:refresh`; its stored source plan was
already authorized when the overlay was written.

### Dynamic enum and label sources

`enum_sources` select string or boolean values from a bounded GET response.
`tools.<generated>.parameters.<name>.enum_source` binds that set to a generated
property, while `composites.<name>.parameters.<name>.enum_source` binds it to a
composite input property. The resolved set replaces any static OpenAPI `enum`;
it is never combined with or backfilled from the document. Values are compared
by exact JSON equality, with no trimming, case folding, numeric conversion, or
other coercion. Duplicate values are removed in upstream order. Numeric dynamic
values are rejected.

Source resolution is synchronous for preview, overlay PUT, registration, and
Connection Refresh. By default, a source that has never resolved makes the
write fail with `422`. `allow_unresolved_enum_sources=true` permits only enum
sources to begin missing; label sources are compile input and must resolve.
While an enum is missing, `tools/list` advertises the property without an enum
and marks its description unavailable, and every call using the tool fails
closed with `enum_source_unavailable` before egress.

After publication, a timer refreshes expired enum sources. `tools/list`,
`tools/call`, inventory reads, and overlay GET perform no upstream fetch and do
not enqueue refresh work. Fresh and permitted last-known-good stale values are
injected into an owned validation/list clone; the stored `ToolDefinition` and
its digest never change. Each fetch is GET-only, remains below the Connection's
base path, is path-normalized, refuses redirects, checks a contextless HTTP
deny and a referenced tool's enabled flag before credentials are read, and uses
the Connection's ordinary egress, TLS, credential, and response bounds.

The refresh tick is 15 seconds, so replicas adopt a newer durable value revision
within one tick. `ttl_secs` has a 60-second floor, `max_stale_secs` bounds how
long a failed refresh may keep serving the last good set, and an expired set
becomes missing rather than accepting unchecked input. Enum validation errors
name the JSON pointer and return the exact `allowed` values in MCP and
playground error details.

`label_sources` are resolved only during compile flows. Their bounded printable
labels are compiled into property descriptions through fixed templates and are
therefore covered by the stored definition digest. Treat label text as
untrusted upstream data, not as instructions.

`body_args_json` is the default body mode for a tool named in the overlay. It
omits path placeholders and query arguments from the JSON body after using them
to render the request. Set `whole_args_json` explicitly only when the upstream
expects the legacy flattened object. Tools not named in the overlay always keep
the legacy mode.

Request shapes replace one object-valued JSON body property with one or more
agent-facing properties. They cannot reshape path or query arguments, and this
schema revision does not flatten or reshape array request bodies. Put reusable
shapes under `shapes.*` and reference them with `$use`; a reference prefixes
its agent properties with the configured `prefix`, or with the wire property
name by default. Inline shapes keep their declared agent property names. A
shape's explicit `required` list makes exactly those agent properties required,
even for an optional wire property. When it is omitted, all agent properties
inherit a required wire property's requirement and none are required for an
optional wire property.

For example, this reusable shape exposes a plain decimal and currency code
while retaining the upstream's integer-micros object. The same shape can be
used on write parameters and as a decode-only field on reads:

```json
{
  "schema_version": "0.1.0",
  "shapes": {
    "money": {
      "agent": {
        "amount": { "type": "number" },
        "currency": { "type": "string" }
      },
      "required": ["amount", "currency"],
      "wire": {
        "/amountMicros": {
          "from": "amount",
          "codec": {
            "kind": "decimal_scale",
            "scale": 6,
            "wire_encoding": "integer_string"
          }
        },
        "/currencyCode": { "from": "currency" }
      }
    }
  },
  "tools": {
    "UpdateOneCompany": {
      "parameters": {
        "annualRecurringRevenue": {
          "shape": { "$use": "money", "prefix": "annual_revenue" }
        }
      },
      "response": { "root": "/data/updateCompany" }
    },
    "findManyCompanies": {
      "response": {
        "root": "/data/companies/*",
        "fields": {
          "annualRecurringRevenue": {
            "$use": "money",
            "prefix": "annual_revenue"
          }
        }
      }
    }
  }
}
```

The compiler validates every named tool, including generated tools that are
not currently selected. It rejects colliding agent property names, invalid
agent JSON Schema fragments, `format` annotations, missing or overlapping wire
pointers, ambiguous inverse mappings, and codec chains whose output type does
not match the OpenAPI wire schema. The transformed agent schema is what
`tools/list` advertises and what `tools/call` validates. Request wire pointers
may traverse declared object properties only. A pointer that would construct a
nested array is rejected in schema revision 0.1.0 because RFC 6901 text alone
cannot distinguish an array index from an object key such as `"0"`.

Responses are decoded inside the executor before either MCP or the admin
playground projects the result. `response.root` overrides
`defaults.response_root`; `response.fields` supplies decode-only shapes for
read operations. When a JSON 2xx response schema is declared, overlay PUT
rejects a root or field the schema proves impossible. A free-form or absent
response schema is accepted with an explicit unverified warning. A field-level
decode failure keeps that field's wire representation and returns a bounded
warning instead of hiding a successful upstream write. At most 32 warnings are
returned. When the warning set is truncated, the final entry is
`{"path":"/","reason":"warnings_truncated"}`.

Document-label disambiguation compares properties within one tool. It uses the
first non-empty document `title` or first line of `description`, and qualifies
only duplicate labels through the fixed template. A parameter description set
explicitly by the overlay always wins. Static enum options may be shown in the
qualified description, capped at 16 values. Unique and unlabelled properties
are unchanged. Twenty normally exposes neither usable titles nor descriptions,
so a document-only overlay can legitimately report **0 labels matched the
configured document label sources**; this wording also covers documents whose
available labels are excluded by `label_from`. Add explicit parameter
descriptions until configured label sources are available.

### Composite tools

A composite is one agent-facing tool whose sequential steps name generated
tools from the same managed OpenAPI catalog. It cannot introduce a method or
path. Each real forward or compensation request still uses the Connection's
credential and additional headers, passes the Connection egress policy, and is
checked against HTTP deny rules on its rendered path. On a Connection with a
`caller_assertion`, each also carries a signed assertion of its own; see
[Composite tool leaves](caller-assertions.md#composite-tool-leaves).

Composite input properties can use
`composites.<name>.parameters.<property>.enum_source` to share the same dynamic
enum sources and exact-value validation as generated-tool properties.

Use `visibility: composite_only` for sharp step or rollback tools that agents
must not discover or call directly. They remain visible in the admin inventory
and usable by the admin playground. The composite itself needs its own tool
policy entry. Under default-deny it is invisible until that entry exists; under
default-allow it uses the runtime default timeout. Overlay PUT and preview
report `policy_entry_present` and `steps_max` for every composite. Size the
policy timeout with this lower bound:

`timeout_ms >= steps_max * connection request timeout + compensation_timeout_ms`

The executor reserves `compensation_timeout_ms` inside that one admitted policy
timeout. Fan-out is sequential and bounded by `maxItems` plus
`limits.max_iterations`. Successful steps are compensated in reverse completion
order after a definite failure. Ambiguous writes, including the default
500/502/503/504 outcomes, are never compensated automatically and are reported
as possible orphans. Failed or budget-exhausted compensation is returned as an
error with confirmed or possible orphans rather than being hidden. Cancellation,
lease loss, or timeout sends no new request after the invocation future is
dropped; the audit tree records any pending compensation.

### JSON pointer bases

The meaning of `/` is determined by the field containing the pointer.

| Field | `/` is the root of |
| --- | --- |
| `shape.wire."<pointer>"` | The wire value of the one parameter being shaped (`/amountMicros` inside `annualRecurringRevenue`). |
| `shape.response.<agent>.from` | The wire value of that parameter inside each selected response-root object. |
| `response.root`, `defaults.response_root` | The parsed JSON body of the upstream response. |
| `enum_sources.*.select.items`, `label_sources.*.select.items` | The parsed JSON body of the source GET. |
| `select.value`, `select.label`, `select.key` | One selected item. |
| `$input.pointer` | The value of the named composite input. |
| `$step.pointer` | The whole parsed JSON body of the named earlier step. Twenty pointers therefore begin with `/data/`, such as `/data/createNote/id`. |
| `$item.pointer` | The current `for_each` element. |
| `$self` | The whole parsed JSON body of the step being compensated. |

### Codec behavior

Codec chains encode left to right and decode right to left; they reject inexact
values rather than rounding, trimming, or normalizing them.

| Codec | Encode (agent to wire) | Decode (wire to agent) | Type | Invertible |
| --- | --- | --- | --- | --- |
| `decimal_scale` | Shift the JSON number's exact decimal text by `scale`; reject excess fraction digits, a non-integer result, or an oversized result. | Accept only a canonical integer or integer string matching `^-?(0\|[1-9][0-9]*)$`; reject forms such as `"007"`, `"+5"`, `"-0"`, and `"5.0"`. | `number`/`integer` to integer or string | Yes |
| `json_string` | Serialize the JSON value to one compact JSON string. | Parse the wire string as JSON; on failure retain the wire value and report a warning. | Any to `string` | Yes |
| `markdown_blocks` | Convert the supported Markdown subset to a BlockNote block array. | No inverse conversion; a response binding is required. | `string` to `array` | No |

Twenty's `bodyV2.blocknote` property is a JSON **string**, not an array. A
rich-text shape must therefore chain `markdown_blocks` and then `json_string`.
For exact currency values, `decimal_scale` operates on the JSON number token
and never through floating-point multiplication.

## HTTP Tool Error Bodies

An HTTP-rendered tool's non-2xx response becomes an MCP error result with
`{status, body}`. For JSON objects, the body retains only these top-level keys:
`type`, `title`, `code`, `error`, `error_code`, `message`, `messages`,
`statusCode`, `detail`, `details`, and `errors`. `messages` must be an array;
only string entries among its first eight items survive. `statusCode` must be
a JSON number and is upstream-provided metadata; the outer `status` records
the actual HTTP response status. Other top-level keys are removed.

For example, a NestJS-style 400 response can preserve
`{"statusCode":400,"error":"BadRequestException","messages":["filter must use a supported comparison operator"]}`.
Free-form diagnostics naming Authorization, Bearer, or Basic authentication
are withheld as `[redacted]`, including opaque credentials without a recognizable
prefix. This conservative context check runs before truncation. Other strings
are capped at 512 characters before token redaction, with
`...[truncated]` appended when shortened. Existing URL, internal-hostname, and
credential-token redaction applies to every retained string, including
`messages` entries. Other retained values keep the existing limits of eight
array items, 16 fields per nested object, and four nesting levels; sensitive
nested keys have their values redacted. The configured
[`EGRESS_MAX_RESPONSE_BYTES`](../configuration.md#egress_max_response_bytes)
limit still bounds the upstream response body before sanitization.
