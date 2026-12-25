import {
  useEffect,
  useId,
  useLayoutEffect,
  useRef,
  useState,
  type ReactNode,
} from 'react';

import type { PolicyDiagnostic } from '../../lib/policyDrafts';
import { ConditionTreeEditor } from './ConditionTreeEditor';
import { MAX_CONDITION_VALUES } from './conditionTree';
import {
  AUTH_METHOD_OPTIONS,
  arrayMember,
  countBySeverity,
  diagnosticsWithin,
  grantedPermissions,
  knownPermissions,
  isJsonObject,
  isPolicyV1,
  memberShapeIsEditable,
  moveItem,
  nextElementId,
  nextMemberName,
  objectMember,
  pointerTo,
  removeAt,
  renameMember,
  replaceAt,
  roleNames,
  severityBadge,
  severityLabel,
  stringList,
  withMember,
  type JsonObject,
} from './model';

// Registers the element that shows the value at a JSON Pointer, so a
// diagnostic can move focus to it.
export type FieldRegistrar = (
  pointer: string,
) => (element: HTMLElement | null) => void;

type SectionProps = {
  document: JsonObject;
  diagnostics: readonly PolicyDiagnostic[];
  disabled: boolean;
  register: FieldRegistrar;
  onChange: (next: JsonObject) => void;
};

const HTTP_METHOD_SUGGESTIONS = [
  'GET',
  'HEAD',
  'POST',
  'PUT',
  'PATCH',
  'DELETE',
  'OPTIONS',
];

const RULE_ACTIONS: ReadonlyArray<{
  value: string;
  label: string;
  description: string;
}> = [
  { value: 'allow', label: 'Allow', description: 'Forward matching requests.' },
  { value: 'deny', label: 'Deny', description: 'Reject matching requests.' },
  {
    value: 'shadow',
    label: 'Shadow',
    description: 'Only record what a deny would do. The request is decided by the rest of the policy.',
  },
];

export function OverviewSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
  conversion,
}: SectionProps & {
  conversion: ReactNode;
}) {
  const schemaVersion =
    typeof document.schema_version === 'string'
      ? document.schema_version
      : 'missing';
  const policyId = typeof document.id === 'string' ? document.id : '';

  return (
    <div className="studio-section-body">
      <div className="studio-schema-row">
        <span className="field-label">Schema version</span>
        <code
          className="studio-schema-version"
          ref={register(pointerTo('schema_version'))}
          tabIndex={-1}
        >
          {schemaVersion}
        </code>
        <span className={`badge ${isPolicyV1(document) ? 'success' : 'warning'}`}>
          {isPolicyV1(document) ? 'Policy v1' : 'Not policy v1'}
        </span>
      </div>
      <FieldProblems
        id="studio-schema-version-problems"
        diagnostics={diagnosticsWithin(diagnostics, pointerTo('schema_version'))}
      />
      {conversion}

      <TextField
        label="Policy id"
        pointer={pointerTo('id')}
        value={policyId}
        placeholder="production"
        hint="Optional. Names this document in history and evidence."
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(value) =>
          onChange(withMember(document, 'id', value === '' ? undefined : value))
        }
      />

      <ChoiceField
        legend="Default action"
        pointer={pointerTo('default_action')}
        value={
          typeof document.default_action === 'string'
            ? document.default_action
            : 'deny'
        }
        options={[
          {
            value: 'deny',
            label: 'Deny',
            description: 'Refuse a request no route or rule decides.',
          },
          {
            value: 'allow',
            label: 'Allow',
            description: 'Forward a request no route or rule decides.',
          },
        ]}
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(value) => onChange(withMember(document, 'default_action', value))}
      />

      <ChoiceField
        legend="Enforcement mode"
        pointer={pointerTo('enforcement_mode')}
        value={
          typeof document.enforcement_mode === 'string'
            ? document.enforcement_mode
            : 'enforce'
        }
        options={[
          {
            value: 'enforce',
            label: 'Enforce',
            description: 'A deny decision blocks the request.',
          },
          {
            value: 'shadow',
            label: 'Shadow',
            description:
              'A deny decision is recorded as would-deny and the request is forwarded.',
          },
        ]}
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(value) =>
          onChange(withMember(document, 'enforcement_mode', value))
        }
      />
    </div>
  );
}

export function RolesSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
}: SectionProps) {
  const addRef = useRef<HTMLButtonElement>(null);
  const orderRef = useRef<string[] | null>(null);
  if (!memberShapeIsEditable(document, 'roles', 'object')) {
    return <ShapeNotice member="roles" />;
  }
  const roles = objectMember(document, 'roles');
  // The gateway keeps roles unordered, so the order it answers in can change
  // between visits. Cards start in name order and then stay where they are:
  // a rename is applied on every keystroke, and re-sorting then would move
  // another role's card under the cursor, so the next key renames that one.
  const names = stableOrder(orderRef, Object.keys(roles));
  const readPermissions = knownPermissions(document).filter(
    (permission) => permission.endsWith(':read') || permission === 'admin:audit:stream',
  );

  function updateRoles(next: JsonObject) {
    onChange(withMember(document, 'roles', next));
  }

  function updateRole(name: string, entry: JsonObject) {
    updateRoles({ ...roles, [name]: entry });
  }

  function addRole() {
    const name = nextMemberName(roles, 'role');
    updateRoles({ ...roles, [name]: { permissions: [] } });
  }

  function removeRole(name: string) {
    const next = { ...roles };
    delete next[name];
    updateRoles(next);
    addRef.current?.focus();
  }

  return (
    <div className="studio-section-body">
      <p className="rule-hint">
        A role grants permissions to principals whose verified roles name it.
        Renaming a role does not update the routes, rules or tools that name
        it.
      </p>
      {names.length === 0 ? (
        <div className="empty-state">This policy defines no roles.</div>
      ) : null}
      {names.map((name, index) => {
        const entry = isJsonObject(roles[name]) ? roles[name] : {};
        const pointer = pointerTo('roles', name);
        const label = `role ${name}`;
        return (
          <ElementCard
            key={index}
            title={`Role ${name}`}
            pointer={pointer}
            diagnostics={diagnostics}
            register={register}
            covered={[
              pointerTo('roles', name, 'permissions'),
              pointerTo('roles', name, 'issuers'),
              pointerTo('roles', name, 'auth_methods'),
              pointerTo('roles', name, 'description'),
            ]}
            tools={
              <button
                type="button"
                className="rule-danger-button"
                aria-label={`Remove ${label}`}
                disabled={disabled}
                onClick={() => removeRole(name)}
              >
                Remove
              </button>
            }
          >
            <MemberNameField
              label="Role name"
              name={name}
              existing={names}
              disabled={disabled}
              onRename={(next) => {
                const renamed = renameMember(roles, name, next);
                if (renamed !== null) updateRoles(renamed);
              }}
            />
            <TokenListField
              label="Permissions"
              pointer={pointerTo('roles', name, 'permissions')}
              values={stringList(entry.permissions)}
              placeholder="admin:policy:read"
              emptyText="No permissions"
              suggestions={knownPermissions(document)}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) => updateRole(name, { ...entry, permissions: values })}
            />
            {readPermissions.length > 0 ? (
              <div className="form-actions">
                <button
                  type="button"
                  className="secondary-button"
                  aria-label={`Add every read-only permission to ${label}`}
                  title="Adds each permission that only reads: the role can then open every admin page and change nothing."
                  disabled={
                    disabled ||
                    readPermissions.every((permission) =>
                      stringList(entry.permissions).includes(permission),
                    )
                  }
                  onClick={() =>
                    updateRole(name, {
                      ...entry,
                      permissions: [
                        ...new Set([...stringList(entry.permissions), ...readPermissions]),
                      ],
                    })
                  }
                >
                  Add every read-only permission
                </button>
              </div>
            ) : null}
            <TokenListField
              label="Issuers"
              pointer={pointerTo('roles', name, 'issuers')}
              values={stringList(entry.issuers)}
              placeholder="https://idp.example/"
              emptyText="Any issuer"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) =>
                updateRole(name, optionalList(entry, 'issuers', values))
              }
            />
            <AuthMethodsField
              legend="Auth methods"
              pointer={pointerTo('roles', name, 'auth_methods')}
              values={stringList(entry.auth_methods)}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) =>
                updateRole(name, optionalList(entry, 'auth_methods', values))
              }
            />
            <TextField
              label="Description"
              pointer={pointerTo('roles', name, 'description')}
              value={typeof entry.description === 'string' ? entry.description : ''}
              placeholder="Support staff, read-only"
              hint="Optional. Explains the role to maintainers; it grants nothing."
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(value) =>
                updateRole(
                  name,
                  withMember(entry, 'description', value === '' ? undefined : value),
                )
              }
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button
          ref={addRef}
          type="button"
          className="secondary-button"
          disabled={disabled}
          onClick={addRole}
        >
          Add role
        </button>
      </div>
    </div>
  );
}

const MAPPING_LISTS = [
  { member: 'grant_roles', label: 'Granted roles', placeholder: 'support', emptyText: 'At least one defined role is required' },
  { member: 'subjects', label: 'Subjects', placeholder: 'caller-id', emptyText: 'Any subject from this issuer' },
  { member: 'organizations', label: 'Organizations', placeholder: 'engineering', emptyText: 'Any verified organization or none' },
  { member: 'claimed_roles', label: 'Claimed roles', placeholder: 'operator', emptyText: 'Any claimed roles' },
  { member: 'scopes', label: 'Scopes', placeholder: 'reports:read', emptyText: 'Any verified scopes' },
] as const;

export function IdentityMappingsSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
}: SectionProps) {
  const member = 'identity_mappings';
  const list = useOrderedList(document, member, onChange);
  if (!isPolicyV1(document)) {
    return <p className="rule-hint">Identity mappings require policy v1. Review the conversion in Overview.</p>;
  }
  if (document[member] === undefined) {
    return (
      <div className="studio-section-body">
        <p>This policy uses claimed roles. Enabling mappings in the draft starts with no role grants.</p>
        <div className="form-actions">
          <button type="button" className="secondary-button" disabled={disabled}
            onClick={() => onChange({ ...document, [member]: [] })}>
            Use identity mappings
          </button>
        </div>
      </div>
    );
  }
  const mappings = document[member];
  if (!Array.isArray(mappings) || !mappings.every(isJsonObject)) {
    return <ShapeNotice member={member} />;
  }
  const fields = { disabled, diagnostics, register };
  return (
    <div className="studio-section-body" ref={list.containerRef}>
      <p>
        This policy grants the union of roles from every matching mapping. The issuer and each
        configured constraint must match. Within a list, any one value matches. Service tokens
        have no issuer and receive no mapped roles.
      </p>
      {mappings.length === 0 && (
        <div className="empty-state">
          No mapping grants any role. Switching to claimed roles lets the gateway use roles from
          the principal again.
          <div className="form-actions">
            <button type="button" className="secondary-button" disabled={disabled}
              onClick={() => onChange(withMember(document, member, undefined))}>
              Use claimed roles
            </button>
          </div>
        </div>
      )}
      {mappings.map((mapping, index) => {
        const id = typeof mapping.id === 'string' ? mapping.id : '';
        const pointer = pointerTo(member, index);
        const fieldPointer = (field: string) => pointerTo(member, index, field);
        const lists = ['auth_methods', ...MAPPING_LISTS.map(field => field.member)];
        // A wrong-shaped value needs Source. Editing a projection of a malformed list
        // could silently discard a matcher and broaden a grant.
        const malformed = lists.some(field => mapping[field] !== undefined &&
          !(Array.isArray(mapping[field]) && mapping[field].every(value => typeof value === 'string')));
        if (malformed) return <ShapeNotice key={index} member={pointer} />;
        return (
          <ElementCard key={index} title={id || `Mapping ${index + 1}`} pointer={pointer}
            diagnostics={diagnostics} register={register} covered={['id', 'issuer', ...lists].map(fieldPointer)
              .concat(metadataPointers(document, mapping, pointer))}
            tools={
              <button type="button" className="rule-danger-button" disabled={disabled}
                aria-label={`Remove mapping ${id || index + 1}`} onClick={() => list.remove(index)}>
                Remove
              </button>
            }>
            <TextField {...fields} label="Stable id" pointer={fieldPointer('id')} value={id}
              onChange={value => list.replace(index, { ...mapping, id: value })} />
            <TextField {...fields} label="Issuer" pointer={fieldPointer('issuer')}
              value={typeof mapping.issuer === 'string' ? mapping.issuer : ''} placeholder="https://idp.example/"
              onChange={value => list.replace(index, { ...mapping, issuer: value })} />
            <AuthMethodsField {...fields} legend="Auth methods" pointer={fieldPointer('auth_methods')}
              values={stringList(mapping.auth_methods)}
              onChange={values => list.replace(index, optionalList(mapping, 'auth_methods', values))} />
            {MAPPING_LISTS.map(field => (
              <TokenListField {...fields} key={JSON.stringify([id, mapping.issuer, field.member])} label={field.label}
                pointer={fieldPointer(field.member)} values={stringList(mapping[field.member])}
                placeholder={field.placeholder} emptyText={field.emptyText} preserveWhitespace
                suggestions={field.member === 'grant_roles' ? roleNames(document) : undefined}
                onChange={values => list.replace(index, field.member === 'grant_roles'
                  ? { ...mapping, grant_roles: values }
                  : optionalList(mapping, field.member, values))} />
            ))}
            <MetadataFields
              key={`metadata-${pointer}`}
              document={document}
              element={mapping}
              pointer={pointer}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => list.replace(index, next)}
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button ref={list.addRef} type="button" className="secondary-button"
          disabled={disabled || mappings.length >= 256}
          onClick={() => list.append({ id: nextElementId(document, 'mapping'), issuer: '', grant_roles: [] })}>
          Add mapping
        </button>
      </div>
    </div>
  );
}

export function RoutesSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
}: SectionProps) {
  const list = useOrderedList(document, 'routes', onChange);
  if (!memberShapeIsEditable(document, 'routes', 'array')) {
    return <ShapeNotice member="routes" />;
  }
  const routes = arrayMember(document, 'routes');
  const permissions = grantedPermissions(document);

  return (
    <div className="studio-section-body" ref={list.containerRef}>
      <p className="rule-hint">
        Routes are evaluated top to bottom; the first route whose method, host
        and path prefix match decides which permission a request needs.
      </p>
      {routes.length === 0 ? (
        <div className="empty-state">This policy defines no routes.</div>
      ) : null}
      {routes.map((value, index) => {
        const route = isJsonObject(value) ? value : {};
        const routeId = typeof route.id === 'string' ? route.id : '';
        const pointer = pointerTo('routes', index);
        const label = `route ${routeId || index + 1}`;
        const update = (next: JsonObject) => list.replace(index, next);
        return (
          <ElementCard
            key={index}
            title={`#${index + 1} ${routeId || 'Route without id'}`}
            pointer={pointer}
            diagnostics={diagnostics}
            register={register}
            covered={['id', 'path_prefix', 'permission', 'methods', 'hosts', 'enforcement_mode']
              .map((member) => pointerTo('routes', index, member))
              .concat(metadataPointers(document, route, pointer))}
            tools={
              <OrderTools
                label={label}
                index={index}
                count={routes.length}
                focusPrefix={pointer}
                disabled={disabled}
                onMove={list.move}
                onRemove={list.remove}
              />
            }
          >
            <TextField
              label="Id"
              pointer={pointerTo('routes', index, 'id')}
              value={routeId}
              placeholder="billing-read"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              hint={
                isPolicyV1(document)
                  ? undefined
                  : 'Only a policy v1 document gives routes an id. Leave this empty, or convert the document under Overview.'
              }
              onChange={(next) => update(withOptionalId(document, route, next))}
            />
            <TextField
              label="Path prefix"
              pointer={pointerTo('routes', index, 'path_prefix')}
              value={typeof route.path_prefix === 'string' ? route.path_prefix : ''}
              placeholder="/billing/"
              hint="Matched with starts-with against the request path."
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...route, path_prefix: next })}
            />
            <TextField
              label="Required permission"
              pointer={pointerTo('routes', index, 'permission')}
              value={typeof route.permission === 'string' ? route.permission : ''}
              placeholder="billing:read"
              suggestions={permissions}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...route, permission: next })}
            />
            {unheldPermission(document, route.permission) === 'nobody' ? (
              <p className="alert warning" role="status">
                No role holds <code>{String(route.permission)}</code>, so every request to this
                route is refused. Check the spelling, or add the permission to a role under
                Roles.
              </p>
            ) : unheldPermission(document, route.permission) === 'wildcard-only' ? (
              <p className="alert warning" role="status">
                No role names <code>{String(route.permission)}</code>. Only a role that holds
                every permission (<code>*</code>) can use this route. Check the spelling, or add
                the permission to a role under Roles.
              </p>
            ) : null}
            <TokenListField
              label="Methods"
              pointer={pointerTo('routes', index, 'methods')}
              values={stringList(route.methods)}
              placeholder="GET"
              emptyText="Any method"
              suggestions={HTTP_METHOD_SUGGESTIONS}
              normalize={(method) => method.toUpperCase()}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) => update({ ...route, methods: values })}
            />
            <TokenListField
              label="Hosts"
              pointer={pointerTo('routes', index, 'hosts')}
              values={stringList(route.hosts)}
              placeholder="api.example.com"
              emptyText="Routes without a host qualifier"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) => update(optionalList(route, 'hosts', values))}
            />
            <SelectField
              label="Enforcement mode"
              pointer={pointerTo('routes', index, 'enforcement_mode')}
              value={
                typeof route.enforcement_mode === 'string'
                  ? route.enforcement_mode
                  : ''
              }
              options={[
                { value: '', label: 'Policy default' },
                { value: 'enforce', label: 'Enforce' },
                { value: 'shadow', label: 'Shadow' },
              ]}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) =>
                update(
                  withMember(route, 'enforcement_mode', next === '' ? undefined : next),
                )
              }
            />
            <MetadataFields
              key={`metadata-${pointer}`}
              document={document}
              element={route}
              pointer={pointer}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={update}
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button
          ref={list.addRef}
          type="button"
          className="secondary-button"
          disabled={disabled}
          onClick={() =>
            list.append({
              // A 0.x document refuses an id on a route.
              ...(isPolicyV1(document) ? { id: nextElementId(document, 'route') } : {}),
              methods: [],
              path_prefix: '/',
              permission: '',
            })
          }
        >
          Add route
        </button>
      </div>
    </div>
  );
}

export function RulesSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
  conditionSourceReady = true,
}: SectionProps & { conditionSourceReady?: boolean }) {
  const list = useOrderedList(document, 'rules', onChange);
  if (!memberShapeIsEditable(document, 'rules', 'array')) {
    return <ShapeNotice member="rules" />;
  }
  const rules = arrayMember(document, 'rules');
  const roles = roleNames(document);

  return (
    <div className="studio-section-body" ref={list.containerRef}>
      <p className="rule-hint">
        HTTP path rules and MCP tool-name rules are each evaluated top to
        bottom; the first match of its kind wins. A disabled rule is skipped as
        if it were absent.
      </p>
      {rules.length === 0 ? (
        <div className="empty-state">This policy defines no direct rules.</div>
      ) : null}
      {rules.map((value, index) => {
        const rule = isJsonObject(value) ? value : {};
        const ruleId = typeof rule.id === 'string' ? rule.id : '';
        const pointer = pointerTo('rules', index);
        const label = `rule ${ruleId || index + 1}`;
        const isTool = typeof rule.tool_name === 'string';
        const hasDispatch = rule.dispatch !== undefined;
        const principal = isJsonObject(rule.principal) ? rule.principal : {};
        const update = (next: JsonObject) => list.replace(index, next);
        return (
          <ElementCard
            key={index}
            title={`#${index + 1} ${ruleId || 'Rule without id'}`}
            subtitle={
              <span className={`badge ${rule.enabled === false ? 'neutral' : 'success'}`}>
                {rule.enabled === false ? 'Disabled' : 'Enabled'}
              </span>
            }
            pointer={pointer}
            diagnostics={diagnostics}
            register={register}
            covered={[
              'id',
              'enabled',
              'methods',
              'path',
              'tool_name',
              'principal',
              ...(isPolicyV1(document) ? ['conditions'] : []),
              'action',
            ]
              .map((member) => pointerTo('rules', index, member))
              .concat(metadataPointers(document, rule, pointer))}
            tools={
              <OrderTools
                label={label}
                index={index}
                count={rules.length}
                focusPrefix={pointer}
                disabled={disabled}
                onMove={list.move}
                onRemove={list.remove}
              />
            }
          >
            <TextField
              label="Id"
              pointer={pointerTo('rules', index, 'id')}
              value={ruleId}
              placeholder="allow-billing-read"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...rule, id: next })}
            />
            <CheckboxField
              label="Enabled"
              pointer={pointerTo('rules', index, 'enabled')}
              checked={rule.enabled !== false}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(checked) =>
                update(withMember(rule, 'enabled', checked ? undefined : false))
              }
            />
            <ChoiceField
              legend="Rule target"
              pointer={pointerTo('rules', index, isTool ? 'tool_name' : 'path')}
              value={isTool ? 'tool' : 'path'}
              options={[
                {
                  value: 'path',
                  label: 'HTTP path',
                  description: 'Inbound requests and rendered tool HTTP operations.',
                },
                {
                  value: 'tool',
                  label: 'MCP tool',
                  description: hasDispatch
                    ? 'Unavailable while the rule is bound to a dispatch context.'
                    : 'MCP tool calls with this exact name.',
                  disabled: hasDispatch,
                },
              ]}
              disabled={disabled}
              diagnostics={[]}
              register={() => () => undefined}
              onChange={(target) => {
                if (target === 'tool') {
                  const next = withMember(withMember(rule, 'path', undefined), 'methods', []);
                  update({ ...next, tool_name: '' });
                } else {
                  update({ ...withMember(rule, 'tool_name', undefined), path: '/' });
                }
              }}
            />
            {isTool ? (
              <TextField
                label="Tool name"
                pointer={pointerTo('rules', index, 'tool_name')}
                value={String(rule.tool_name)}
                placeholder="reports.export"
                hint="Matches one exact MCP tool name."
                disabled={disabled}
                diagnostics={diagnostics}
                register={register}
                onChange={(next) => update({ ...rule, tool_name: next })}
              />
            ) : (
              <>
                <TokenListField
                  label="Methods"
                  pointer={pointerTo('rules', index, 'methods')}
                  values={stringList(rule.methods)}
                  placeholder="GET"
                  emptyText="Any method"
                  suggestions={HTTP_METHOD_SUGGESTIONS}
                  normalize={(method) => method.toUpperCase()}
                  disabled={disabled}
                  diagnostics={diagnostics}
                  register={register}
                  onChange={(values) => update({ ...rule, methods: values })}
                />
                <TextField
                  label="Path pattern"
                  pointer={pointerTo('rules', index, 'path')}
                  value={typeof rule.path === 'string' ? rule.path : ''}
                  placeholder="/api/users/{id}"
                  hint="Segment-based and anchored: * is one segment, ** zero or more, {name} one named segment."
                  disabled={disabled}
                  diagnostics={diagnostics}
                  register={register}
                  onChange={(next) => update({ ...rule, path: next })}
                />
              </>
            )}
            {hasDispatch ? (
              <DispatchSummary
                dispatch={rule.dispatch}
                pointer={pointerTo('rules', index, 'dispatch')}
                diagnostics={diagnostics}
                register={register}
              />
            ) : null}
            <PrincipalFields
              pointer={pointerTo('rules', index, 'principal')}
              principal={principal}
              roleSuggestions={roles}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...rule, principal: next })}
            />
            {isPolicyV1(document) ? (
              <ConditionTreeEditor
                key={ruleId || pointer}
                value={rule.conditions}
                sourceReady={conditionSourceReady}
                pointer={pointerTo('rules', index, 'conditions')}
                disabled={disabled}
                register={register}
                onChange={(next) => update(withMember(rule, 'conditions', next))}
                renderLeaf={(value, pointer, topLevel, onChange) => (
                  <RuleConditionFields
                    value={value} pointer={pointer} topLevel={topLevel}
                    disabled={disabled} diagnostics={diagnostics} register={register} onChange={onChange}
                  />
                )}
                renderProblems={(location, children) => (
                  <FieldProblems
                    id={`condition-problems-${location}`}
                    diagnostics={diagnosticsWithin(diagnostics, location).filter((item) =>
                      !children.some((child) => item.pointer === child || item.pointer.startsWith(`${child}/`)))}
                  />
                )}
              />
            ) : null}
            <ChoiceField
              legend="Action"
              pointer={pointerTo('rules', index, 'action')}
              value={typeof rule.action === 'string' ? rule.action : ''}
              options={RULE_ACTIONS}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...rule, action: next })}
            />
            <MetadataFields
              key={`metadata-${pointer}`}
              document={document}
              element={rule}
              pointer={pointer}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={update}
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button
          ref={list.addRef}
          type="button"
          className="secondary-button"
          disabled={disabled}
          onClick={() =>
            list.append({
              id: nextElementId(document, 'rule'),
              methods: [],
              path: '/',
              principal: {},
              action: 'deny',
            })
          }
        >
          Add rule
        </button>
      </div>
    </div>
  );
}

function RuleConditionFields({
  value, pointer, topLevel, disabled, diagnostics, register, onChange,
}: {
  value: unknown;
  pointer: string;
  topLevel: boolean;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (next: JsonObject | undefined) => void;
}) {
  const id = useId();
  const root = isJsonObject(value) && Object.keys(value).length === 1 ? value : {};
  const network = isJsonObject(root.source_network) ? root.source_network : null;
  const timeWindow = isJsonObject(root.time_window) ? root.time_window : null;
  const sourceNetworks =
    network !== null && Array.isArray(network.cidrs) &&
    network.cidrs.every((cidr): cidr is string => typeof cidr === 'string')
      ? network.cidrs
      : null;
  const editableWindow = timeWindow !== null && [timeWindow.from, timeWindow.until]
    .every((bound) => bound == null || typeof bound === 'string');
  const networkPointer = `${pointer}/source_network/cidrs`;
  const covered = sourceNetworks !== null ? [networkPointer]
    : editableWindow ? [`${pointer}/time_window/from`, `${pointer}/time_window/until`] : [];
  const problems = diagnosticsWithin(diagnostics, pointer).filter((diagnostic) =>
    !covered.some((field) => diagnostic.pointer === field || diagnostic.pointer.startsWith(`${field}/`)),
  );
  function replaceCondition(button: HTMLButtonElement, next: JsonObject | undefined) {
    // The activating button disappears. Keep focus at this rule's condition.
    button.closest('fieldset')?.focus();
    onChange(next);
  }
  return (
    <fieldset className="rule-fieldset" ref={register(pointer)} tabIndex={-1}>
      <legend>{topLevel ? 'Additional policy condition' : 'Matcher'}</legend>
      {value == null ? (
        <>
          <p className="rule-hint">This rule has no additional condition.</p>
          <div className="form-actions">
            <button type="button" className="secondary-button" disabled={disabled}
              onClick={(event) => replaceCondition(event.currentTarget, { source_network: { cidrs: [] } })}>
              Add source network condition
            </button>
            <button type="button" className="secondary-button" disabled={disabled}
              onClick={(event) => replaceCondition(event.currentTarget, { time_window: {} })}>
              Add time window condition
            </button>
          </div>
        </>
      ) : sourceNetworks !== null ? (
        <TokenListField
          label="Source networks"
          maxValues={MAX_CONDITION_VALUES}
          pointer={networkPointer}
          values={sourceNetworks}
          placeholder="192.0.2.0/24"
          emptyText="At least one CIDR is required"
          disabled={disabled}
          diagnostics={diagnostics}
          register={register}
          onChange={(cidrs) => onChange({ source_network: { ...network, cidrs } })}
        />
      ) : editableWindow ? (
        <>
          <p className="rule-hint">Set at least one UTC bound in RFC 3339 format.</p>
          {(['from', 'until'] as const).map((bound) => (
            <TextField
              key={bound}
              label={bound === 'from' ? 'From (inclusive)' : 'Until (exclusive)'}
              pointer={`${pointer}/time_window/${bound}`}
              value={typeof timeWindow[bound] === 'string' ? timeWindow[bound] : ''}
              placeholder="2026-01-01T00:00:00Z"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(text) => onChange({ time_window: withMember(timeWindow, bound, text || undefined) })}
            />
          ))}
        </>
      ) : (
        <details className="rule-expression-box">
          <summary>View condition source</summary>
          <pre>{JSON.stringify(value, null, 2)}</pre>
          <p className="rule-hint">Edit this condition in the Source tab at <code>{pointer}</code>.</p>
        </details>
      )}
      {topLevel && value != null ? (
        <button type="button" className="rule-danger-button" disabled={disabled}
          onClick={(event) => replaceCondition(event.currentTarget, undefined)}>Remove policy condition</button>
      ) : null}
      <FieldProblems id={id} diagnostics={problems} />
    </fieldset>
  );
}

export function ToolsSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
}: SectionProps) {
  const addRef = useRef<HTMLButtonElement>(null);
  if (!memberShapeIsEditable(document, 'tools', 'object')) {
    return <ShapeNotice member="tools" />;
  }
  const tools = objectMember(document, 'tools');
  const names = Object.keys(tools);
  const roles = roleNames(document);

  function updateTools(next: JsonObject) {
    onChange(
      withMember(document, 'tools', Object.keys(next).length === 0 ? undefined : next),
    );
  }

  function updateTool(name: string, entry: JsonObject) {
    updateTools({ ...tools, [name]: entry });
  }

  function removeTool(name: string) {
    const next = { ...tools };
    delete next[name];
    updateTools(next);
    addRef.current?.focus();
  }

  return (
    <div className="studio-section-body">
      <p className="rule-hint">
        Per-tool admission for MCP tool calls: whether a tool is enabled, who
        may call it, and how long and how often it may run. Direct tool-name
        rules still apply on top of it.
      </p>
      {names.length === 0 ? (
        <div className="empty-state">This policy sets no per-tool policy.</div>
      ) : null}
      {names.map((name, index) => {
        const entry = isJsonObject(tools[name]) ? tools[name] : {};
        const pointer = pointerTo('tools', name);
        return (
          <ElementCard
            key={index}
            title={`Tool ${name}`}
            subtitle={
              <span className={`badge ${entry.enabled === false ? 'neutral' : 'success'}`}>
                {entry.enabled === false ? 'Disabled' : 'Enabled'}
              </span>
            }
            pointer={pointer}
            diagnostics={diagnostics}
            register={register}
            covered={[
              'enabled',
              'allowed_roles',
              'issuers',
              'auth_methods',
              'timeout_ms',
              'max_concurrent',
            ].map((member) => pointerTo('tools', name, member))}
            tools={
              <button
                type="button"
                className="rule-danger-button"
                aria-label={`Remove tool ${name}`}
                disabled={disabled}
                onClick={() => removeTool(name)}
              >
                Remove
              </button>
            }
          >
            <MemberNameField
              label="Tool name"
              name={name}
              existing={names}
              disabled={disabled}
              onRename={(next) => {
                const renamed = renameMember(tools, name, next);
                if (renamed !== null) updateTools(renamed);
              }}
            />
            <CheckboxField
              label="Enabled"
              pointer={pointerTo('tools', name, 'enabled')}
              checked={entry.enabled !== false}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(checked) => updateTool(name, { ...entry, enabled: checked })}
            />
            <TokenListField
              label="Allowed roles"
              pointer={pointerTo('tools', name, 'allowed_roles')}
              values={stringList(entry.allowed_roles)}
              placeholder="support"
              emptyText="No role constraint beyond enabled"
              suggestions={roles}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) => updateTool(name, { ...entry, allowed_roles: values })}
            />
            <TokenListField
              label="Issuers"
              pointer={pointerTo('tools', name, 'issuers')}
              values={stringList(entry.issuers)}
              placeholder="https://idp.example/"
              emptyText="Any issuer"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) =>
                updateTool(name, optionalList(entry, 'issuers', values))
              }
            />
            <AuthMethodsField
              legend="Auth methods"
              pointer={pointerTo('tools', name, 'auth_methods')}
              values={stringList(entry.auth_methods)}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) =>
                updateTool(name, optionalList(entry, 'auth_methods', values))
              }
            />
            <NumberField
              label="Timeout (ms)"
              pointer={pointerTo('tools', name, 'timeout_ms')}
              value={entry.timeout_ms}
              placeholder="30000"
              hint="Leave empty for the gateway default."
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => updateTool(name, withMember(entry, 'timeout_ms', next))}
            />
            <NumberField
              label="Maximum concurrent calls"
              pointer={pointerTo('tools', name, 'max_concurrent')}
              value={entry.max_concurrent}
              placeholder="16"
              hint="Leave empty for the gateway default."
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) =>
                updateTool(name, withMember(entry, 'max_concurrent', next))
              }
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button
          ref={addRef}
          type="button"
          className="secondary-button"
          disabled={disabled}
          onClick={() =>
            updateTools({
              ...tools,
              [nextMemberName(tools, 'tool')]: { enabled: true, allowed_roles: [] },
            })
          }
        >
          Add tool policy
        </button>
      </div>
    </div>
  );
}

export function RateLimitsSection({
  document,
  diagnostics,
  disabled,
  register,
  onChange,
}: SectionProps) {
  const list = useOrderedList(document, 'rate_limits', onChange, true);
  if (!memberShapeIsEditable(document, 'rate_limits', 'array')) {
    return <ShapeNotice member="rate_limits" />;
  }
  const overrides = arrayMember(document, 'rate_limits');
  const roles = roleNames(document);

  return (
    <div className="studio-section-body" ref={list.containerRef}>
      <p className="rule-hint">
        Overrides are evaluated top to bottom and the first match applies, to
        authenticated requests only. They are layered on the global
        RATE_LIMIT_READ_* and RATE_LIMIT_WRITE_* lanes, which still apply to
        every request.
      </p>
      {overrides.length === 0 ? (
        <div className="empty-state">This policy sets no rate-limit overrides.</div>
      ) : null}
      {overrides.map((value, index) => {
        const override = isJsonObject(value) ? value : {};
        const overrideId = typeof override.id === 'string' ? override.id : '';
        const pointer = pointerTo('rate_limits', index);
        const label = `rate limit ${overrideId || index + 1}`;
        const principal = isJsonObject(override.principal) ? override.principal : {};
        const update = (next: JsonObject) => list.replace(index, next);
        return (
          <ElementCard
            key={index}
            title={`#${index + 1} ${overrideId || 'Override without id'}`}
            pointer={pointer}
            diagnostics={diagnostics}
            register={register}
            covered={[
              'id',
              'path',
              'methods',
              'principal',
              'requests_per_second',
              'burst',
            ]
              .map((member) => pointerTo('rate_limits', index, member))
              .concat(metadataPointers(document, override, pointer))}
            tools={
              <OrderTools
                label={label}
                index={index}
                count={overrides.length}
                focusPrefix={pointer}
                disabled={disabled}
                onMove={list.move}
                onRemove={list.remove}
              />
            }
          >
            <TextField
              label="Id"
              pointer={pointerTo('rate_limits', index, 'id')}
              value={overrideId}
              placeholder="partner-burst"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update(withOptionalId(document, override, next))}
            />
            <TextField
              label="Path pattern"
              pointer={pointerTo('rate_limits', index, 'path')}
              value={typeof override.path === 'string' ? override.path : ''}
              placeholder="/api/**"
              hint="Optional. Leave empty to match any path."
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) =>
                update(withMember(override, 'path', next === '' ? undefined : next))
              }
            />
            <TokenListField
              label="Methods"
              pointer={pointerTo('rate_limits', index, 'methods')}
              values={stringList(override.methods)}
              placeholder="POST"
              emptyText="Any method"
              suggestions={HTTP_METHOD_SUGGESTIONS}
              normalize={(method) => method.toUpperCase()}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(values) => update({ ...override, methods: values })}
            />
            <PrincipalFields
              pointer={pointerTo('rate_limits', index, 'principal')}
              principal={principal}
              roleSuggestions={roles}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update({ ...override, principal: next })}
            />
            <NumberField
              label="Requests per second"
              pointer={pointerTo('rate_limits', index, 'requests_per_second')}
              value={override.requests_per_second}
              placeholder="10"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) =>
                update(withMember(override, 'requests_per_second', next))
              }
            />
            <NumberField
              label="Burst"
              pointer={pointerTo('rate_limits', index, 'burst')}
              value={override.burst}
              placeholder="20"
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={(next) => update(withMember(override, 'burst', next))}
            />
            <MetadataFields
              key={`metadata-${pointer}`}
              document={document}
              element={override}
              pointer={pointer}
              disabled={disabled}
              diagnostics={diagnostics}
              register={register}
              onChange={update}
            />
          </ElementCard>
        );
      })}
      <div className="form-actions">
        <button
          ref={list.addRef}
          type="button"
          className="secondary-button"
          disabled={disabled}
          onClick={() =>
            list.append({
              // A 0.x document refuses an id on a rate-limit override.
              ...(isPolicyV1(document) ? { id: nextElementId(document, 'rate') } : {}),
              methods: [],
              principal: {},
              requests_per_second: 10,
              burst: 20,
            })
          }
        >
          Add rate-limit override
        </button>
      </div>
    </div>
  );
}

// Egress is shown, never edited: the policy API refuses an egress change
// (it needs a POLICY_FILE edit and a restart), so an editor here could only
// produce drafts that cannot be saved.
export function EgressSection({
  document,
  diagnostics,
  register,
  changed,
}: {
  document: JsonObject;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  changed: boolean;
}) {
  const egress = objectMember(document, 'egress');
  const lists: ReadonlyArray<{ member: string; label: string; empty: string }> = [
    { member: 'hosts', label: 'Host patterns', empty: 'No policy host patterns' },
    { member: 'cidrs', label: 'CIDR ranges', empty: 'No policy CIDR ranges' },
    { member: 'ports', label: 'Ports', empty: 'Any port' },
  ];

  return (
    <div className="studio-section-body">
      <div className="error-panel alert info" role="note">
        <h3>Read-only here</h3>
        <p>
          Policy egress rules are layered on EGRESS_ALLOWED_HOSTS. The policy
          API cannot change them: edit POLICY_FILE and restart the gateway.
          A draft that changes egress is refused when it is saved or published.
        </p>
      </div>
      {changed ? (
        <div className="error-panel alert warning" role="alert">
          <h3>This draft changes egress</h3>
          <p>
            Its egress rules differ from the live policy, so the gateway will
            refuse to save or publish it. Restore the live egress rules in
            Source.
          </p>
        </div>
      ) : null}
      {!memberShapeIsEditable(document, 'egress', 'object') ? (
        <ShapeNotice member="egress" />
      ) : (
        <dl className="studio-readonly-list">
          {lists.map(({ member, label, empty }) => {
            const values = Array.isArray(egress[member])
              ? (egress[member] as unknown[]).map((entry) => String(entry))
              : [];
            return (
              <div
                key={member}
                ref={register(pointerTo('egress', member))}
                tabIndex={-1}
              >
                <dt>{label}</dt>
                <dd>
                  {values.length === 0 ? (
                    <span className="badge neutral">{empty}</span>
                  ) : (
                    values.map((entry, index) => (
                      <code className="rule-chip" key={index}>
                        {entry}
                      </code>
                    ))
                  )}
                </dd>
              </div>
            );
          })}
        </dl>
      )}
      <FieldProblems
        id="studio-egress-problems"
        diagnostics={diagnosticsWithin(diagnostics, pointerTo('egress'))}
      />
    </div>
  );
}

export function SourceSection({
  source,
  parseError,
  disabled,
  register,
  onChange,
}: {
  source: string;
  parseError: string | null;
  disabled: boolean;
  register: FieldRegistrar;
  onChange: (source: string) => void;
}) {
  const id = useId();
  return (
    <div className="studio-section-body">
      <label className="field-label" htmlFor={id}>
        Policy document (JSON)
      </label>
      <textarea
        id={id}
        ref={register('')}
        className={`studio-source ${parseError ? 'is-error' : ''}`}
        value={source}
        spellCheck={false}
        autoCapitalize="off"
        autoCorrect="off"
        readOnly={disabled}
        aria-invalid={parseError ? true : undefined}
        aria-describedby={`${id}-hint`}
        onChange={(event) => onChange(event.target.value)}
      />
      <p className={`rule-hint ${parseError ? 'is-error' : ''}`} id={`${id}-hint`}>
        {parseError ??
          'The gateway validates exactly this text, and saves it as the draft candidate.'}
      </p>
    </div>
  );
}

function PrincipalFields({
  pointer,
  principal,
  roleSuggestions,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  pointer: string;
  principal: JsonObject;
  roleSuggestions: string[];
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (next: JsonObject) => void;
}) {
  const legendId = useId();
  return (
    <fieldset
      className="rule-fieldset studio-principal"
      aria-labelledby={legendId}
      ref={register(pointer)}
      tabIndex={-1}
    >
      <legend id={legendId}>Principal constraints</legend>
      <p className="rule-hint">Leave a list empty to match any value.</p>
      <TokenListField
        label="Roles"
        pointer={`${pointer}/roles`}
        values={stringList(principal.roles)}
        placeholder="support"
        emptyText="Any role"
        suggestions={roleSuggestions}
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(values) => onChange({ ...principal, roles: values })}
      />
      <TokenListField
        label="Issuers"
        pointer={`${pointer}/issuers`}
        values={stringList(principal.issuers)}
        placeholder="https://idp.example/"
        emptyText="Any issuer"
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(values) => onChange({ ...principal, issuers: values })}
      />
      <AuthMethodsField
        legend="Auth methods"
        pointer={`${pointer}/auth_methods`}
        values={stringList(principal.auth_methods)}
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(values) => onChange({ ...principal, auth_methods: values })}
      />
      <TokenListField
        label="Principal ids"
        pointer={`${pointer}/principal_ids`}
        values={stringList(principal.principal_ids)}
        placeholder="user-123"
        emptyText="Any principal id"
        disabled={disabled}
        diagnostics={diagnostics}
        register={register}
        onChange={(values) => onChange({ ...principal, principal_ids: values })}
      />
    </fieldset>
  );
}

const METADATA_STATUSES = [
  { value: '', label: 'Not set' },
  { value: 'proposed', label: 'Proposed' },
  { value: 'active', label: 'Active' },
  { value: 'deprecated', label: 'Deprecated' },
] as const;
const METADATA_TEXT = ['name', 'description', 'owner', 'status'] as const;
const MAX_METADATA_TAGS = 16;

// Whether the fields can show the whole value. Anything else is left to
// Source, so an edit here never drops what it could not show.
function metadataIsEditable(value: unknown): boolean {
  if (value === undefined) return true;
  if (!isJsonObject(value)) return false;
  return (
    METADATA_TEXT.every(
      (member) => value[member] === undefined || typeof value[member] === 'string',
    ) &&
    (value.tags === undefined ||
      (Array.isArray(value.tags) && value.tags.every((tag) => typeof tag === 'string')))
  );
}

// The members of a policy v1 element's metadata that MetadataFields shows,
// for the card's `covered` list.
function metadataPointers(document: JsonObject, element: JsonObject, pointer: string): string[] {
  return isPolicyV1(document) && metadataIsEditable(element.metadata)
    ? [...METADATA_TEXT, 'tags'].map((member) => `${pointer}/metadata/${member}`)
    : [];
}

// What people call an element, what it is for, who owns it, and the
// operator's tags. The gateway never evaluates any of it.
function MetadataFields({
  document,
  element,
  pointer,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  document: JsonObject;
  element: JsonObject;
  pointer: string;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (next: JsonObject) => void;
}) {
  const [open, setOpen] = useState(false);
  if (!isPolicyV1(document)) return null;
  const location = `${pointer}/metadata`;
  if (!metadataIsEditable(element.metadata)) return <ShapeNotice member={location} />;
  const metadata = isJsonObject(element.metadata) ? element.metadata : {};
  const text = (member: string) => {
    const value = metadata[member];
    return typeof value === 'string' ? value : '';
  };
  const update = (member: string, value: string | string[]) => {
    const next = withMember(metadata, member, value.length === 0 ? undefined : value);
    onChange(withMember(element, 'metadata', Object.keys(next).length === 0 ? undefined : next));
  };
  const fields = { disabled, diagnostics, register };
  // A problem has to be reachable from the diagnostics list, which moves
  // focus to the field: a closed disclosure cannot take it.
  const hasProblems = diagnosticsWithin(diagnostics, location).length > 0;
  const summary = [text('name'), text('owner'), text('status')].filter(Boolean).join(' · ');
  return (
    <details
      className="studio-metadata"
      open={open || hasProblems}
      onToggle={(event) => setOpen(event.currentTarget.open)}
    >
      <summary>
        Name, owner and tags
        {summary ? <span className="rule-hint"> {summary}</span> : null}
      </summary>
      <div className="studio-element-fields">
        <p className="rule-hint">
          For the people who maintain this policy. None of it changes what the policy does.
        </p>
        <TextField
          {...fields}
          label="Name"
          pointer={`${location}/name`}
          value={text('name')}
          placeholder="Block bulk exports"
          onChange={(value) => update('name', value)}
        />
        <TextField
          {...fields}
          label="Description"
          pointer={`${location}/description`}
          value={text('description')}
          onChange={(value) => update('description', value)}
        />
        <TextField
          {...fields}
          label="Owner"
          pointer={`${location}/owner`}
          value={text('owner')}
          placeholder="platform-security"
          hint="A team or role. Everyone who can read the policy sees it."
          onChange={(value) => update('owner', value)}
        />
        <SelectField
          {...fields}
          label="Status"
          pointer={`${location}/status`}
          value={text('status')}
          options={METADATA_STATUSES}
          onChange={(value) => update('status', value)}
        />
        <TokenListField
          {...fields}
          label="Tags"
          pointer={`${location}/tags`}
          values={stringList(metadata.tags)}
          placeholder="soc2:cc6.1"
          emptyText="No tags"
          maxValues={MAX_METADATA_TAGS}
          onChange={(values) => update('tags', values)}
        />
      </div>
    </details>
  );
}

function DispatchSummary({
  dispatch,
  pointer,
  diagnostics,
  register,
}: {
  dispatch: unknown;
  pointer: string;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
}) {
  const value = isJsonObject(dispatch) ? dispatch : {};
  const summary =
    value.kind === 'route' && typeof value.route_id === 'string'
      ? `Only requests dispatched to upstream route ${value.route_id}.`
      : value.kind === 'legacy' && typeof value.upstream_origin === 'string'
        ? `Only requests dispatched to the fallback upstream ${value.upstream_origin}.`
        : value.kind === 'contextless'
          ? 'Only requests classified without proxy dispatch.'
          : 'A dispatch binding this editor cannot describe.';
  return (
    <div className="rule-field" ref={register(pointer)} tabIndex={-1}>
      <span className="field-label">Dispatch binding</span>
      <p className="body-copy">{summary}</p>
      <p className="rule-hint">Change or remove the dispatch binding in Source.</p>
      <FieldProblems
        id={`${pointer}-problems`}
        diagnostics={diagnosticsWithin(diagnostics, pointer)}
      />
    </div>
  );
}

function ElementCard({
  title,
  subtitle,
  pointer,
  diagnostics,
  register,
  covered,
  tools,
  children,
}: {
  title: string;
  subtitle?: ReactNode;
  pointer: string;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  covered: readonly string[];
  tools: ReactNode;
  children: ReactNode;
}) {
  const headingId = useId();
  const within = diagnosticsWithin(diagnostics, pointer);
  // What no field of the card shows: the element as a whole, or a member
  // only Source edits.
  const uncovered = within.filter(
    (diagnostic) =>
      !covered.some(
        (field) =>
          diagnostic.pointer === field ||
          diagnostic.pointer.startsWith(`${field}/`),
      ),
  );
  const counts = countBySeverity(within);

  return (
    <article
      className={`studio-element ${counts.errors > 0 ? 'has-error' : ''}`}
      aria-labelledby={headingId}
      ref={register(pointer)}
      tabIndex={-1}
    >
      <header className="studio-element-head">
        <h4 id={headingId}>{title}</h4>
        {subtitle}
        {counts.errors > 0 ? (
          <span className="badge danger">
            {counts.errors} {counts.errors === 1 ? 'error' : 'errors'}
          </span>
        ) : null}
        {counts.warnings > 0 ? (
          <span className="badge warning">
            {counts.warnings} {counts.warnings === 1 ? 'warning' : 'warnings'}
          </span>
        ) : null}
        {counts.risks > 0 ? (
          <span className="badge neutral">
            {counts.risks} {counts.risks === 1 ? 'risk' : 'risks'}
          </span>
        ) : null}
        <div className="studio-element-tools">{tools}</div>
      </header>
      <FieldProblems id={`${headingId}-problems`} diagnostics={uncovered} />
      <div className="studio-element-fields">{children}</div>
    </article>
  );
}

function OrderTools({
  label,
  index,
  count,
  focusPrefix,
  disabled,
  onMove,
  onRemove,
}: {
  label: string;
  index: number;
  count: number;
  focusPrefix: string;
  disabled: boolean;
  onMove: (from: number, to: number) => void;
  onRemove: (index: number) => void;
}) {
  return (
    <>
      <button
        type="button"
        className="secondary-button"
        aria-label={`Move ${label} up`}
        data-studio-focus={`${focusPrefix}:up`}
        disabled={disabled || index === 0}
        onClick={() => onMove(index, index - 1)}
      >
        Up
      </button>
      <button
        type="button"
        className="secondary-button"
        aria-label={`Move ${label} down`}
        data-studio-focus={`${focusPrefix}:down`}
        disabled={disabled || index === count - 1}
        onClick={() => onMove(index, index + 1)}
      >
        Down
      </button>
      <button
        type="button"
        className="rule-danger-button"
        aria-label={`Remove ${label}`}
        disabled={disabled}
        onClick={() => onRemove(index)}
      >
        Remove
      </button>
    </>
  );
}

// Editing an ordered member, keeping keyboard focus with the element that
// moved (the cards are keyed by position, since ids are editable).
function useOrderedList(
  document: JsonObject,
  member: string,
  onChange: (next: JsonObject) => void,
  omitWhenEmpty = false,
) {
  const containerRef = useRef<HTMLDivElement>(null);
  const addRef = useRef<HTMLButtonElement>(null);
  const [pendingFocus, setPendingFocus] = useState<string | null>(null);
  const items = arrayMember(document, member);

  useLayoutEffect(() => {
    if (pendingFocus === null) {
      return;
    }
    setPendingFocus(null);
    const target = containerRef.current?.querySelector<HTMLElement>(
      `[data-studio-focus="${pendingFocus}"]`,
    );
    if (target && !(target as HTMLButtonElement).disabled) {
      target.focus();
      return;
    }
    // At the end of the list the same direction is disabled; the other one
    // still belongs to the moved element.
    const [prefix, direction] = pendingFocus.split(':');
    const other = direction === 'up' ? 'down' : 'up';
    containerRef.current
      ?.querySelector<HTMLElement>(`[data-studio-focus="${prefix}:${other}"]`)
      ?.focus();
  }, [pendingFocus]);

  function write(next: unknown[]) {
    onChange(
      withMember(document, member, omitWhenEmpty && next.length === 0 ? undefined : next),
    );
  }

  return {
    containerRef,
    addRef,
    replace(index: number, item: JsonObject) {
      write(replaceAt(items, index, item));
    },
    append(item: JsonObject) {
      write([...items, item]);
    },
    move(from: number, to: number) {
      write(moveItem(items, from, to));
      setPendingFocus(`${pointerTo(member, to)}:${to < from ? 'up' : 'down'}`);
    },
    remove(index: number) {
      write(removeAt(items, index));
      addRef.current?.focus();
    },
  };
}

function TextField({
  label,
  pointer,
  value,
  placeholder,
  hint,
  suggestions,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  label: string;
  pointer: string;
  value: string;
  placeholder?: string;
  hint?: string;
  suggestions?: readonly string[];
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (value: string) => void;
}) {
  const id = useId();
  const problems = diagnosticsWithin(diagnostics, pointer);
  const hasError = problems.some((problem) => problem.severity === 'error');
  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        ref={register(pointer)}
        className={`rule-input ${hasError ? 'is-error' : ''}`}
        type="text"
        value={value}
        placeholder={placeholder}
        list={suggestions && suggestions.length > 0 ? `${id}-suggestions` : undefined}
        spellCheck={false}
        disabled={disabled}
        aria-invalid={hasError ? true : undefined}
        aria-describedby={describedBy(id, Boolean(hint), problems.length > 0)}
        onChange={(event) => onChange(event.target.value)}
      />
      {suggestions && suggestions.length > 0 ? (
        <datalist id={`${id}-suggestions`}>
          {suggestions.map((suggestion) => (
            <option key={suggestion} value={suggestion} />
          ))}
        </datalist>
      ) : null}
      {hint ? (
        <p className="rule-hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </div>
  );
}

// A numeric member edited as text, so a half-typed "1." survives. Text
// that is not a number is kept as a string: the gateway then reports the
// member's type instead of the editor guessing a value.
function NumberField({
  label,
  pointer,
  value,
  placeholder,
  hint,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  label: string;
  pointer: string;
  value: unknown;
  placeholder?: string;
  hint?: string;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (value: number | string | undefined) => void;
}) {
  const id = useId();
  const [text, setText] = useState(() => numberText(value));
  const problems = diagnosticsWithin(diagnostics, pointer);
  const hasError = problems.some((problem) => problem.severity === 'error');

  useEffect(() => {
    setText((current) => (numberValue(current) === value ? current : numberText(value)));
  }, [value]);

  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        ref={register(pointer)}
        className={`rule-input ${hasError ? 'is-error' : ''}`}
        type="text"
        inputMode="decimal"
        value={text}
        placeholder={placeholder}
        spellCheck={false}
        disabled={disabled}
        aria-invalid={hasError ? true : undefined}
        aria-describedby={describedBy(id, Boolean(hint), problems.length > 0)}
        onChange={(event) => {
          setText(event.target.value);
          onChange(numberValue(event.target.value));
        }}
      />
      {hint ? (
        <p className="rule-hint" id={`${id}-hint`}>
          {hint}
        </p>
      ) : null}
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </div>
  );
}

function numberText(value: unknown): string {
  if (typeof value === 'number') return String(value);
  if (typeof value === 'string') return value;
  return '';
}

function numberValue(text: string): number | string | undefined {
  const trimmed = text.trim();
  if (trimmed === '') {
    return undefined;
  }
  const parsed = Number(trimmed);
  return Number.isFinite(parsed) ? parsed : text;
}

function SelectField({
  label,
  pointer,
  value,
  options,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  label: string;
  pointer: string;
  value: string;
  options: ReadonlyArray<{ value: string; label: string }>;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (value: string) => void;
}) {
  const id = useId();
  const problems = diagnosticsWithin(diagnostics, pointer);
  const known = options.some((option) => option.value === value);
  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <select
        id={id}
        ref={register(pointer)}
        className="rule-input"
        value={value}
        disabled={disabled}
        aria-describedby={describedBy(id, false, problems.length > 0)}
        onChange={(event) => onChange(event.target.value)}
      >
        {options.map((option) => (
          <option key={option.value} value={option.value}>
            {option.label}
          </option>
        ))}
        {known ? null : <option value={value}>{value}</option>}
      </select>
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </div>
  );
}

function ChoiceField({
  legend,
  pointer,
  value,
  options,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  legend: string;
  pointer: string;
  value: string;
  options: ReadonlyArray<{
    value: string;
    label: string;
    description: string;
    disabled?: boolean;
  }>;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (value: string) => void;
}) {
  const name = useId();
  const problems = diagnosticsWithin(diagnostics, pointer);
  return (
    <fieldset
      className="rule-fieldset"
      ref={register(pointer)}
      tabIndex={-1}
      aria-describedby={problems.length > 0 ? `${name}-problems` : undefined}
    >
      <legend>{legend}</legend>
      <div className="studio-choice-grid">
        {options.map((option) => (
          <label
            className={`studio-choice ${value === option.value ? 'is-selected' : ''}`}
            key={option.value}
          >
            <input
              type="radio"
              className="rule-radio"
              name={name}
              value={option.value}
              checked={value === option.value}
              disabled={disabled || option.disabled === true}
              onChange={() => onChange(option.value)}
            />
            <span className="studio-choice-label">{option.label}</span>
            <span className="rule-hint">{option.description}</span>
          </label>
        ))}
      </div>
      <FieldProblems id={`${name}-problems`} diagnostics={problems} />
    </fieldset>
  );
}

function CheckboxField({
  label,
  pointer,
  checked,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  label: string;
  pointer: string;
  checked: boolean;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (checked: boolean) => void;
}) {
  const id = useId();
  const problems = diagnosticsWithin(diagnostics, pointer);
  return (
    <div className="rule-field">
      <label className="rule-check-row" htmlFor={id}>
        <input
          id={id}
          ref={register(pointer)}
          type="checkbox"
          className="rule-checkbox"
          checked={checked}
          disabled={disabled}
          aria-describedby={describedBy(id, false, problems.length > 0)}
          onChange={(event) => onChange(event.target.checked)}
        />
        {label}
      </label>
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </div>
  );
}

function AuthMethodsField({
  legend,
  pointer,
  values,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  legend: string;
  pointer: string;
  values: string[];
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (values: string[]) => void;
}) {
  const id = useId();
  const problems = diagnosticsWithin(diagnostics, pointer);
  // A value the editor does not know is kept as it is, so toggling a known
  // method never drops it; the gateway reports it if it is invalid.
  const unknown = values.filter(
    (value) => !AUTH_METHOD_OPTIONS.some((option) => option.value === value),
  );
  return (
    <fieldset
      className="rule-fieldset"
      ref={register(pointer)}
      tabIndex={-1}
      aria-describedby={problems.length > 0 ? `${id}-problems` : undefined}
    >
      <legend>{legend}</legend>
      <div className="rule-check-grid two-column">
        {AUTH_METHOD_OPTIONS.map((option) => (
          <label className="rule-check-row" key={option.value}>
            <input
              type="checkbox"
              className="rule-checkbox"
              checked={values.includes(option.value)}
              disabled={disabled}
              onChange={(event) =>
                onChange(
                  event.target.checked
                    ? [...values, option.value]
                    : values.filter((value) => value !== option.value),
                )
              }
            />
            {option.label}
          </label>
        ))}
      </div>
      {unknown.length > 0 ? (
        <p className="rule-hint">Also listed: {unknown.join(', ')}</p>
      ) : null}
      <p className="rule-hint">Leave every method unchecked for any auth method.</p>
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </fieldset>
  );
}

function TokenListField({
  label,
  pointer,
  values,
  placeholder,
  emptyText,
  suggestions,
  normalize,
  preserveWhitespace = false,
  maxValues,
  disabled,
  diagnostics,
  register,
  onChange,
}: {
  label: string;
  pointer: string;
  values: string[];
  placeholder: string;
  emptyText: string;
  suggestions?: readonly string[];
  normalize?: (value: string) => string;
  preserveWhitespace?: boolean;
  maxValues?: number;
  disabled: boolean;
  diagnostics: readonly PolicyDiagnostic[];
  register: FieldRegistrar;
  onChange: (values: string[]) => void;
}) {
  const id = useId();
  const [draft, setDraft] = useState('');
  const problems = diagnosticsWithin(diagnostics, pointer);
  const hasError = problems.some((problem) => problem.severity === 'error');

  const inputValue = preserveWhitespace ? draft : draft.trim();
  const atLimit = maxValues !== undefined && values.length >= maxValues;
  function add() {
    if (disabled || atLimit || inputValue.length === 0) {
      return;
    }
    const value = normalize ? normalize(inputValue) : inputValue;
    if (!values.includes(value)) {
      onChange([...values, value]);
    }
    setDraft('');
  }

  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <div className="rule-token-row">
        <input
          id={id}
          ref={register(pointer)}
          className={`rule-input ${hasError ? 'is-error' : ''}`}
          type="text"
          value={draft}
          readOnly={atLimit}
          placeholder={placeholder}
          list={suggestions && suggestions.length > 0 ? `${id}-suggestions` : undefined}
          spellCheck={false}
          disabled={disabled}
          aria-invalid={hasError ? true : undefined}
          aria-describedby={`${id}-values${problems.length > 0 ? ` ${id}-problems` : ''}`}
          onChange={(event) => setDraft(event.target.value)}
          onKeyDown={(event) => {
            if (event.key === 'Enter') {
              event.preventDefault();
              add();
            }
          }}
        />
        <button
          type="button"
          className="secondary-button"
          aria-label={`Add to ${label}`}
          disabled={disabled || atLimit || inputValue.length === 0}
          onClick={add}
        >
          Add
        </button>
      </div>
      {suggestions && suggestions.length > 0 ? (
        <datalist id={`${id}-suggestions`}>
          {suggestions.map((suggestion) => (
            <option key={suggestion} value={suggestion} />
          ))}
        </datalist>
      ) : null}
      <div className="rule-chip-list" id={`${id}-values`} role="group" aria-label={`${label} values`}>
        {atLimit ? <span className="rule-hint">Maximum of {maxValues} entries. Remove one to add another.</span> : null}
        {values.length === 0 ? (
          <span className="badge neutral">{emptyText}</span>
        ) : (
          values.map((value, index) => {
            // HTML collapses runs of whitespace. Show their code points when
            // an exact matcher would otherwise look like a different value.
            const name = preserveWhitespace && /^\s|\s$|\s{2}|["\\]/u.test(value)
              ? JSON.stringify(value).replace(/\s/gu, space =>
                  `\\u${space.charCodeAt(0).toString(16).padStart(4, '0')}`)
              : value;
            return (
              <span className="rule-chip" key={`${index}:${value}`}>
                {name}
                <button
                  type="button"
                  aria-label={`Remove ${name} from ${label}`}
                  disabled={disabled}
                  onClick={() => onChange(removeAt(values, index))}
                >
                  x
                </button>
              </span>
            );
          })
        )}
      </div>
      <FieldProblems id={`${id}-problems`} diagnostics={problems} />
    </div>
  );
}

// The name of a map member (a role or a tool). A rename that would empty
// the name or collide with another entry is held back and explained, so an
// edit never drops or merges an entry.
/**
 * The order to show renameable members in. The first call sorts by name; later
 * calls keep each member where it was. A rename (one name gone, one new) takes
 * the old name's place, and any other new name goes to the end.
 */
export function stableOrder(ref: { current: string[] | null }, current: string[]): string[] {
  const previous = ref.current;
  if (previous === null) {
    ref.current = [...current].sort((left, right) => left.localeCompare(right));
    return ref.current;
  }
  const present = new Set(current);
  const known = new Set(previous);
  const gone = previous.filter((name) => !present.has(name));
  const added = current.filter((name) => !known.has(name));
  let next: string[];
  if (gone.length === 1 && added.length === 1) {
    next = previous.map((name) => (name === gone[0] ? added[0] : name));
  } else {
    next = [...previous.filter((name) => present.has(name)), ...added.sort((left, right) => left.localeCompare(right))];
  }
  ref.current = next;
  return next;
}

/**
 * Whether no role names a route's permission. `'nobody'`: no role holds it
 * at all, so the route lets nobody through. `'wildcard-only'`: only roles
 * that hold every permission (`*`) do, which is what a misspelt permission
 * looks like.
 */
/**
 * An element with its id set, or without the member when the field is
 * emptied in a 0.x document, which refuses even an empty id there.
 */
export function withOptionalId(document: JsonObject, element: JsonObject, id: string): JsonObject {
  if (id !== '' || isPolicyV1(document)) return { ...element, id };
  const rest = { ...element };
  delete rest.id;
  return rest;
}

export function unheldPermission(
  document: JsonObject,
  permission: unknown,
): 'nobody' | 'wildcard-only' | null {
  if (typeof permission !== 'string' || permission.trim() === '') return null;
  const roles = isJsonObject(document.roles) ? Object.values(document.roles) : [];
  const held = roles.map((role) => (isJsonObject(role) ? stringList(role.permissions) : []));
  if (held.some((permissions) => permissions.includes(permission))) return null;
  return held.some((permissions) => permissions.includes('*')) ? 'wildcard-only' : 'nobody';
}

function MemberNameField({
  label,
  name,
  existing,
  disabled,
  onRename,
}: {
  label: string;
  name: string;
  existing: readonly string[];
  disabled: boolean;
  onRename: (next: string) => void;
}) {
  const id = useId();
  const [text, setText] = useState(name);
  useEffect(() => {
    setText(name);
  }, [name]);
  const error =
    text === name
      ? null
      : text.length === 0
        ? 'A name is required; the previous name is kept until you enter one.'
        : existing.includes(text)
          ? 'Another entry already has this name; the previous name is kept.'
          : null;
  return (
    <div className="rule-field">
      <label className="field-label" htmlFor={id}>
        {label}
      </label>
      <input
        id={id}
        className={`rule-input ${error ? 'is-error' : ''}`}
        type="text"
        value={text}
        spellCheck={false}
        disabled={disabled}
        aria-invalid={error ? true : undefined}
        aria-describedby={error ? `${id}-error` : undefined}
        onChange={(event) => {
          const next = event.target.value;
          setText(next);
          if (next !== name && next.length > 0 && !existing.includes(next)) {
            onRename(next);
          }
        }}
      />
      {error ? (
        <p className="rule-hint is-error" id={`${id}-error`}>
          {error}
        </p>
      ) : null}
    </div>
  );
}

export function FieldProblems({
  id,
  diagnostics,
}: {
  id: string;
  diagnostics: readonly PolicyDiagnostic[];
}) {
  if (diagnostics.length === 0) {
    return null;
  }
  return (
    <ul className="studio-field-problems" id={id}>
      {diagnostics.map((diagnostic, index) => (
        <li
          className={`studio-problem ${diagnostic.severity}`}
          key={`${index}:${diagnostic.code}:${diagnostic.pointer}`}
        >
          <span className={`badge ${severityBadge(diagnostic.severity)}`}>
            {severityLabel(diagnostic.severity)}
          </span>
          <span>{diagnostic.message}</span>
          <span className="rule-hint">{diagnostic.remediation}</span>
        </li>
      ))}
    </ul>
  );
}

function ShapeNotice({ member }: { member: string }) {
  return (
    <div className="error-panel alert warning" role="note">
      <h3>Edit {member} in Source</h3>
      <p>
        The {member} member is not in a shape this editor can show. Correct it
        in Source; the gateway's diagnostics say what it expects.
      </p>
    </div>
  );
}

function optionalList(entry: JsonObject, member: string, values: string[]): JsonObject {
  return withMember(entry, member, values.length === 0 ? undefined : values);
}

function describedBy(id: string, hint: boolean, problems: boolean): string | undefined {
  const ids = [hint ? `${id}-hint` : null, problems ? `${id}-problems` : null].filter(
    (value): value is string => value !== null,
  );
  return ids.length > 0 ? ids.join(' ') : undefined;
}
