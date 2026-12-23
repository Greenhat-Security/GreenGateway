//! Compile a deployment when its inputs are available offline. The mounted
//! resources stay with the bundle. The compiler only needs to know whether
//! its host-routing policy requirement is satisfied.
//!
//! A secret reference reaches the compiler as a typed slot: an empty input
//! and the slot's setting and pointer, never the alias or a value. The
//! compile returns the bundle's references beside the plan, unchanged, and
//! its callers retain no plan that holds one. Only serving resolves them: it
//! compiles once with slots, which gives the aliases the host declares, then
//! again with each reference's material in its slot's place, so that every
//! rule the slots skipped runs on the real value.
//! The `spec.admin_login` client joins the `AUTH_PROVIDERS` entry the login
//! names, found by its trimmed name and never by position.

use std::{
    collections::{BTreeMap, BTreeSet},
    env::VarError,
};

use super::{
    at_setting, structured::SecretSlot, SettingValue, Settings, StandaloneStore, ACKNOWLEDGED_PATH,
    STORES_PATH,
};
use crate::{
    bundle::{
        diagnostic::Position,
        syntax::{Node, Value},
        value::SecretReference,
        BindRefusal, BundleDiagnostic, Code, FileName, Profile,
    },
    catalog::{self, BundleMapping, Field, Sensitivity},
    compiler::{self, plan::SecretSlots, ConfigPlan},
    state_dir::StateDirectory,
};

/// The compiler's inputs for one document: the environment-form values, the
/// slots where a secret reference stands, and the bundle's references.
pub(in crate::bundle) struct CompilerInputs {
    pub(in crate::bundle) values: BTreeMap<&'static str, String>,
    /// Pointers only: the compiler never sees an alias.
    pub(in crate::bundle) slots: SecretSlots,
    pub(in crate::bundle) references: Vec<(&'static str, SecretSlot)>,
    bootstrap: BTreeSet<&'static str>,
    /// Whether the host's bootstrap inputs were read beside the document.
    host_bound: bool,
    development_listen_default: bool,
    /// False when `spec.admin_login` sets a client member but no
    /// `AUTH_PROVIDERS` entry has the login's provider name.
    login_placed: bool,
}

/// A deployment's compiled plan, with the secret references the compile held
/// as slots: each with its setting and the bundle's slot, unchanged.
pub(in crate::bundle) struct Compiled {
    pub(in crate::bundle) plan: Box<ConfigPlan>,
    pub(in crate::bundle) references: Vec<(&'static str, SecretSlot)>,
}

impl Compiled {
    /// The plan, when it holds no secret reference. A plan with references
    /// is never retained or bound: only serving resolves them.
    pub(in crate::bundle) fn into_retained(self) -> Option<Box<ConfigPlan>> {
        self.references.is_empty().then_some(self.plan)
    }
}

const LOGIN_CLIENT_SECRET_PATH: &str = "/spec/admin_login/client_secret";

/// Why the material behind a declared alias could not be used.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum SecretRefusal {
    /// The alias's variable or file is unset, missing or unreadable.
    Unavailable,
    /// The material is empty, too large or not text.
    InvalidMaterial,
}

/// Reads the material behind each alias ID, which the plan declares, and
/// answers in the order asked. It is the host's secret resolver: this crate
/// opens nothing.
pub type ResolveSecrets<'r> =
    dyn FnMut(&ConfigPlan, &[&str]) -> Vec<Result<String, SecretRefusal>> + 'r;

/// What serving supplies beside the bundle.
pub(in crate::bundle) struct HostInputs<'r, 's> {
    pub(in crate::bundle) bootstrap: BTreeMap<&'static str, String>,
    /// `None` leaves every reference unread, for a caller that serves nothing.
    pub(in crate::bundle) resolve: Option<&'s mut ResolveSecrets<'r>>,
}

/// Whether `name` is a bootstrap input no deployment setting asks for: every
/// one but the listener mounts, which their listeners' settings call for.
fn is_host_input(name: &str) -> bool {
    super::listeners::mount_path(name).is_none()
        && catalog::field(name)
            .is_some_and(|field| matches!(field.bundle, BundleMapping::Bootstrap(_)))
}

/// Every bootstrap input the host sets beside a bundle, other than the
/// listener mounts `listener_bootstrap` pairs with the deployment's
/// listeners. The compiler decides what each is worth: one this deployment
/// would never read is refused there, as it is in the environment.
pub(in crate::bundle) fn host_bootstrap(
    mut get_var: impl FnMut(&str) -> Result<String, VarError>,
) -> Result<BTreeMap<&'static str, String>, compiler::ConfigError> {
    let mut bound = BTreeMap::new();
    let mut refused = Vec::new();
    for field in catalog::FIELDS
        .iter()
        .filter(|field| is_host_input(field.environment))
    {
        match get_var(field.environment) {
            Ok(value) => {
                bound.insert(field.environment, value);
            }
            Err(VarError::NotPresent) => {}
            Err(VarError::NotUnicode(_)) => refused.push(field.environment),
        }
    }
    if refused.is_empty() {
        Ok(bound)
    } else {
        Err(compiler::source::invalid_bootstrap(&refused))
    }
}

impl Settings {
    pub(in crate::bundle) fn compile_plan(
        &self,
        profile: Profile,
        bundled_policy: bool,
        document: &Node,
        file: &FileName,
        bound_stores: Option<(&StateDirectory, &[StandaloneStore])>,
        host: Option<HostInputs<'_, '_>>,
    ) -> Result<Option<Compiled>, BindRefusal> {
        let (host_bootstrap, resolve) = match host {
            Some(host) => (Some(host.bootstrap), host.resolve),
            None => (None, None),
        };
        let Some(mut inputs) =
            self.compiler_inputs(profile, document, file, bound_stores, host_bootstrap)?
        else {
            return Ok(None);
        };
        let mut plan = compile_inputs(&inputs, bundled_policy, document, file)?;
        if let Some(resolve) = resolve.filter(|_| !inputs.references.is_empty()) {
            inputs.resolve(&plan, resolve, document, file)?;
            plan = compile_inputs(&inputs, bundled_policy, document, file)?;
        }
        Ok(Some(Compiled {
            plan: Box::new(plan),
            references: inputs.references,
        }))
    }

    /// The compiler's inputs, or `None` when the document needs something
    /// offline compilation cannot supply.
    pub(in crate::bundle) fn compiler_inputs(
        &self,
        profile: Profile,
        document: &Node,
        file: &FileName,
        bound_stores: Option<(&StateDirectory, &[StandaloneStore])>,
        host_bootstrap: Option<BTreeMap<&'static str, String>>,
    ) -> Result<Option<CompilerInputs>, Vec<BundleDiagnostic>> {
        let unsupported = |path: &'static str| {
            vec![at_setting(
                Code::NotRepresentable,
                file,
                document,
                path.split('/').skip(1),
            )]
        };
        let host_bound = host_bootstrap.is_some();
        let mut inputs = host_bootstrap.unwrap_or_default();
        let mut login = LoginClient::default();
        for setting in &self.own {
            match (setting.member.path, &setting.value) {
                // The profile stage handles acknowledgements separately.
                (ACKNOWLEDGED_PATH, SettingValue::Words(_)) => {}
                (STORES_PATH, SettingValue::Words(stores)) if stores.is_empty() => {}
                (STORES_PATH, SettingValue::Words(_)) => {
                    let Some((directory, stores)) = bound_stores else {
                        return Ok(None);
                    };
                    for store in stores {
                        let name = store
                            .environment()
                            .ok_or_else(|| unsupported(STORES_PATH))?;
                        let path = directory
                            .file(store.file)
                            .into_os_string()
                            .into_string()
                            .map_err(|_| unsupported(STORES_PATH))?;
                        inputs.insert(name, path);
                    }
                }
                // "required" needs host certificate/key/CRL bindings. "off"
                // requires none and is the documented environment default.
                (
                    "/spec/listeners/public/tls"
                    | "/spec/listeners/admin/tls"
                    | "/spec/listeners/public/client_certificate_crl"
                    | "/spec/listeners/admin/client_certificate_crl",
                    SettingValue::Word("off"),
                ) => {}
                (
                    "/spec/listeners/public/tls"
                    | "/spec/listeners/admin/tls"
                    | "/spec/listeners/public/client_certificate_crl"
                    | "/spec/listeners/admin/client_certificate_crl",
                    SettingValue::Word("required"),
                ) if host_bound => {}
                // The admin login client joins its provider's entry below.
                ("/spec/admin_login/client_id", SettingValue::Text(value)) => {
                    login.client_id = Some(value);
                }
                ("/spec/admin_login/redirect_uri", SettingValue::Text(value)) => {
                    login.redirect_uri = Some(value);
                }
                (LOGIN_CLIENT_SECRET_PATH, SettingValue::Secret(reference)) => {
                    login.client_secret = Some(reference);
                }
                (
                    "/spec/listeners/public/tls"
                    | "/spec/listeners/admin/tls"
                    | "/spec/listeners/public/client_certificate_crl"
                    | "/spec/listeners/admin/client_certificate_crl",
                    SettingValue::Word("required"),
                ) => return Ok(None),
                _ => return Err(unsupported(setting.member.path)),
            }
        }
        let bootstrap: BTreeSet<_> = inputs.keys().copied().collect();
        let mut slots = SecretSlots::default();
        let mut references = Vec::new();
        // A login client with no provider entry to join is refused below.
        let mut login_placed = !login.is_set();
        for setting in &self.values {
            let name = setting.field.environment;
            let value = match (&setting.value, setting.field.sensitivity) {
                // The database's locator is a bootstrap input, which offline
                // reading does not have.
                (SettingValue::Word("postgres"), _)
                    if name == compiler::STATE_BACKEND && !host_bound =>
                {
                    return Ok(None);
                }
                // Each secret member is an empty string in the environment
                // form and a slot at its pointer: present to the compiler,
                // which never reads what the slot holds.
                (SettingValue::Structured(structured), Sensitivity::MayCarrySecret) => {
                    for secret in &structured.secrets {
                        slots.insert(name, secret.pointer.clone());
                        references.push((name, secret.clone()));
                    }
                    if name == compiler::AUTH_PROVIDERS && login.is_set() {
                        let mut environment = structured.environment.clone();
                        login_placed = login.merge(
                            &mut environment,
                            self.login_provider(),
                            &mut slots,
                            &mut references,
                        );
                        environment.to_string()
                    } else {
                        structured.environment.to_string()
                    }
                }
                // The upstream is a reference for its whole value: present
                // to the compiler, which never reads what the slot holds.
                (SettingValue::Secret(reference), Sensitivity::MayCarrySecret)
                    if name == compiler::UPSTREAM_URL =>
                {
                    slots.insert(name, String::new());
                    references.push((
                        name,
                        SecretSlot {
                            pointer: String::new(),
                            reference: reference.clone(),
                        },
                    ));
                    String::new()
                }
                (SettingValue::Secret(_), Sensitivity::MayCarrySecret) => return Ok(None),
                (value, Sensitivity::Public) => {
                    let Some(text) = value.public_input() else {
                        return Err(unsupported(
                            setting.field.document_path().unwrap_or("/spec"),
                        ));
                    };
                    text
                }
                _ => {
                    return Err(unsupported(
                        setting.field.document_path().unwrap_or("/spec"),
                    ))
                }
            };
            inputs.insert(name, value);
        }
        let development_listen_default =
            profile == Profile::Development && !inputs.contains_key(compiler::LISTEN_ADDR);
        if development_listen_default {
            inputs.insert(
                compiler::LISTEN_ADDR,
                compiler::listeners::DEVELOPMENT_LISTEN_ADDR.to_owned(),
            );
        }
        Ok(Some(CompilerInputs {
            values: inputs,
            slots,
            references,
            bootstrap,
            host_bound,
            development_listen_default,
            login_placed,
        }))
    }

    /// The provider name `admin_login.provider` gives, when it is set.
    fn login_provider(&self) -> Option<&str> {
        self.values
            .iter()
            .find(|setting| setting.field.environment == compiler::ADMIN_LOGIN_PROVIDER)
            .and_then(|setting| match &setting.value {
                SettingValue::Text(name) => Some(name.as_str()),
                _ => None,
            })
    }
}

/// Compiles one set of inputs, locating every refusal in the document or, for
/// a host input, by its variable.
fn compile_inputs(
    inputs: &CompilerInputs,
    bundled_policy: bool,
    document: &Node,
    file: &FileName,
) -> Result<ConfigPlan, BindRefusal> {
    let CompilerInputs {
        slots,
        bootstrap,
        host_bound,
        development_listen_default,
        login_placed,
        ..
    } = inputs;
    let mut inputs = inputs.values.clone();
    let compiled = compiler::plan::compile_source(
        |name| inputs.remove(name).ok_or(VarError::NotPresent),
        bundled_policy,
        slots,
    );
    let mut diagnostics = Vec::new();
    let mut refuse = |field: Option<&'static Field>| {
        let path = if let Some(bound) = field.filter(|field| bootstrap.contains(field.environment))
        {
            super::listeners::mount_path(bound.environment).unwrap_or(STORES_PATH)
        } else {
            field.and_then(Field::document_path).unwrap_or("/spec")
        };
        let diagnostic = at_setting(
            Code::InvalidDeploymentSetting,
            file,
            document,
            path.split('/').skip(1),
        );
        if !diagnostics.contains(&diagnostic) {
            diagnostics.push(diagnostic);
        }
    };
    // A login client that joined no provider entry makes the login's
    // provider unusable, refused where the compiler reports that rule.
    if !login_placed {
        refuse(catalog::field(compiler::ADMIN_LOGIN_PROVIDER));
    }
    for name in inputs.into_keys() {
        refuse(catalog::field(name));
    }
    let mut plan = match compiled {
        Ok(plan) => plan,
        Err(error) => {
            if error.diagnostics().is_empty() {
                refuse(None);
            }
            // A host input with no document setting of its own is reported
            // by its variable, set or missing: no place in the bundle is at
            // fault.
            let (host, document): (Vec<_>, Vec<_>) = error
                .diagnostics()
                .iter()
                .partition(|issue| *host_bound && issue.variable.is_some_and(is_host_input));
            for issue in document {
                refuse(issue.variable.and_then(catalog::field));
            }
            if diagnostics.is_empty() && !host.is_empty() {
                return Err(BindRefusal::Bootstrap(
                    compiler::ConfigError::from_diagnostics(host.into_iter().cloned()),
                ));
            }
            return Err(diagnostics.into());
        }
    };
    if diagnostics.is_empty() {
        plan.mark_bundle_sources(*development_listen_default, bootstrap);
        Ok(plan)
    } else {
        Err(diagnostics.into())
    }
}

impl CompilerInputs {
    /// Puts each reference's material where its slot stands, for a second
    /// compile without slots. A reference that cannot be used is reported at
    /// every place that names its alias, never by the alias or a value.
    fn resolve(
        &mut self,
        plan: &ConfigPlan,
        resolve: &mut ResolveSecrets<'_>,
        document: &Node,
        file: &FileName,
    ) -> Result<(), Vec<BundleDiagnostic>> {
        let declared: BTreeSet<_> = plan
            .connections
            .connection_secret_aliases
            .iter()
            .map(|alias| alias.id.as_str())
            .collect();
        let reserved: BTreeSet<_> = plan
            .storage
            .authority_events
            .pseudonym_key_aliases()
            .collect();
        let mut material = BTreeMap::new();
        for (_, slot) in &self.references {
            let alias = slot.reference.alias_id();
            let known = if reserved.contains(alias) {
                Err(Code::SecretAliasReserved)
            } else if declared.contains(alias) {
                Ok(String::new())
            } else {
                Err(Code::SecretAliasUnknown)
            };
            material.insert(alias.to_owned(), known);
        }
        let asked: Vec<String> = material
            .iter()
            .filter(|(_, known)| known.is_ok())
            .map(|(alias, _)| alias.clone())
            .collect();
        let asked: Vec<&str> = asked.iter().map(String::as_str).collect();
        let mut answers = resolve(plan, &asked).into_iter();
        for alias in asked {
            // A resolver that answers short has refused the rest.
            let answer = answers.next().unwrap_or(Err(SecretRefusal::Unavailable));
            material.insert(
                alias.to_owned(),
                answer.map_err(|refusal| match refusal {
                    SecretRefusal::Unavailable => Code::SecretUnavailable,
                    SecretRefusal::InvalidMaterial => Code::SecretInvalidMaterial,
                }),
            );
        }
        let mut diagnostics = Vec::new();
        for (setting, slot) in &self.references {
            let alias = slot.reference.alias_id();
            let placed = match material.get(alias) {
                Some(Ok(value)) => place(self.values.get_mut(setting), &slot.pointer, value)
                    .ok_or(Code::InvalidDeploymentSetting),
                Some(Err(code)) => Err(*code),
                None => Err(Code::SecretAliasUnknown),
            };
            if let Err(code) = placed {
                for diagnostic in at_references(code, setting, alias, document, file) {
                    if !diagnostics.contains(&diagnostic) {
                        diagnostics.push(diagnostic);
                    }
                }
            }
        }
        if diagnostics.is_empty() {
            self.slots = SecretSlots::default();
            self.references.clear();
            Ok(())
        } else {
            Err(diagnostics)
        }
    }
}

/// Writes `value` at `pointer` of a setting's environment form: the whole
/// input for `""`, a string member of its JSON otherwise.
fn place(input: Option<&mut String>, pointer: &str, value: &str) -> Option<()> {
    let input = input?;
    if pointer.is_empty() {
        value.clone_into(input);
        return Some(());
    }
    let mut form: serde_json::Value = serde_json::from_str(input).ok()?;
    *form.pointer_mut(pointer)? = serde_json::Value::String(value.to_owned());
    *input = form.to_string();
    Some(())
}

/// One diagnostic for each place in `setting` that references `alias`.
fn at_references(
    code: Code,
    setting: &str,
    alias: &str,
    document: &Node,
    file: &FileName,
) -> Vec<BundleDiagnostic> {
    fn visit(node: &Node, alias: &str, found: &mut Vec<Position>) {
        if SecretReference::from_node(node).is_ok_and(|reference| reference.alias_id() == alias) {
            found.push(node.position);
            return;
        }
        match &node.value {
            Value::Object(members) => {
                for member in members {
                    visit(&member.value, alias, found);
                }
            }
            Value::Array(entries) => {
                for entry in entries {
                    visit(entry, alias, found);
                }
            }
            _ => {}
        }
    }

    // The only secret of `AUTH_PROVIDERS` is the login client's, which the
    // document holds beside its login.
    let path = if setting == compiler::AUTH_PROVIDERS {
        LOGIN_CLIENT_SECRET_PATH
    } else {
        catalog::field(setting)
            .and_then(Field::document_path)
            .unwrap_or("/spec")
    };
    let segments = || path.split('/').skip(1);
    let mut node = Some(document);
    for segment in segments() {
        node = node.and_then(Node::as_object).and_then(|members| {
            members
                .iter()
                .find(|member| member.key == segment)
                .map(|member| &member.value)
        });
    }
    let mut positions = Vec::new();
    if let Some(node) = node {
        visit(node, alias, &mut positions);
    }
    let place = at_setting(code, file, document, segments());
    if positions.is_empty() {
        return vec![place];
    }
    positions
        .into_iter()
        .map(|position| BundleDiagnostic {
            position: Some(position),
            ..place.clone()
        })
        .collect()
}

/// The `spec.admin_login` client members, which belong to the
/// `AUTH_PROVIDERS` entry the login names.
#[derive(Default)]
struct LoginClient<'s> {
    client_id: Option<&'s String>,
    redirect_uri: Option<&'s String>,
    client_secret: Option<&'s SecretReference>,
}

impl LoginClient<'_> {
    fn is_set(&self) -> bool {
        self.client_id.is_some() || self.redirect_uri.is_some() || self.client_secret.is_some()
    }

    /// Merges the client into the entry of `providers` whose trimmed name is
    /// the trimmed `provider`, found by name and never by position. The
    /// client secret becomes an empty member and a slot at its pointer.
    /// Returns whether such an entry exists.
    fn merge(
        &self,
        providers: &mut serde_json::Value,
        provider: Option<&str>,
        slots: &mut SecretSlots,
        references: &mut Vec<(&'static str, SecretSlot)>,
    ) -> bool {
        let Some(provider) = provider.map(str::trim) else {
            return false;
        };
        let Some((index, entry)) = providers
            .as_array_mut()
            .into_iter()
            .flatten()
            .enumerate()
            .find(|(_, entry)| {
                entry
                    .get("name")
                    .and_then(serde_json::Value::as_str)
                    .is_some_and(|name| name.trim() == provider)
            })
        else {
            return false;
        };
        let Some(entry) = entry.as_object_mut() else {
            return false;
        };
        for (member, value) in [
            ("client_id", self.client_id),
            ("redirect_uri", self.redirect_uri),
        ] {
            if let Some(value) = value {
                entry.insert(member.to_owned(), serde_json::Value::String(value.clone()));
            }
        }
        if let Some(reference) = self.client_secret {
            let pointer = format!("/{index}/client_secret");
            entry.insert(
                "client_secret".to_owned(),
                serde_json::Value::String(String::new()),
            );
            slots.insert(compiler::AUTH_PROVIDERS, pointer.clone());
            references.push((
                compiler::AUTH_PROVIDERS,
                SecretSlot {
                    pointer,
                    reference: reference.clone(),
                },
            ));
        }
        true
    }
}
