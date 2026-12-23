//! Compile a deployment when its inputs are available offline. The mounted
//! resources stay with the bundle. The compiler only needs to know whether
//! its host-routing policy requirement is satisfied.
//!
//! A secret reference reaches the compiler as a typed slot: an empty input
//! and the slot's setting and pointer, never the alias or a value. The
//! compile returns the bundle's references beside the plan, unchanged, and
//! its callers retain no plan that holds one: only serving resolves them.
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
        syntax::Node, value::SecretReference, BindRefusal, BundleDiagnostic, Code, FileName,
        Profile,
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
        host_bootstrap: Option<BTreeMap<&'static str, String>>,
    ) -> Result<Option<Compiled>, BindRefusal> {
        let Some(CompilerInputs {
            values: mut inputs,
            slots,
            references,
            bootstrap,
            development_listen_default,
            login_placed,
        }) = self.compiler_inputs(profile, document, file, bound_stores, host_bootstrap)?
        else {
            return Ok(None);
        };
        let compiled = compiler::plan::compile_source(
            |name| inputs.remove(name).ok_or(VarError::NotPresent),
            bundled_policy,
            &slots,
        );
        let mut diagnostics = Vec::new();
        let mut refuse = |field: Option<&'static Field>| {
            let path =
                if let Some(bound) = field.filter(|field| bootstrap.contains(field.environment)) {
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
                // by its variable: no place in the bundle is at fault.
                let (host, document): (Vec<_>, Vec<_>) =
                    error.diagnostics().iter().partition(|issue| {
                        issue
                            .variable
                            .is_some_and(|name| bootstrap.contains(name) && is_host_input(name))
                    });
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
            plan.mark_bundle_sources(development_listen_default, &bootstrap);
            Ok(Some(Compiled {
                plan: Box::new(plan),
                references,
            }))
        } else {
            Err(diagnostics.into())
        }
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
                ("/spec/admin_login/client_secret", SettingValue::Secret(reference)) => {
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
                (SettingValue::Word("postgres"), _) if name == compiler::STATE_BACKEND => {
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
