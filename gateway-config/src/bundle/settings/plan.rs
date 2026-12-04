//! Compile a deployment when its inputs are available offline. The mounted
//! resources stay with the bundle. The compiler only needs to know whether
//! its host-routing policy requirement is satisfied.
//!
//! A secret reference reaches the compiler as a typed slot: an empty input
//! and the slot's setting and pointer, never the alias or a value. The
//! compile returns the bundle's references beside the plan, unchanged, and
//! its callers retain no plan that holds one: only serving resolves them.

use std::{
    collections::{BTreeMap, BTreeSet},
    env::VarError,
};

use super::{
    at_setting, structured::SecretSlot, SettingValue, Settings, StandaloneStore, ACKNOWLEDGED_PATH,
    STORES_PATH,
};
use crate::{
    bundle::{syntax::Node, BundleDiagnostic, Code, FileName, Profile},
    catalog::{self, Field, Sensitivity},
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

impl Settings {
    pub(in crate::bundle) fn compile_plan(
        &self,
        profile: Profile,
        bundled_policy: bool,
        document: &Node,
        file: &FileName,
        bound_stores: Option<(&StateDirectory, &[StandaloneStore])>,
        listener_bootstrap: Option<BTreeMap<&'static str, String>>,
    ) -> Result<Option<Compiled>, Vec<BundleDiagnostic>> {
        let Some(CompilerInputs {
            values: mut inputs,
            slots,
            references,
            bootstrap,
            development_listen_default,
        }) = self.compiler_inputs(profile, document, file, bound_stores, listener_bootstrap)?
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
        for name in inputs.into_keys() {
            refuse(catalog::field(name));
        }
        let mut plan = match compiled {
            Ok(plan) => plan,
            Err(error) => {
                if error.diagnostics().is_empty() {
                    refuse(None);
                }
                for issue in error.diagnostics() {
                    refuse(issue.variable.and_then(catalog::field));
                }
                return Err(diagnostics);
            }
        };
        if diagnostics.is_empty() {
            plan.mark_bundle_sources(development_listen_default, &bootstrap);
            Ok(Some(Compiled {
                plan: Box::new(plan),
                references,
            }))
        } else {
            Err(diagnostics)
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
        listener_bootstrap: Option<BTreeMap<&'static str, String>>,
    ) -> Result<Option<CompilerInputs>, Vec<BundleDiagnostic>> {
        let unsupported = |path: &'static str| {
            vec![at_setting(
                Code::NotRepresentable,
                file,
                document,
                path.split('/').skip(1),
            )]
        };
        let listeners_bound = listener_bootstrap.is_some();
        let mut inputs = listener_bootstrap.unwrap_or_default();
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
                ) if listeners_bound => {}
                (
                    "/spec/admin_login/client_id" | "/spec/admin_login/redirect_uri",
                    SettingValue::Text(_),
                )
                | ("/spec/admin_login/client_secret", SettingValue::Secret(_))
                | (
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
        for setting in &self.values {
            let name = setting.field.environment;
            let value = match (&setting.value, setting.field.sensitivity) {
                (SettingValue::Word("postgres"), _) if name == compiler::STATE_BACKEND => {
                    return Ok(None);
                }
                // The empty slots of a structured document must never be
                // handed to the compiler as resolved values.
                (SettingValue::Structured(structured), Sensitivity::MayCarrySecret)
                    if structured.secrets.is_empty() =>
                {
                    structured.environment.to_string()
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
                (
                    SettingValue::Secret(_) | SettingValue::Structured(_),
                    Sensitivity::MayCarrySecret,
                ) => return Ok(None),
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
        }))
    }
}
