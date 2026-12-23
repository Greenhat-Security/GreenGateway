//! The wizard's pages: HTML without a script, a style attribute or anything
//! from another origin. Every value goes through [`escaped`], and what the
//! browser sent is shown again only as text or an attribute's value.

use gateway_config::bundle::{
    init::{self, AuthMethod, Topology},
    Profile,
};

use super::{Choice, End, Form, Problem};

const STEPS: &[&str] = &["Setup code", "Settings", "Review"];

/// `text` for element content or a double-quoted attribute value.
pub(super) fn escaped(text: &str) -> String {
    let mut escaped = String::with_capacity(text.len());
    for character in text.chars() {
        match character {
            '&' => escaped.push_str("&amp;"),
            '<' => escaped.push_str("&lt;"),
            '>' => escaped.push_str("&gt;"),
            '"' => escaped.push_str("&quot;"),
            '\'' => escaped.push_str("&#39;"),
            _ => escaped.push(character),
        }
    }
    escaped
}

fn document(title: &str, step: Option<usize>, main: &str) -> String {
    let mut steps = String::new();
    if let Some(current) = step {
        steps.push_str("<nav aria-label=\"Progress\"><ol class=\"steps\">");
        for (index, name) in STEPS.iter().enumerate() {
            steps.push_str(if index == current {
                "<li aria-current=\"step\">"
            } else {
                "<li>"
            });
            steps.push_str(name);
            steps.push_str("</li>");
        }
        steps.push_str("</ol></nav>");
    }
    format!(
        concat!(
            "<!doctype html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">",
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">",
            "<title>{title} - GreenGateway setup</title>",
            "<link rel=\"stylesheet\" href=\"/style.css\"></head>",
            "<body><p class=\"brand\">GreenGateway setup</p>{steps}<main><h1>{title}</h1>{main}</main></body></html>\n",
        ),
        title = escaped(title),
        steps = steps,
        main = main,
    )
}

/// A page that only says something.
pub(super) fn notice(title: &str, message: &str) -> String {
    document(title, None, &format!("<p>{}</p>", escaped(message)))
}

/// The setup code form, with the attempts left after a wrong code.
pub(super) fn code(attempts_left: Option<u8>) -> String {
    let (error, state) = match attempts_left {
        None => (String::new(), ""),
        Some(left) => (
            format!(
                "<p class=\"error\" id=\"code-error\" role=\"alert\">That is not the setup code. {left} {} left before the wizard stops.</p>",
                if left == 1 { "attempt" } else { "attempts" }
            ),
            " aria-invalid=\"true\"",
        ),
    };
    let described = if attempts_left.is_some() {
        "code-error code-hint"
    } else {
        "code-hint"
    };
    document(
        if attempts_left.is_some() {
            "Error: enter the setup code"
        } else {
            "Enter the setup code"
        },
        Some(0),
        &format!(
            concat!(
                "<form method=\"post\" action=\"/code\"><label for=\"code\">Setup code</label>",
                "<p class=\"hint\" id=\"code-hint\">ggctl showed it when it started, or wrote it to the file you named. It works once, within 10 minutes.</p>",
                "{error}<input type=\"text\" id=\"code\" name=\"code\" required autofocus autocomplete=\"off\" autocapitalize=\"characters\" spellcheck=\"false\" maxlength=\"64\" aria-describedby=\"{described}\"{state}>",
                "<div class=\"actions\"><button>Continue</button></div></form>",
            ),
            error = error,
            described = described,
            state = state,
        ),
    )
}

fn profile_text(profile: Profile) -> (&'static str, &'static str) {
    match profile {
        Profile::Production => (
            "Production",
            "Requires sign-in, denies by default and keeps an audit record of every decision.",
        ),
        Profile::Migration => (
            "Migration",
            "Production's rules, with room to acknowledge older behavior while you move a deployment over.",
        ),
        Profile::Development => (
            "Development",
            "For trying the gateway on this machine. It listens on loopback only.",
        ),
    }
}

fn topology_text(topology: Topology) -> (&'static str, &'static str) {
    match topology {
        Topology::Standalone => (
            "Standalone",
            "One gateway. The bundle holds its policy and tools.",
        ),
        Topology::Cluster => (
            "Cluster",
            "Several gateways that share PostgreSQL, which holds the policy and tools.",
        ),
    }
}

fn method_text(method: AuthMethod) -> &'static str {
    match method {
        AuthMethod::BearerToken => "Bearer token",
        AuthMethod::SessionCookie => "Session cookie",
        AuthMethod::ServiceToken => "Service token",
        AuthMethod::ClientCertificate => "Client certificate",
    }
}

impl Problem {
    /// The control to go to, and what to do.
    fn text(self) -> (&'static str, &'static str) {
        match self {
            Self::Profile => ("profile-production", "Choose a profile."),
            Self::Name => (
                "name",
                "Give a name of 1 to 63 lowercase letters, digits and hyphens that starts and ends with a letter or digit.",
            ),
            Self::Topology => ("topology-standalone", "Choose a topology."),
            Self::Operator => (
                "issuer",
                "A cluster's policy is in PostgreSQL, so it has no operator role here. Clear the issuer and the sign-in methods, or choose standalone.",
            ),
            Self::Issuer => (
                "issuer",
                "Give the issuer as https://HOST/PATH with no user name, query or fragment, or as provider:NAME.",
            ),
            Self::AuthMethods => (
                "auth-bearer_token",
                "Choose at least one sign-in method for the operator role.",
            ),
            Self::Text => ("name", "Remove control characters from the text fields."),
        }
    }
}

fn error_id(control: &str) -> String {
    format!("{control}-error")
}

/// The errors shown beside `control`.
fn errors_at(problems: &[Problem], control: &str) -> String {
    let messages: Vec<_> = problems
        .iter()
        .map(|problem| problem.text())
        .filter(|(at, _)| *at == control)
        .map(|(_, message)| escaped(message))
        .collect();
    if messages.is_empty() {
        return String::new();
    }
    format!(
        "<p class=\"error\" id=\"{}\">{}</p>",
        error_id(control),
        messages.join(" ")
    )
}

fn choice(
    kind: &str,
    name: &str,
    value: &str,
    (label, hint): (&str, &str),
    checked: bool,
) -> String {
    let id = format!(
        "{}-{value}",
        if name == "auth_method" { "auth" } else { name }
    );
    let (hint, described) = if hint.is_empty() {
        (String::new(), String::new())
    } else {
        (
            format!(
                "<span class=\"hint\" id=\"{id}-hint\">{}</span>",
                escaped(hint)
            ),
            format!(" aria-describedby=\"{id}-hint\""),
        )
    };
    format!(
        "<div class=\"choice\"><input type=\"{kind}\" id=\"{id}\" name=\"{name}\" value=\"{value}\"{described}{checked}><label for=\"{id}\">{label}</label>{hint}</div>",
        checked = if checked { " checked" } else { "" },
        label = escaped(label),
    )
}

fn text_input(id: &str, value: &str, problems: &[Problem], required: bool) -> String {
    let error = errors_at(problems, id);
    let invalid = !error.is_empty();
    format!(
        "{error}<input type=\"text\" id=\"{id}\" name=\"{id}\" value=\"{value}\" autocomplete=\"off\" spellcheck=\"false\" aria-describedby=\"{described}{id}-hint\"{invalid}{required}>",
        value = escaped(value),
        described = if invalid { format!("{} ", error_id(id)) } else { String::new() },
        invalid = if invalid { " aria-invalid=\"true\"" } else { "" },
        required = if required { " required" } else { "" },
    )
}

fn token_input(form_token: &str) -> String {
    format!(
        "<input type=\"hidden\" name=\"form_token\" value=\"{}\">",
        escaped(form_token)
    )
}

fn cancel(form_token: &str) -> String {
    format!(
        "<form method=\"post\" action=\"/cancel\">{}<button class=\"quiet\">Cancel setup</button></form>",
        token_input(form_token)
    )
}

/// The settings form, with what was wrong with it.
pub(super) fn settings(form: &Form, problems: &[Problem], form_token: &str) -> String {
    let mut summary = String::new();
    if !problems.is_empty() {
        summary.push_str("<div class=\"summary\" role=\"alert\" tabindex=\"-1\" autofocus aria-labelledby=\"summary-title\"><h2 id=\"summary-title\">Correct these settings</h2><ul>");
        for problem in problems {
            let (control, message) = problem.text();
            summary.push_str(&format!(
                "<li><a href=\"#{control}\">{}</a></li>",
                escaped(message)
            ));
        }
        summary.push_str("</ul></div>");
    }
    let profiles: String = Profile::ALL
        .iter()
        .map(|profile| {
            let value = profile.as_str();
            choice(
                "radio",
                "profile",
                value,
                profile_text(*profile),
                form.profile == value,
            )
        })
        .collect();
    let topologies: String = Topology::ALL
        .iter()
        .map(|topology| {
            let value = topology.as_str();
            choice(
                "radio",
                "topology",
                value,
                topology_text(*topology),
                form.topology == value,
            )
        })
        .collect();
    let methods: String = AuthMethod::ALL
        .iter()
        .map(|method| {
            let value = method.as_str();
            choice(
                "checkbox",
                "auth_method",
                value,
                (method_text(*method), ""),
                form.auth_methods.iter().any(|given| given == value),
            )
        })
        .collect();
    let main = format!(
        concat!(
            "{summary}<form method=\"post\" action=\"/settings\">{token}",
            "<fieldset><legend>Profile</legend>{profile_error}{profiles}</fieldset>",
            "<fieldset><legend>Name</legend><label for=\"name\">Bundle name</label>",
            "<p class=\"hint\" id=\"name-hint\">Lowercase letters, digits and hyphens.</p>{name}</fieldset>",
            "<fieldset><legend>Topology</legend>{topology_error}{topologies}</fieldset>",
            "<fieldset><legend>Operator role (optional)</legend>",
            "<p class=\"hint\">Lets people from one identity provider read the gateway's status and configuration capabilities. Leave it empty to start with no role at all.</p>",
            "<label for=\"issuer\">Issuer</label>",
            "<p class=\"hint\" id=\"issuer-hint\">Your identity provider's issuer, such as https://idp.example.com, or provider:NAME for one without an issuer. Not a secret.</p>{issuer}",
            "{methods_error}{methods}</fieldset>",
            "<div class=\"actions\"><button>Review</button></div></form>{cancel}",
        ),
        summary = summary,
        token = token_input(form_token),
        profile_error = errors_at(problems, "profile-production"),
        profiles = profiles,
        name = text_input("name", &form.name, problems, true),
        topology_error = errors_at(problems, "topology-standalone"),
        topologies = topologies,
        issuer = text_input("issuer", &form.issuer, problems, false),
        methods_error = errors_at(problems, "auth-bearer_token"),
        methods = methods,
        cancel = cancel(form_token),
    );
    document(
        if problems.is_empty() {
            "Choose the settings"
        } else {
            "Error: choose the settings"
        },
        Some(1),
        &main,
    )
}

/// What will be written.
pub(super) fn review(chosen: &Choice, form_token: &str) -> String {
    let operator = match chosen.answers.operator() {
        None => "None".to_owned(),
        Some(operator) => {
            let methods: Vec<_> = operator
                .auth_methods()
                .iter()
                .map(|method| method_text(*method))
                .collect();
            format!(
                "{}, by {}",
                escaped(operator.issuer()),
                escaped(&methods.join(", "))
            )
        }
    };
    let files: String = init::scaffold(chosen.profile, &chosen.answers)
        .iter()
        .map(|file| {
            format!(
                "<details><summary>{}</summary><pre tabindex=\"0\">{}</pre></details>",
                escaped(file.name.as_str()),
                escaped(&String::from_utf8_lossy(&file.bytes))
            )
        })
        .collect();
    let main = format!(
        concat!(
            "<dl><dt>Profile</dt><dd>{profile}</dd><dt>Name</dt><dd>{name}</dd>",
            "<dt>Topology</dt><dd>{topology}</dd><dt>Operator role</dt><dd>{operator}</dd></dl>",
            "<h2>Files</h2><p>ggctl writes these into the directory you gave as --output. None of them holds a secret, and nothing is started or deployed.</p>{files}",
            "<div class=\"actions\"><form method=\"post\" action=\"/create\">{token}<button>Create the bundle</button></form>",
            "<a href=\"/settings\">Change the settings</a></div>{cancel}",
        ),
        profile = profile_text(chosen.profile).0,
        name = escaped(chosen.answers.name()),
        topology = topology_text(chosen.answers.topology()).0,
        operator = operator,
        files = files,
        token = token_input(form_token),
        cancel = cancel(form_token),
    );
    document("Review", Some(2), &main)
}

/// The last page. `ggctl` says the rest in its terminal.
pub(super) fn ended(end: End) -> String {
    let (title, message) = match end {
        End::Finished => (
            "The bundle was created",
            "It is in the directory you gave as --output. Next, review the files and run ggctl validate --strict on that directory. You can close this page.",
        ),
        End::NotWritten => (
            "The bundle was not created",
            "ggctl says why where you started it. You can close this page.",
        ),
        End::Refused(_) => (
            "Setup has ended",
            "No bundle was written. Run ggctl init --web again to start over.",
        ),
    };
    notice(title, message)
}
