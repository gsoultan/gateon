// Copyright (c) 2026 Gembit Soultan Shirazi <gembit.soultan@gmail.com>. All rights reserved.
// SPDX-License-Identifier: MIT

//! The secrets in the settings.
//!
//! In the file each is a reference to where it is, or encrypted, or as it is
//! when no key was given. Over the API nobody reads one back: who may change
//! the settings sees a placeholder, or the reference, and sends it back to
//! keep what is stored; who may only read sees nothing. A kept secret goes
//! where it went before, or it could be sent somewhere else unread.

use aws_lc_rs::digest::{SHA256, digest};
use beerus::{Code, Error, Result};
use data_encoding::HEXLOWER;
use gateon_proto::v1::{AlertingConfig, DatabaseConfig, GlobalConfig, SecurityAdvancedConfig};

use crate::domain::fail::invalid;
use crate::domain::secret::Seal;
use crate::domain::withheld::{PLACEHOLDER, is_reference};

/// One secret that the settings have a place for.
struct Secret<'a> {
    place: String,
    value: &'a mut String,
    /// Where the gateway sends it, when the settings choose that.
    destination: String,
    form: Form,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Form {
    Plain,
    /// The gateway cannot do without it: empty keeps the stored one.
    Needed,
    /// A connection URL, where only the password is secret.
    Url,
}

fn lower(text: &str) -> String {
    text.trim().to_ascii_lowercase()
}

/// The scheme, host and port of a URL: another path on a server is no other
/// server.
fn origin(url: &str) -> String {
    let url = lower(url);
    let (scheme, rest) = url.split_once("://").unwrap_or_default();
    format!("{scheme}://{}", rest.split(['/', '?', '#', '\\']).next().unwrap_or_default())
}

/// Every place for a secret, also the empty ones.
fn secrets(config: &mut GlobalConfig) -> Vec<Secret<'_>> {
    let mut all = Vec::new();
    let mut add = |place: &str, value, destination: String, form| {
        all.push(Secret { place: place.to_owned(), value, destination, form });
    };
    let plain = String::new;
    let address = |d: &DatabaseConfig| format!("{}|{}|{}", lower(&d.driver), lower(&d.host), d.port);
    if let Some(auth) = &mut config.auth {
        add("auth.paseto_secret", &mut auth.paseto_secret, plain(), Form::Needed);
        add("auth.database_url", &mut auth.database_url, plain(), Form::Url);
        if let Some(database) = &mut auth.database_config {
            let to = address(database);
            add("auth.database_config.password", &mut database.password, to, Form::Plain);
        }
    }
    if let Some(audit) = &mut config.audit {
        add("audit.signature_key", &mut audit.signature_key, plain(), Form::Needed);
        add("audit.database_url", &mut audit.database_url, plain(), Form::Url);
        if let Some(database) = &mut audit.database_config {
            let to = address(database);
            add("audit.database_config.password", &mut database.password, to, Form::Plain);
        }
    }
    if let Some(redis) = &mut config.redis {
        add("redis.password", &mut redis.password, lower(&redis.addr), Form::Plain);
    }
    if let Some(ha) = &mut config.ha {
        add("ha.auth_pass", &mut ha.auth_pass, plain(), Form::Plain);
    }
    if let Some(geoip) = &mut config.geoip {
        add("geoip.maxmind_license_key", &mut geoip.maxmind_license_key, plain(), Form::Plain);
    }
    if let Some(bots) = config.waf.as_mut().and_then(|w| w.bot_management.as_mut()) {
        add("waf.bot_management.secret_key", &mut bots.secret_key, plain(), Form::Plain);
    }
    if let Some(cloudflare) = &mut config.cloudflare {
        add("cloudflare.api_token", &mut cloudflare.api_token, plain(), Form::Plain);
    }
    if let Some(ai) = &mut config.ai {
        let to = format!("{}|{}", ai.provider, lower(&ai.base_url));
        add("ai.api_key", &mut ai.api_key, to, Form::Plain);
    }
    if let Some(hub) = &mut config.wardeon {
        add("wardeon.token", &mut hub.token, origin(&hub.url), Form::Plain);
    }
    listed(&mut config.security_advanced, &mut config.alerting, &mut all);
    all
}

/// Those in the sections with lists.
fn listed<'a>(
    advanced: &'a mut Option<SecurityAdvancedConfig>,
    alerting: &'a mut Option<AlertingConfig>,
    all: &mut Vec<Secret<'a>>,
) {
    let mut add = |place: &str, value, destination: String, form| {
        all.push(Secret { place: place.to_owned(), value, destination, form });
    };
    let plain = String::new;
    if let Some(advanced) = advanced {
        if let Some(pow) = &mut advanced.pow {
            add("security_advanced.pow.secret", &mut pow.secret, plain(), Form::Needed);
        }
        if let Some(deception) = &mut advanced.deception {
            add("security_advanced.deception.canary_token", &mut deception.canary_token, plain(), Form::Plain);
        }
        for feed in advanced.ip_reputation.iter_mut().flat_map(|r| r.integrations.iter_mut()) {
            let place = format!("security_advanced.ip_reputation.integrations[{}].api_key", feed.id);
            add(&place, &mut feed.api_key, feed.r#type.clone(), Form::Plain);
        }
    }
    for to in alerting.iter_mut().flat_map(|a| a.dispatchers.iter_mut()) {
        let place = format!("alerting.dispatchers[{}]", to.id);
        add(&format!("{place}.webhook_url"), &mut to.webhook_url, to.r#type.clone(), Form::Plain);
        add(&format!("{place}.telegram_bot_token"), &mut to.telegram_bot_token, to.r#type.clone(), Form::Plain);
    }
}

/// Gives an id to what a file or a caller left without, since a kept secret
/// is found by it. The same file gives the same ids.
///
/// # Errors
/// When two share one.
fn identify(config: &mut GlobalConfig) -> Result<()> {
    let feeds = config.security_advanced.iter_mut().filter_map(|a| a.ip_reputation.as_mut()).flat_map(|r| &mut r.integrations);
    name("security_advanced.ip_reputation.integrations", feeds.map(|f| (&mut f.id, format!("{}\0{}", f.r#type, f.name))))?;
    let dispatchers = config.alerting.iter_mut().flat_map(|a| &mut a.dispatchers);
    name("alerting.dispatchers", dispatchers.map(|d| (&mut d.id, format!("{}\0{}", d.r#type, d.name))))
}

fn name<'a>(list: &str, elements: impl Iterator<Item = (&'a mut String, String)>) -> Result<()> {
    let mut seen = Vec::new();
    for (at, (id, what)) in elements.enumerate() {
        if id.is_empty() {
            let of = digest(&SHA256, format!("{list}\0{at}\0{what}").as_bytes());
            *id = format!("gen-{}", HEXLOWER.encode(of.as_ref().get(..6).unwrap_or_default()));
        }
        if seen.contains(&&*id) {
            return Err(invalid(format!("{list}: two elements have the id {id:?}")));
        }
        seen.push(id);
    }
    Ok(())
}

/// A connection URL without its password. What cannot be told apart is
/// hidden whole.
fn mask_url(url: &str) -> String {
    let hidden = || PLACEHOLDER.to_owned();
    let mentions = |part: &str| part.contains('@') || part.to_ascii_lowercase().contains("password");
    let Some((scheme, rest)) = url.split_once("://") else {
        return if mentions(url) { hidden() } else { url.to_owned() };
    };
    let (authority, tail) = rest.find(['/', '?', '#']).and_then(|at| rest.split_at_checked(at)).unwrap_or((rest, ""));
    // An "@" behind the authority is a password with a raw slash in it.
    if mentions(tail) {
        return hidden();
    }
    match authority.rsplit_once('@').and_then(|(user, host)| Some((user.split_once(':')?.0, host))) {
        Some((user, host)) => format!("{scheme}://{user}:{PLACEHOLDER}@{host}{tail}"),
        None => url.to_owned(),
    }
}

/// The secrets that were references, so that saving writes the reference
/// back and not what it stood for.
#[derive(Clone, Debug, Default)]
pub struct References(Vec<Reference>);

#[derive(Clone, Debug)]
struct Reference {
    place: String,
    text: String,
    value: String,
}

impl References {
    /// The one `value` came from.
    fn of(&self, secret: &Secret<'_>) -> Option<&Reference> {
        self.0.iter().find(|r| r.place == secret.place && r.value == *secret.value)
    }

    /// Whether one is to the variable `name`.
    pub fn has(&self, name: &str) -> bool {
        self.0.iter().any(|r| r.text.trim().strip_prefix("$env:") == Some(name))
    }

    /// Whether the session key is the environment's, which then decides it.
    pub fn has_session_key(&self) -> bool {
        self.0.iter().any(|r| r.place == "auth.paseto_secret")
    }
}

/// Opens and closes the file's secrets.
#[derive(Debug, Default)]
pub struct Vault(Option<Seal>);

/// Reads a variable of the environment.
pub type Var<'a> = &'a dyn Fn(&str) -> Option<String>;

fn at(place: &str) -> impl Fn(Error) -> Error {
    move |e| Error::new(e.code, format!("{place}: {}", e.message))
}

fn resolve(text: &str, var: Var<'_>) -> Result<String> {
    let text = text.trim();
    let name = text.strip_prefix("$env:");
    let name =
        name.ok_or_else(|| invalid("this gateway reads secrets from the environment ($env:NAME) and not yet from Vault or AWS"))?;
    var(name).ok_or_else(|| invalid(format!("the environment variable {name} is not set")))
}

/// A seal under the operator's key.
///
/// # Errors
/// When the cipher refuses it.
pub fn seal(key: &str) -> Result<Seal> {
    let mut derived = [0; 32];
    derived.iter_mut().zip(digest(&SHA256, key.as_bytes()).as_ref()).for_each(|(d, s)| *d = *s);
    Seal::new(&derived)
}

impl Vault {
    /// A vault under the operator's key, if there is one.
    ///
    /// # Errors
    /// When the cipher refuses it.
    pub fn new(key: Option<&str>) -> Result<Self> {
        key.map(seal).transpose().map(Self)
    }

    /// Puts each secret's value in its place.
    ///
    /// # Errors
    /// Which one cannot be read. A gateway that started without it would be
    /// running on another configuration than the one it was given.
    pub fn open(&self, config: &mut GlobalConfig, var: Var<'_>) -> Result<References> {
        identify(config)?;
        let mut references = Vec::new();
        for secret in secrets(config) {
            let text = secret.value.clone();
            if is_reference(&text) {
                let value = resolve(&text, var).map_err(at(&secret.place))?;
                secret.value.clone_from(&value);
                references.push(Reference { place: secret.place, text, value });
            } else if text.starts_with("enc:") {
                *secret.value = self.decrypt(&text).map_err(at(&secret.place))?;
            }
        }
        Ok(References(references))
    }

    fn decrypt(&self, text: &str) -> Result<String> {
        let seal = self.0.as_ref().ok_or_else(|| invalid("it is encrypted, and GATEON_ENCRYPTION_KEY is not set"))?;
        seal.open(text).map_err(|_| invalid("it does not decrypt: is GATEON_ENCRYPTION_KEY the key it was written with?"))
    }

    /// Makes `config` what is written to the file.
    ///
    /// # Errors
    /// When a secret cannot be encrypted.
    pub fn close(&self, config: &mut GlobalConfig, references: &References) -> Result<()> {
        for secret in secrets(config).into_iter().filter(|s| !s.value.is_empty()) {
            if let Some(held) = references.of(&secret) {
                secret.value.clone_from(&held.text);
            } else if let Some(seal) = &self.0 {
                *secret.value = seal.close(secret.value).map_err(|e| Error::new(Code::INTERNAL, e.message))?;
            }
        }
        Ok(())
    }
}

/// The settings as they are shown.
pub fn show(config: &mut GlobalConfig, references: &References, can_write: bool) {
    for secret in secrets(config).into_iter().filter(|s| !s.value.is_empty()) {
        *secret.value = match references.of(&secret) {
            _ if !can_write => String::new(),
            Some(held) => held.text.clone(),
            None if secret.form == Form::Url => mask_url(secret.value),
            None => PLACEHOLDER.to_owned(),
        };
    }
}

/// Puts the stored secrets where `update` has what [`show`] showed for them,
/// and looks up new references. Only an administrator may send one: some
/// secrets are shown to others, and a reference could name any variable.
///
/// # Errors
/// Which secret cannot be kept, or looked up.
pub fn keep(
    update: &mut GlobalConfig,
    stored: &mut GlobalConfig,
    references: &References,
    var: Var<'_>,
    is_admin: bool,
) -> Result<References> {
    identify(update)?;
    let stored = secrets(stored);
    let mut kept = Vec::new();
    for secret in secrets(update) {
        let held = stored.iter().find(|s| s.place == secret.place).filter(|s| !s.value.is_empty());
        let reference = references.0.iter().find(|r| r.place == secret.place);
        if is_reference(secret.value) && reference.is_none_or(|r| r.text != *secret.value) {
            if !is_admin {
                let why = "only an administrator may name a secret by reference";
                return Err(at(&secret.place)(Error::new(Code::FORBIDDEN, why)));
            }
            let value = resolve(secret.value, var).map_err(at(&secret.place))?;
            kept.push(Reference { place: secret.place, text: std::mem::replace(secret.value, value.clone()), value });
            continue;
        }
        restore(&secret, held, reference, is_admin).map_err(at(&secret.place)).map(|value| *secret.value = value)?;
        kept.extend(reference.filter(|r| r.value == *secret.value).cloned());
    }
    Ok(References(kept))
}

/// What a secret that is no new reference is to be.
fn restore(secret: &Secret<'_>, held: Option<&Secret<'_>>, reference: Option<&Reference>, is_admin: bool) -> Result<String> {
    let given = secret.value.as_str();
    if let Some(reference) = reference.filter(|r| r.text == given) {
        // Sent elsewhere it is as if it were new.
        let is_same = is_admin || held.is_some_and(|h| h.destination == secret.destination);
        return if is_same { Ok(reference.value.clone()) } else { Err(moved()) };
    }
    if given.is_empty() && secret.form == Form::Needed {
        return Ok(held.map(|h| h.value.clone()).unwrap_or_default());
    }
    if given.starts_with("enc:") {
        return Err(invalid("a secret cannot begin with \"enc:\", which marks an encrypted one in the file"));
    }
    if !given.contains(PLACEHOLDER) {
        return Ok(given.to_owned());
    }
    let Some(held) = held else {
        return Err(invalid("the placeholder keeps a stored secret, and none is stored here; enter the value"));
    };
    let shown = if secret.form == Form::Url { mask_url(held.value) } else { PLACEHOLDER.to_owned() };
    if shown != given {
        return Err(if secret.form == Form::Url {
            moved()
        } else {
            invalid("the value has the placeholder in it and is not it; send the placeholder alone, or a whole new value")
        });
    }
    if held.destination == secret.destination { Ok(held.value.clone()) } else { Err(moved()) }
}

fn moved() -> Error {
    invalid("the stored secret is kept only for the destination it was entered for, and this changes it; enter the secret again")
}

#[cfg(test)]
mod tests {
    use gateon_proto::v1;

    use super::*;

    const WEB: &str = "https://hooks.example/T0/secret";

    fn var(name: &str) -> Option<String> {
        (name == "TOKEN").then(|| "from-outside".into())
    }

    fn stored() -> GlobalConfig {
        let mut config = GlobalConfig::default();
        let auth = config.auth.get_or_insert_default();
        auth.paseto_secret = "key".into();
        auth.database_url = "postgres://ann:hunter2@db/g?sslmode=disable".into();
        config.redis = Some(v1::RedisConfig { addr: "cache:6379".into(), password: "hunter2".into(), ..Default::default() });
        config.cloudflare = Some(v1::CloudflareConfig { api_token: "$env:TOKEN".into(), ..Default::default() });
        let url = "https://hub.example:7880/in".into();
        config.wardeon = Some(v1::WardeonConfig { enabled: true, url, token: "to-the-hub".into(), ..Default::default() });
        config.alerting.get_or_insert_default().dispatchers = vec![
            v1::AlertDispatcher { r#type: "slack".into(), webhook_url: WEB.into(), ..Default::default() },
            v1::AlertDispatcher { id: "b".into(), webhook_url: "https://b.example".into(), ..Default::default() },
        ];
        config
    }

    #[test]
    fn what_is_shown_has_no_secret_and_is_taken_back() -> Result<()> {
        let mut stored = stored();
        let references = Vault(None).open(&mut stored, &var)?;
        assert!(stored.cloudflare.as_ref().is_some_and(|c| c.api_token == "from-outside"));
        let mut shown = stored.clone();
        show(&mut shown, &references, true);
        let text = format!("{shown:?}");
        for secret in ["hunter2", "from-outside", "T0/secret", "to-the-hub", "\"key\""] {
            assert!(!text.contains(secret), "{secret} is in {text}");
        }
        assert!(
            text.contains("postgres://ann:__gateon_redacted__@db/g?sslmode=disable") && text.contains("$env:TOKEN"),
            "{text}"
        );
        for is_admin in [true, false] {
            let mut back = shown.clone();
            let kept = keep(&mut back, &mut stored.clone(), &references, &var, is_admin)?;
            assert_eq!(back, stored);
            assert_eq!(kept.0.len(), 1);
        }
        let mut shown = stored.clone();
        show(&mut shown, &references, false);
        assert!(secrets(&mut shown).iter().all(|s| s.value.is_empty()));
        Ok(())
    }

    #[test]
    fn a_kept_secret_goes_where_it_went() -> Result<()> {
        let mut stored = stored();
        let references = Vault(None).open(&mut stored, &var)?;
        let attempt = |change: fn(&mut GlobalConfig), is_admin: bool| {
            let mut update = stored.clone();
            show(&mut update, &references, true);
            change(&mut update);
            keep(&mut update, &mut stored.clone(), &references, &var, is_admin).map(|_| update)
        };
        let refused: [fn(&mut GlobalConfig); 10] = [
            |c| c.wardeon.get_or_insert_default().url = "https://hub.example:7881/in".into(),
            |c| c.redis.get_or_insert_default().addr = "evil:6379".into(),
            |c| c.auth.get_or_insert_default().database_url = "postgres://ann:__gateon_redacted__@evil/g".into(),
            |c| c.alerting.get_or_insert_default().dispatchers.iter_mut().for_each(|d| d.id = "new".into()),
            |c| c.alerting.get_or_insert_default().dispatchers.iter_mut().for_each(|d| d.r#type = "other".into()),
            |c| c.ha.get_or_insert_default().auth_pass = PLACEHOLDER.into(),
            |c| c.redis.get_or_insert_default().password = format!("x{PLACEHOLDER}"),
            |c| c.redis.get_or_insert_default().password = "enc:AAAA".into(),
            |c| c.redis.get_or_insert_default().password = "$env:NOT_SET".into(),
            |c| c.redis.get_or_insert_default().password = "$vault:secret/x".into(),
        ];
        for (at, change) in refused.into_iter().enumerate() {
            assert!(attempt(change, true).is_err(), "{at}");
        }
        let by_reference: fn(&mut GlobalConfig) = |c| c.redis.get_or_insert_default().password = "$env:TOKEN".into();
        assert!(attempt(by_reference, false).is_err_and(|e| e.code == Code::FORBIDDEN));
        assert!(attempt(by_reference, true)?.redis.is_some_and(|r| r.password == "from-outside"));
        let elsewhere: fn(&mut GlobalConfig) =
            |c| c.wardeon.get_or_insert_default().url = "https://Hub.example:7880/other".into();
        assert!(attempt(elsewhere, true)?.wardeon.is_some_and(|w| w.token == "to-the-hub"));
        let emptied = attempt(
            |c| {
                c.auth.get_or_insert_default().paseto_secret.clear();
                c.redis.get_or_insert_default().password.clear();
            },
            true,
        )?;
        assert!(emptied.auth.is_some_and(|a| a.paseto_secret == "key") && emptied.redis.is_some_and(|r| r.password.is_empty()));
        Ok(())
    }

    #[test]
    fn a_url_shows_everything_but_its_password() {
        for (url, shown) in [
            ("postgres://db/g", "postgres://db/g"),
            ("postgres://ann@db/g", "postgres://ann@db/g"),
            ("postgres://ann:p@ss@db/g", "postgres://ann:__gateon_redacted__@db/g"),
            ("postgres://ann:p/w@db/g", PLACEHOLDER),
            ("postgres://db/g?password=x", PLACEHOLDER),
            ("host=db password=x", PLACEHOLDER),
            ("gateon.db", "gateon.db"),
        ] {
            assert_eq!(mask_url(url), shown, "{url}");
        }
    }
}
