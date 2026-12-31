//! Who holds Calibre-Web-Automated's administrator, and claiming it. A fresh one signs its
//! administrator in with the name and password its project publishes, so anybody can take
//! it: claiming it renames that administrator and gives it the password lemonfiber minted.

use async_trait::async_trait;
use lemonfiber_adapter_kit::credential::Account;
use lemonfiber_adapter_kit::endpoint::form_encoded;
use lemonfiber_contract::capabilities::owner::claim;
use lemonfiber_contract::Reasoned;
use lemonfiber_ports::http::Method;
use lemonfiber_ports::service::{Claim, Failure, Owner, Ownership, Unheld};
use serde::Deserialize;

use super::form::{self, Field};
use super::{presenting, signed_out, CalibreWebAutomated, Carried, CSRF};

/// The administrator a fresh Calibre-Web-Automated is made with.
pub(super) const PUBLISHED_NAME: &str = "admin";

/// The password that administrator signs in with until somebody changes it.
pub(super) const PUBLISHED_PASSWORD: &str = "admin123";

const NOT_TAKEN: &str = "Calibre-Web-Automated would not take the administrator lemonfiber minted";

/// Each reason its profile page gives for changing nothing.
const REASONS: &[&str] = &[
    "Password doesn't comply with password validation rules",
    "This username is already taken",
    "Found an existing account for this Email address",
    "An account already exists for this Email",
    "Invalid Email address format",
    "Email can't be empty and has to be a valid Email",
];

const NOT_SIGNED_IN: &str =
    "Calibre-Web-Automated took the administrator lemonfiber minted and does not sign it in";

/// Each operation of `owner.claim` this adapter refuses whatever is asked.
pub(crate) const WITHHELD: &[Reasoned] = &[
    Reasoned {
        operation: claim::claimed_by::OPERATION,
        why: CLAIMED_ITSELF,
    },
    Reasoned {
        operation: claim::opt_out::OPERATION,
        why: CLAIMED_ITSELF,
    },
];

const NOT_ALLOWED: u16 = 403;

const PROFILE: &str = "/me";

const PROFILE_FORM: &str = "name=\"password\"";

const USERS: &str = "/ajax/listusers";

const CLAIMED_ITSELF: &str = "Calibre-Web-Automated is claimed with the administrator lemonfiber minted for this plugin, which no outside service holds";

const USERS_MOST: &str = "100";

const SIDEBAR: &str = "/ajax/editlistusers/sidebar_view";

const SHOWN: &str = "show_";

const SHOWN_AT_RANDOM: &str = "Show_detail_random";

const AT_RANDOM: u32 = 1;

const SIDEBAR_BITS: u32 = 18;

#[derive(Deserialize)]
struct Users {
    rows: Vec<User>,
}

#[derive(Deserialize)]
struct User {
    id: u64,
    name: String,
    #[serde(default)]
    sidebar_view: u32,
}

/// The sidebar views `fields` would leave ticked.
pub(super) fn shown(fields: &[Field]) -> u32 {
    fields
        .iter()
        .filter_map(|(name, _)| {
            if name == SHOWN_AT_RANDOM {
                return Some(AT_RANDOM);
            }
            name.strip_prefix(SHOWN)?.parse::<u32>().ok()
        })
        .fold(0, |shown, view| shown | view)
}

/// The views `before` held that a profile posting only `shown` takes away.
pub(super) fn taken(before: u32, shown: u32) -> Vec<u32> {
    (0..SIDEBAR_BITS)
        .map(|bit| 1 << bit)
        .filter(|view| before & view != 0 && shown & view == 0)
        .collect()
}

/// Who holds Calibre-Web-Automated.
enum Standing {
    /// Nobody: the published administrator signs in, on this session.
    Open(String),
    /// Somebody, us among them.
    Held(Owner),
}

/// Whether this is the account the project publishes, which holds the part for nobody. Its
/// name is told apart as Calibre-Web-Automated does, by no letter's case.
fn known_to_all(account: &Account) -> bool {
    account.username.trim().eq_ignore_ascii_case(PUBLISHED_NAME)
        && account.password == PUBLISHED_PASSWORD
}

/// The account the project publishes.
fn known() -> Account {
    Account {
        username: PUBLISHED_NAME.to_owned(),
        password: PUBLISHED_PASSWORD.to_owned(),
    }
}

impl CalibreWebAutomated {
    async fn published(&self, session: &str) -> Result<User, Failure> {
        let response = self
            .endpoint
            .send(&self.request(
                Method::Get,
                &format!(
                    "{USERS}?{}",
                    form_encoded(&[
                        ("offset", "0"),
                        ("limit", USERS_MOST),
                        ("search", PUBLISHED_NAME)
                    ])
                ),
                Carried {
                    session: Some(session),
                    ..Carried::default()
                },
            ))
            .await?;
        let users: Users = self.endpoint.decode(
            &response,
            "the accounts Calibre-Web-Automated holds could not be read",
        )?;
        users
            .rows
            .into_iter()
            .find(|user| user.name.eq_ignore_ascii_case(PUBLISHED_NAME))
            .ok_or_else(|| {
                self.endpoint.refused_itself(
                    "Calibre-Web-Automated holds no account under its published name",
                )
            })
    }

    /// Whether the account `session` is held by administers Calibre-Web-Automated, by
    /// whether it is let into the list of accounts, or nothing where the session has ended.
    async fn administers(&self, session: &str) -> Result<Option<bool>, Failure> {
        let response = self
            .endpoint
            .send(&self.request(
                Method::Get,
                &format!(
                    "{USERS}?{}",
                    form_encoded(&[("offset", "0"), ("limit", "1")])
                ),
                Carried {
                    session: Some(session),
                    ..Carried::default()
                },
            ))
            .await?;
        if signed_out(&response) {
            return Ok(None);
        }
        if response.status == NOT_ALLOWED {
            return Ok(Some(false));
        }
        self.endpoint.expect_success(&response)?;
        Ok(Some(true))
    }

    /// Whether `account` administers Calibre-Web-Automated, on a new session each time: one opened
    /// before its password was changed outlives that change, and says nothing of the password held
    /// now.
    async fn is_administrator(&self, account: &Account) -> Result<bool, Failure> {
        self.session.end().await;
        let session = self.session_of(account, None).await?;
        self.administers(&session).await?.ok_or_else(|| {
            self.endpoint
                .refused_itself("Calibre-Web-Automated opened a session it does not take")
        })
    }

    /// Who holds Calibre-Web-Automated, with the published administrator's session where
    /// nobody does.
    async fn standing(&self, account: &Account) -> Result<Standing, Failure> {
        if !known_to_all(account) {
            match self.is_administrator(account).await {
                Ok(true) => return Ok(Standing::Held(Owner::Ours)),
                Ok(false) => return Ok(Standing::Held(Owner::Theirs)),
                Err(failure) if failure.is_unauthorised() => {}
                Err(failure) => return Err(failure),
            }
        }
        match self.signing_in(&known()).await {
            Ok(session) => Ok(Standing::Open(session)),
            Err(failure) if failure.is_unauthorised() => Ok(Standing::Held(Owner::Theirs)),
            Err(failure) => Err(failure),
        }
    }

    /// Give the administrator signed in on `session` the name and password of `account`, in the one
    /// change its profile makes, then tick again the views that change took away.
    async fn renamed(&self, session: &str, account: &Account) -> Result<(), Failure> {
        let before = self.published(session).await?;
        let signed_in = |form| Carried {
            form,
            session: Some(session),
            csrf: None,
        };
        let page = self
            .endpoint
            .send(&self.request(Method::Get, PROFILE, signed_in(None)))
            .await?;
        self.endpoint.expect_success(&page)?;
        let mut fields = form::fields(&page.body, PROFILE_FORM).ok_or_else(|| {
            self.endpoint.refused_itself(
                "Calibre-Web-Automated's profile page carries no form to change it with",
            )
        })?;
        let token = form::value(&fields, CSRF).ok_or_else(|| {
            self.endpoint
                .refused_itself("Calibre-Web-Automated's profile form carries no token")
        })?;
        for (field, value) in &mut fields {
            if field == "name" {
                account.username.clone_into(value);
            } else if field == "password" {
                account.password.clone_into(value);
            }
        }
        let posted: Vec<(&str, &str)> = fields
            .iter()
            .map(|(field, value)| (field.as_str(), value.as_str()))
            .collect();
        let answer = self
            .endpoint
            .hand(&self.request(
                Method::Post,
                PROFILE,
                signed_in(Some(form_encoded(&posted))),
            ))
            .await?;
        self.endpoint.expect_success(&answer)?;
        if let Some(said) = form::refusal(&answer.body) {
            return Err(self.endpoint.refused_for(NOT_TAKEN, &said, REASONS));
        }
        self.signing.given(&presenting(account));
        let pk = before.id.to_string();
        for view in taken(before.sidebar_view, shown(&fields)) {
            let asked = form_encoded(&[
                ("pk", &pk),
                ("field_index", &view.to_string()),
                ("value", "true"),
            ]);
            let response = self
                .endpoint
                .send(&self.request(
                    Method::Post,
                    SIDEBAR,
                    Carried {
                        form: Some(asked),
                        session: Some(session),
                        csrf: Some(&token),
                    },
                ))
                .await?;
            self.endpoint.expect_success(&response)?;
        }
        Ok(())
    }
}

#[async_trait]
impl Ownership for CalibreWebAutomated {
    async fn owner(&self) -> Result<Owner, Failure> {
        Ok(match self.standing(&self.minted()?).await? {
            Standing::Open(_) => Owner::Open,
            Standing::Held(owner) => owner,
        })
    }

    async fn claim(&self) -> Result<Claim, Failure> {
        let account = self.minted()?;
        let session = match self.standing(&account).await? {
            Standing::Open(session) => session,
            Standing::Held(owner) => return Ok(Claim::Held(owner)),
        };
        if known_to_all(&account) {
            return Err(self.endpoint.refused_itself(
                "the administrator to claim Calibre-Web-Automated with is the one its project publishes",
            ));
        }
        self.renamed(&session, &account).await?;
        self.session_of(&account, None).await.map_err(|failure| {
            if failure.is_unauthorised() {
                self.endpoint.refused_itself(NOT_SIGNED_IN)
            } else {
                failure
            }
        })?;
        Ok(Claim::Held(Owner::Ours))
    }

    async fn claimed_by(&self) -> Result<Option<String>, Failure> {
        Err(Failure::withheld())
    }

    async fn opt_out(&self) -> Result<Vec<Unheld>, Failure> {
        Err(Failure::withheld())
    }
}
