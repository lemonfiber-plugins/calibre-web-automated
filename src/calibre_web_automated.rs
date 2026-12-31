//! Calibre-Web-Automated, the ebook library, asked through its own web application as the
//! administrator lemonfiber minted for this adapter, signed in with a session.

use std::sync::Arc;
use std::time::Duration;

use lemonfiber_adapter_kit::credential::{Account, AccountHolding};
use lemonfiber_adapter_kit::endpoint::{form_encoded, Endpoint};
use lemonfiber_adapter_kit::guarding::own;
use lemonfiber_adapter_kit::presented;
use lemonfiber_adapter_kit::signing::{CountedBy, Held, Judged, Limits, Session, Signing};
use lemonfiber_ports::http::{Fetched, Http, Method, Request, Response};
use lemonfiber_ports::service::Failure;

mod form;
pub(crate) mod owning;
mod screening;
mod serving;
pub(crate) mod withholding;

/// What every failure is blamed on.
pub const SERVICE: &str = "calibre-web-automated";

const LOGIN: &str = "/login";

const SESSION: &str = "session";

const SET_COOKIE: &str = "set-cookie";

const COOKIE: &str = "Cookie";

const LOCATION: &str = "location";

const CONTENT_TYPE: &str = "Content-Type";

const FORM: &str = "application/x-www-form-urlencoded";

const CSRF: &str = "csrf_token";

const SIGN_IN_FORM: &str = "name=\"username\"";

const SIGNED_IN: u16 = 302;

const TOO_OFTEN: u16 = 429;

/// What its sign-in page says of an account it does not take.
const WRONG: &str = "Wrong Username or Password";

/// What its sign-in page says where a name was tried too often, whatever the password.
const SHUT: &str = "Please wait one minute before next login";

const NO_ADMIN: &str =
    "this adapter could not read the administrator lemonfiber keeps for Calibre-Web-Automated in upstream.json";

const UNTOLD: &str = "Calibre-Web-Automated did not say whether it takes the account it was handed";

/// How often Calibre-Web-Automated is signed in to wrongly at most. It lets a name be tried three
/// times a minute and forty times a day, from any address, and forgets each try of a name it signs
/// in: most of them are left to the household.
const LIMITS: Limits = Limits {
    shuts_out_at: 10,
    counted_by: CountedBy::Account,
    counts_for: Some(Duration::from_secs(24 * 60 * 60)),
    forgets_once_taken: true,
    at_once: 1,
    shut_for: Duration::from_secs(60),
    rates: &[],
};

/// A client for one Calibre-Web-Automated, signed in as the administrator `account`
/// supplies, holding the session it opened until Calibre-Web-Automated ends it.
pub struct CalibreWebAutomated {
    http: Arc<dyn Http>,
    endpoint: Endpoint,
    account: Arc<dyn AccountHolding>,
    signing: Signing,
    session: Session<String>,
}

/// What presenting an account to Calibre-Web-Automated came to.
enum Presented {
    /// It signed the account in, on this session.
    SignedIn(String),
    /// It does not take the account.
    Refused,
    /// It takes nobody under that name for now, whatever the password.
    Shut,
    /// It said nothing of the account.
    Untold,
}

/// What a request carries besides its method and path.
#[derive(Default)]
struct Carried<'a> {
    form: Option<String>,
    session: Option<&'a str>,
    csrf: Option<&'a str>,
}

impl CalibreWebAutomated {
    /// The Calibre-Web-Automated reached at `base` over `http`, signed in as the
    /// administrator `account` supplies.
    #[must_use]
    pub fn new(
        http: Arc<dyn Http>,
        base: impl Into<String>,
        account: Arc<dyn AccountHolding>,
    ) -> Self {
        Self {
            endpoint: Endpoint::new(Arc::clone(&http), base, SERVICE),
            http,
            account,
            signing: Signing::new(LIMITS),
            session: Session::default(),
        }
    }

    /// Whether Calibre-Web-Automated serves its sign-in page, which it serves to anybody. Where it
    /// does not answer, it may have been started again since, and an account it refused is presented
    /// to it once more.
    pub async fn answers(&self) -> bool {
        let answer = self
            .endpoint
            .send(&self.request(Method::Get, LOGIN, Carried::default()))
            .await;
        if answer.is_err() {
            self.signing.away();
        }
        answer.is_ok_and(|response| response.is_success())
    }

    fn minted(&self) -> Result<Account, Failure> {
        self.account
            .account()
            .map_err(|_| self.endpoint.refused_itself(NO_ADMIN))
    }

    fn request(&self, method: Method, path: &str, carried: Carried<'_>) -> Request {
        let mut headers = Vec::new();
        if let Some(session) = carried.session {
            headers.push((COOKIE.to_owned(), format!("{SESSION}={session}")));
        }
        if let Some(token) = carried.csrf {
            headers.push((form::CSRF_HEADER.to_owned(), token.to_owned()));
        }
        if carried.form.is_some() {
            headers.push((CONTENT_TYPE.to_owned(), FORM.to_owned()));
        }
        Request {
            method,
            url: self.endpoint.url(path),
            headers,
            body: carried.form,
            pinned: None,
            deadline: None,
        }
    }

    /// What Calibre-Web-Automated makes of `account`, handed to it through its sign-in page.
    async fn handing(&self, account: &Account) -> Result<Presented, Failure> {
        let page = self
            .endpoint
            .send(&self.request(Method::Get, LOGIN, Carried::default()))
            .await?;
        self.endpoint.expect_success(&page)?;
        let opened = session_in(&page.headers).ok_or_else(|| {
            self.endpoint
                .refused_itself("Calibre-Web-Automated opened no session to sign in with")
        })?;
        let token = form::fields(&page.body, SIGN_IN_FORM)
            .and_then(|fields| form::value(&fields, CSRF))
            .ok_or_else(|| {
                self.endpoint.refused_itself(
                    "Calibre-Web-Automated's sign-in page carries no token to sign in with",
                )
            })?;
        let asked = form_encoded(&[
            (CSRF, &token),
            ("username", &account.username),
            ("password", &account.password),
            ("next", "/"),
        ]);
        let answer = self
            .endpoint
            .hand(&self.request(
                Method::Post,
                LOGIN,
                Carried {
                    form: Some(asked),
                    session: Some(&opened),
                    csrf: None,
                },
            ))
            .await?;
        if signed_out(&answer) {
            return Ok(Presented::Refused);
        }
        if answer.status == SIGNED_IN {
            let session = session_in(&answer.headers).unwrap_or(opened);
            return Ok(Presented::SignedIn(session));
        }
        if answer.status == TOO_OFTEN {
            return Ok(Presented::Shut);
        }
        self.endpoint.expect_success(&answer)?;
        Ok(match form::refusal(&answer.body).as_deref() {
            Some(WRONG) => Presented::Refused,
            Some(SHUT) => Presented::Shut,
            _ => Presented::Untold,
        })
    }

    /// The session Calibre-Web-Automated opens for `account`.
    async fn signing_in(&self, account: &Account) -> Result<String, Failure> {
        let presented = self
            .signing
            .presenting(&presenting(account), self.handing(account), judged)
            .await
            .map_err(|held| self.endpoint.held(held))??;
        match presented {
            Presented::SignedIn(session) => Ok(session),
            Presented::Refused => Err(self.endpoint.unauthorised()),
            Presented::Shut => Err(self.endpoint.held(Held::Shut)),
            Presented::Untold => Err(self.endpoint.refused_itself(UNTOLD)),
        }
    }

    /// The session held for `account`, or a new one where that is `stale` or there is none.
    async fn session_of(
        &self,
        account: &Account,
        stale: Option<&String>,
    ) -> Result<String, Failure> {
        self.session
            .open(&presenting(account), stale, self.signing_in(account))
            .await
    }

    /// The session of the administrator held now, as [`Self::session_of`].
    async fn session(&self, stale: Option<&String>) -> Result<String, Failure> {
        self.session_of(&self.minted()?, stale).await
    }

    async fn signed_in(
        &self,
        method: Method,
        path: &str,
        form: Option<String>,
    ) -> Result<Response, Failure> {
        let session = self.session(None).await?;
        let carried = |session| Carried {
            form: form.clone(),
            session: Some(session),
            csrf: None,
        };
        let response = self
            .endpoint
            .send(&self.request(method, path, carried(&session)))
            .await?;
        if !signed_out(&response) {
            return Ok(response);
        }
        let session = self.session(Some(&session)).await?;
        self.endpoint
            .send(&self.request(method, path, carried(&session)))
            .await
    }

    async fn read<T: serde::de::DeserializeOwned>(
        &self,
        path: &str,
        what: &str,
    ) -> Result<T, Failure> {
        let response = self.signed_in(Method::Get, path, None).await?;
        self.endpoint.decode(&response, what)
    }

    async fn fetched_signed_in(&self, path: &str, most: usize) -> Result<Fetched, Failure> {
        let session = self.session(None).await?;
        let fetched = self.fetched(path, &session, most).await?;
        if !fetched_signed_out(&fetched) {
            return Ok(fetched);
        }
        let session = self.session(Some(&session)).await?;
        self.fetched(path, &session, most).await
    }

    async fn fetched(&self, path: &str, session: &str, most: usize) -> Result<Fetched, Failure> {
        presented(session);
        let carried = Carried {
            session: Some(session),
            ..Carried::default()
        };
        self.http
            .fetch(&self.request(Method::Get, path, carried), most)
            .await
            .map_err(|_| Failure::Unavailable {
                service: SERVICE.to_owned(),
            })
    }

    fn unsupported(why: &'static str) -> Failure {
        Failure::Unsupported {
            service: SERVICE.to_owned(),
            detail: own(why),
            behind: None,
        }
    }
}

fn presenting(account: &Account) -> [&str; 2] {
    [&account.username, &account.password]
}

/// What came of presenting an account says of it.
fn judged(outcome: &Result<Presented, Failure>) -> Judged {
    match outcome {
        Ok(Presented::SignedIn(_)) => Judged::Taken,
        Ok(Presented::Refused) => Judged::Refused,
        Ok(Presented::Shut) => Judged::Shut,
        Err(Failure::Unavailable { .. }) => Judged::Away,
        Ok(Presented::Untold) | Err(_) => Judged::Nothing,
    }
}

/// The session a response sets, where it sets one that is not empty.
fn session_in(headers: &[(String, String)]) -> Option<String> {
    headers
        .iter()
        .filter(|(name, _)| name.eq_ignore_ascii_case(SET_COOKIE))
        .filter_map(|(_, cookie)| cookie.split(';').next())
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, value)| *name == SESSION && !value.is_empty())
        .map(|(_, value)| value.to_owned())
}

fn sent_to_sign_in(status: u16, headers: &[(String, String)]) -> bool {
    status == SIGNED_IN
        && headers
            .iter()
            .any(|(name, value)| name.eq_ignore_ascii_case(LOCATION) && value.contains(LOGIN))
}

/// Whether Calibre-Web-Automated sent the request to its sign-in page.
fn signed_out(response: &Response) -> bool {
    sent_to_sign_in(response.status, &response.headers)
}

fn fetched_signed_out(fetched: &Fetched) -> bool {
    sent_to_sign_in(fetched.status, &fetched.headers)
}

#[cfg(test)]
mod tests;
