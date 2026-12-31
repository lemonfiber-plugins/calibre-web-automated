//! What `media.serve` asks that Calibre-Web-Automated has no equivalent of, and why.

use lemonfiber_contract::capabilities::media::serve;
use lemonfiber_contract::Reasoned;

pub(super) const NO_MEMBERS: &str =
    "Calibre-Web-Automated speaks for none of the household's accounts, so nothing is asked for one";

const NO_DEVICES: &str = "Calibre-Web-Automated opens and ends no device's session for lemonfiber";

const NO_PLAYING: &str = "Calibre-Web-Automated plays nothing: what it holds is read";

const NO_KINDS: &str = "Calibre-Web-Automated holds neither films nor series";

const NO_REFRESH: &str = "Calibre-Web-Automated looks over its library as a whole, never one item";

const NO_KEYS: &str = "Calibre-Web-Automated holds no keys an app is given";

const NO_OUTSIDE: &str =
    "Calibre-Web-Automated holds its own accounts, and no outside service holds them";

const NO_PROXIES: &str =
    "Calibre-Web-Automated holds no list of addresses trusted to name the client";

const NO_ORIGINS: &str =
    "Calibre-Web-Automated holds no list of origins a browser may read it from";

const NO_RESTART: &str = "Calibre-Web-Automated is not asked to start again by this adapter";

const NO_GUARD: &str = "Calibre-Web-Automated serves no member through a guard of lemonfiber's";

const NO_TLS: &str = "Calibre-Web-Automated serves no internal TLS port";

const NO_LIBRARIES: &str =
    "Calibre-Web-Automated reads the one Calibre library its configuration names";

const NO_EVENTS: &str = "Calibre-Web-Automated tells nobody what it adds or what goes wrong";

const NO_LIVE_TV: &str = "Calibre-Web-Automated has no live TV";

/// Each operation of `media.serve` this adapter refuses whatever is asked.
pub(crate) const WITHHELD: &[Reasoned] = &[
    Reasoned {
        operation: serve::signed_in::OPERATION,
        why: NO_MEMBERS,
    },
    Reasoned {
        operation: serve::part_way::OPERATION,
        why: NO_MEMBERS,
    },
    Reasoned {
        operation: serve::progressed::OPERATION,
        why: NO_MEMBERS,
    },
    Reasoned {
        operation: serve::sign_out::OPERATION,
        why: NO_DEVICES,
    },
    Reasoned {
        operation: serve::approve_code::OPERATION,
        why: NO_DEVICES,
    },
    Reasoned {
        operation: serve::playing::OPERATION,
        why: NO_PLAYING,
    },
    Reasoned {
        operation: serve::series_held::OPERATION,
        why: NO_KINDS,
    },
    Reasoned {
        operation: serve::refresh::OPERATION,
        why: NO_REFRESH,
    },
    Reasoned {
        operation: serve::filed_as::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::mint::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::dated::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::answers_to::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::revoke::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::astray::OPERATION,
        why: NO_KEYS,
    },
    Reasoned {
        operation: serve::account::OPERATION,
        why: NO_OUTSIDE,
    },
    Reasoned {
        operation: serve::listed_as::OPERATION,
        why: NO_OUTSIDE,
    },
    Reasoned {
        operation: serve::known_proxies::OPERATION,
        why: NO_PROXIES,
    },
    Reasoned {
        operation: serve::trust_only::OPERATION,
        why: NO_PROXIES,
    },
    Reasoned {
        operation: serve::allowed_origins::OPERATION,
        why: NO_ORIGINS,
    },
    Reasoned {
        operation: serve::allow_only::OPERATION,
        why: NO_ORIGINS,
    },
    Reasoned {
        operation: serve::allow_origins::OPERATION,
        why: NO_ORIGINS,
    },
    Reasoned {
        operation: serve::restart::OPERATION,
        why: NO_RESTART,
    },
    Reasoned {
        operation: serve::declared::OPERATION,
        why: NO_GUARD,
    },
    Reasoned {
        operation: serve::serve_tls::OPERATION,
        why: NO_TLS,
    },
    Reasoned {
        operation: serve::furnish::OPERATION,
        why: NO_LIBRARIES,
    },
    Reasoned {
        operation: serve::events::OPERATION,
        why: NO_EVENTS,
    },
    Reasoned {
        operation: serve::channels::OPERATION,
        why: NO_LIVE_TV,
    },
    Reasoned {
        operation: serve::guide::OPERATION,
        why: NO_LIVE_TV,
    },
    Reasoned {
        operation: serve::tune::OPERATION,
        why: NO_LIVE_TV,
    },
    Reasoned {
        operation: serve::untune::OPERATION,
        why: NO_LIVE_TV,
    },
];
