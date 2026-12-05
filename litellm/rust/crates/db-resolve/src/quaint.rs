//! The url quaint connects with, for a url that spells TLS in libpq's format. quaint is the connector inside
//! Prisma's Rust engines, so its format is what the Prisma client and CLI read. It reads only
//! `sslmode=disable|prefer|require`, takes its CA from `sslcert` and verifies only under `sslaccept=strict`,
//! so it drops libpq's `sslrootcert` and reads `verify-ca` and `verify-full` as `prefer`.

use std::fmt;

use percent_encoding::{AsciiSet, utf8_percent_encode};
use url::{Host, Url};

use crate::{
    database_url::{DatabaseUrl, UNRESERVED},
    location::DEFAULT_PORT,
    query::{Key, SslModeText},
    tls::SslAccept,
};

const QUOTE_PLUS: &AsciiSet = &UNRESERVED.remove(b' ');

/// A CA file a rewrite moves from `sslrootcert` to `sslcert`, and the server it is for.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RootCert {
    pub path: String,
    pub host: String,
    pub port: u16,
}

/// A url rewritten into the TLS keys quaint reads, before the host pins its CAs. `root_certs` are the CAs a
/// host may narrow down before handing them to quaint, which loads one certificate from `sslcert`.
pub struct Unpinned {
    head: String,
    kept: Vec<(String, String)>,
    added: Vec<(String, String)>,
    fragment: Option<String>,
    pub root_certs: Vec<RootCert>,
}

impl Unpinned {
    /// One `sslcert` per entry of `root_certs`, as the host resolved it.
    pub fn pin(self, sslcerts: Vec<String>) -> ConnectOptions {
        let sslcerts = sslcerts
            .into_iter()
            .map(|path| (Key::Sslcert.to_string(), path));
        ConnectOptions {
            head: self.head,
            query: self
                .kept
                .into_iter()
                .chain(sslcerts)
                .chain(self.added)
                .collect(),
            fragment: self.fragment,
        }
    }
}

/// What quaint connects with, rendered as its url by `Display`.
pub struct ConnectOptions {
    head: String,
    query: Vec<(String, String)>,
    fragment: Option<String>,
}

impl fmt::Display for ConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let query: Vec<String> = self
            .query
            .iter()
            .map(|(name, value)| format!("{}={}", quote_plus(name), quote_plus(value)))
            .collect();
        write!(formatter, "{}?{}", self.head, query.join("&"))?;
        match &self.fragment {
            Some(fragment) => write!(formatter, "#{fragment}"),
            None => Ok(()),
        }
    }
}

/// `None` when the url asks for no libpq verification. Otherwise every `verify-*` mode becomes `require`,
/// every `sslrootcert` becomes an `sslcert` unless the url pins one, and `sslaccept=strict` is added unless
/// the url pins an `sslaccept`. quaint has no chain-only check, so `verify-ca` checks the hostname too.
/// Every other key is kept as it is.
pub fn connect_options(url: &str) -> Option<Unpinned> {
    let url = DatabaseUrl::parse(url);
    let query = url.query?;
    let names = |key: Key| query.pairs().any(|(name, _)| name.parse() == Ok(key));
    if !query.pairs().any(|pair| libpq_check(pair).is_some()) && !names(Key::Sslrootcert) {
        return None;
    }
    let (host, port) = server(&url.head);
    let root_certs = query
        .pairs()
        .filter(|(name, _)| name.parse() == Ok(Key::Sslrootcert) && !names(Key::Sslcert))
        .map(|(_, path)| RootCert {
            path: path.to_owned(),
            host: host.clone(),
            port,
        })
        .collect();
    let added = (!names(Key::Sslaccept))
        .then(|| {
            (
                Key::Sslaccept.to_string(),
                <&str>::from(SslAccept::Strict).to_owned(),
            )
        })
        .into_iter()
        .collect();
    let kept = query
        .pairs()
        .filter(|(name, _)| name.parse() != Ok(Key::Sslrootcert))
        .map(|(name, value)| match libpq_check((name, value)) {
            Some(_) => (
                Key::Sslmode.to_string(),
                <&str>::from(SslModeText::Require).to_owned(),
            ),
            None => (name.to_owned(), value.to_owned()),
        })
        .collect();
    Some(Unpinned {
        head: url.head,
        kept,
        added,
        fragment: url.fragment,
        root_certs,
    })
}

/// The verifying mode an `sslmode` pair spells, which only libpq reads as one.
fn libpq_check((name, value): (&str, &str)) -> Option<SslModeText> {
    let mode = (name.parse() == Ok(Key::Sslmode))
        .then(|| value.parse().ok())
        .flatten()?;
    matches!(mode, SslModeText::VerifyCa | SslModeText::VerifyFull).then_some(mode)
}

/// Python's `urllib.parse.quote_plus(text, safe="")`, which `urlencode` applies to each key and value.
fn quote_plus(text: &str) -> String {
    utf8_percent_encode(text, QUOTE_PLUS)
        .to_string()
        .replace(' ', "+")
}

/// The host and port in a url's head, which is the url up to its query.
fn server(head: &str) -> (String, u16) {
    let parsed = Url::parse(head).ok();
    let host = parsed.as_ref().and_then(Url::host).map(|host| match host {
        Host::Ipv6(address) => address.to_string(),
        other => other.to_string().to_lowercase(),
    });
    let port = parsed.as_ref().and_then(Url::port).unwrap_or(DEFAULT_PORT);
    (host.unwrap_or_default(), port)
}

#[cfg(test)]
mod tests {
    use rstest::rstest;
    use url::{Url, form_urlencoded};

    use super::{RootCert, connect_options};
    use crate::{
        query::Query,
        tls::{Check, Tls, Verify},
    };

    const BASE: &str = "postgresql://u@db.example.com:6543/litellm";

    fn tls(url: &str) -> Tls {
        Tls::read(&Query::from_url(&Url::parse(url).unwrap()))
    }

    fn quaint_checks_the_host_too(tls: Tls) -> Tls {
        match tls {
            Tls::Off => Tls::Off,
            Tls::On { when, verify } => Tls::On {
                when,
                verify: verify.map(|verify| Verify {
                    check: Check::ChainAndHost,
                    ..verify
                }),
            },
        }
    }

    #[rstest]
    #[case::no_query("")]
    #[case::no_tls("?connection_limit=5")]
    #[case::quaint_strict("?sslmode=require&sslcert=/ca.pem&sslaccept=strict")]
    #[case::a_mode_spelled_in_another_case("?sslmode=VERIFY-FULL")]
    #[case::a_mode_with_a_trailing_space("?sslmode=verify-full ")]
    fn a_url_quaint_already_reads_is_left_alone(#[case] query: &str) {
        assert!(connect_options(&format!("{BASE}{query}")).is_none());
    }

    #[rstest]
    #[case::verify_full_with_root_cert(
        "?schema=tenant&sslmode=verify-full&sslrootcert=/bundle.pem&connection_limit=5",
        "?schema=tenant&sslmode=require&connection_limit=5&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::verify_ca_checks_the_hostname_too(
        "?sslmode=verify-ca",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::root_cert_alone_verifies(
        "?sslrootcert=/bundle.pem",
        "?sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::pinned_quaint_keys_win(
        "?sslmode=verify-full&sslrootcert=/ignored.pem&sslcert=/operator.pem&sslaccept=accept_invalid_certs",
        "?sslmode=require&sslcert=%2Foperator.pem&sslaccept=accept_invalid_certs"
    )]
    #[case::the_fragment_follows_the_query(
        "?sslmode=verify-full#writer",
        "?sslmode=require&sslaccept=strict#writer"
    )]
    #[case::an_empty_fragment_is_dropped(
        "?sslmode=verify-full#",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_mode(
        "?sslmode=verify-full\n",
        "?sslmode=require&sslaccept=strict"
    )]
    #[case::every_repeated_mode_is_rewritten(
        "?sslmode=verify-full&sslmode=allow",
        "?sslmode=require&sslmode=allow&sslaccept=strict"
    )]
    #[case::every_root_cert_becomes_a_cert(
        "?sslrootcert=/a.pem&sslrootcert=/b.pem",
        "?sslcert=%2Fpinned.pem&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::an_empty_root_cert_still_verifies(
        "?sslmode=require&sslrootcert=",
        "?sslmode=require&sslcert=%2Fpinned.pem&sslaccept=strict"
    )]
    #[case::other_keys_are_encoded_as_urlencode_does(
        "?sslmode=verify-full&options=-c%20search_path%3Dx~y*z&application_name=a+b",
        "?sslmode=require&options=-c+search_path%3Dx~y%2Az&application_name=a+b&sslaccept=strict"
    )]
    fn libpq_tls_is_rewritten_into_quaint_keys(#[case] query: &str, #[case] expected: &str) {
        let rewrite = connect_options(&format!("{BASE}{query}")).unwrap();
        let sslcerts = vec!["/pinned.pem".to_owned(); rewrite.root_certs.len()];

        assert_eq!(
            rewrite.pin(sslcerts).to_string(),
            format!("{BASE}{expected}")
        );
    }

    #[rstest]
    #[case::mixed_case("PostgreSQL://u@db/litellm?sslmode=verify-full")]
    #[case::upper_case_alias("POSTGRES://u@db/litellm?sslmode=verify-full")]
    fn a_rewrite_spells_the_scheme_in_lower_case_as_urlsplit_does(#[case] url: &str) {
        let rewrite = connect_options(url).unwrap().pin(vec![]).to_string();
        let (scheme, _) = url.split_once("://").unwrap();

        assert_eq!(
            rewrite,
            format!(
                "{}://u@db/litellm?sslmode=require&sslaccept=strict",
                scheme.to_lowercase()
            )
        );
    }

    #[rstest]
    #[case::default_port(
        "postgresql://u@DB.example.com/litellm?sslrootcert=/b.pem",
        "db.example.com",
        5432
    )]
    #[case::ipv6("postgresql://u@[::1]:6543/litellm?sslrootcert=/b.pem", "::1", 6543)]
    #[case::a_fragment(
        "postgresql://u@db.example.com/litellm?sslrootcert=/b.pem#writer",
        "db.example.com",
        5432
    )]
    #[case::socket_without_a_host(
        "postgresql://u@/litellm?host=/run/postgresql&sslrootcert=/b.pem",
        "",
        5432
    )]
    fn the_root_cert_names_the_server_it_is_for(
        #[case] url: &str,
        #[case] host: &str,
        #[case] port: u16,
    ) {
        assert_eq!(
            connect_options(url).unwrap().root_certs,
            vec![RootCert {
                path: "/b.pem".to_owned(),
                host: host.to_owned(),
                port,
            }]
        );
    }

    #[rstest]
    fn the_rewrite_reads_the_same_but_for_the_hostname_and_carries_only_keys_quaint_reads(
        #[values(
            None,
            Some("disable"),
            Some("allow"),
            Some("prefer"),
            Some("require"),
            Some("verify-ca"),
            Some("verify-full")
        )]
        sslmode: Option<&str>,
        #[values(None, Some("/root.pem"))] sslrootcert: Option<&str>,
        #[values(None, Some("strict"), Some("accept_invalid_certs"))] sslaccept: Option<&str>,
        #[values(None, Some("/operator.pem"))] sslcert: Option<&str>,
    ) {
        let original = format!(
            "{BASE}?{}",
            form_urlencoded::Serializer::new(String::new())
                .extend_pairs(
                    [
                        ("sslmode", sslmode),
                        ("sslrootcert", sslrootcert),
                        ("sslaccept", sslaccept),
                        ("sslcert", sslcert),
                    ]
                    .into_iter()
                    .filter_map(|(key, value)| value.map(|value| (key, value)))
                )
                .finish()
        );

        let rendered = connect_options(&original).map_or_else(
            || original.clone(),
            |rewrite| {
                let sslcerts = rewrite
                    .root_certs
                    .iter()
                    .map(|root| root.path.clone())
                    .collect();
                rewrite.pin(sslcerts).to_string()
            },
        );

        assert_eq!(tls(&rendered), quaint_checks_the_host_too(tls(&original)));
        assert!(
            Url::parse(&rendered)
                .unwrap()
                .query_pairs()
                .all(|(key, value)| key != "sslrootcert"
                    && !(key == "sslmode" && value.starts_with("verify-"))),
            "{rendered}"
        );
    }
}
