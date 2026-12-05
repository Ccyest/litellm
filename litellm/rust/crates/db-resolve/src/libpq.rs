//! The url a libpq client such as psycopg connects with, for the url quaint connects with. libpq reads
//! `sslcert` as a client certificate where quaint reads it as the CA, and refuses quaint's own keys.

use std::fmt;

use percent_encoding::{percent_decode_str, utf8_percent_encode};

use crate::{
    database_url::{DatabaseUrl, InvalidIpv6Url, UNRESERVED},
    query::{Key, SslModeText},
    tls::SslAccept,
};

/// `url` with its credentials encoded for libpq, its query cut down to the keys libpq reads, and quaint's
/// CA moved back to `sslrootcert`. quaint verifies chain and hostname under any `sslaccept` but
/// `accept_invalid_certs`, which libpq does only in `verify-full`, so that is the mode a verifying url
/// gets unless it disables TLS. Without verification the CA is dropped and `sslmode` is kept as written.
/// A libpq `sslrootcert` under a mode that does not verify gets `verify-full` too, since the rewrite for
/// quaint makes quaint check chain and hostname for it. A url that carries `sslkey` already speaks libpq's
/// client certificate dialect and keeps its TLS keys. A host `urlsplit` refuses is refused, since libpq
/// would echo the whole url, password included.
pub fn connect_options(url: &str) -> Result<ConnectOptions, InvalidIpv6Url> {
    let parts = DatabaseUrl::parse(url);
    parts.check_host()?;
    let head = canonical_head(&parts.head);
    let Some(query) = parts.query else {
        return Ok(match head == parts.head {
            true => ConnectOptions(Form::AsWritten(url.to_owned())),
            false => ConnectOptions(Form::Respelled {
                head,
                query: Vec::new(),
                fragment: parts.fragment,
            }),
        });
    };
    let pairs: Vec<(Option<Key>, &str)> = query
        .pairs()
        .filter(|(_, value)| !value.is_empty())
        .map(|(name, value)| (name.parse().ok(), value))
        .collect();
    let sslaccept = pairs
        .iter()
        .find(|(key, _)| *key == Some(Key::Sslaccept))
        .map(|(_, value)| *value);
    let kept = pairs
        .iter()
        .filter_map(|(key, value)| Some(((*key)?, (*value).to_owned())))
        .filter(|(key, _)| key.read_by_libpq())
        .collect();
    Ok(ConnectOptions(Form::Respelled {
        head,
        query: libpq_tls(kept, sslaccept),
        fragment: parts.fragment,
    }))
}

/// What libpq connects with, rendered as its url by `Display`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConnectOptions(Form);

#[derive(Clone, Debug, PartialEq, Eq)]
enum Form {
    /// A url libpq reads as the operator wrote it.
    AsWritten(String),
    Respelled {
        head: String,
        query: Vec<(Key, String)>,
        fragment: Option<String>,
    },
}

impl fmt::Display for ConnectOptions {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match &self.0 {
            Form::AsWritten(url) => formatter.write_str(url),
            Form::Respelled {
                head,
                query,
                fragment,
            } => {
                formatter.write_str(head)?;
                let query: Vec<String> = query
                    .iter()
                    .map(|(key, value)| format!("{key}={}", quote(value)))
                    .collect();
                if !query.is_empty() {
                    write!(formatter, "?{}", query.join("&"))?;
                }
                match fragment {
                    Some(fragment) => write!(formatter, "#{fragment}"),
                    None => Ok(()),
                }
            }
        }
    }
}

fn libpq_tls(pairs: Vec<(Key, String)>, sslaccept: Option<&str>) -> Vec<(Key, String)> {
    let has = |wanted: Key| pairs.iter().any(|(key, _)| *key == wanted);
    if has(Key::Sslkey) {
        return pairs;
    }
    let sslmode = pairs
        .iter()
        .find(|(key, _)| *key == Key::Sslmode)
        .map(|(_, value)| value.clone());
    let mode: Option<SslModeText> = sslmode.as_deref().and_then(|mode| mode.parse().ok());
    let accepts_any = sslaccept.map(str::parse) == Some(Ok(SslAccept::AcceptInvalidCerts));
    if !has(Key::Sslcert) {
        let settled = accepts_any
            || matches!(
                mode,
                Some(SslModeText::VerifyCa | SslModeText::VerifyFull | SslModeText::Disable)
            );
        if !has(Key::Sslrootcert) || settled {
            return pairs;
        }
        return pairs
            .into_iter()
            .filter(|(key, _)| *key != Key::Sslmode)
            .chain([verify_full()])
            .collect();
    }
    let rest = pairs
        .iter()
        .filter(|(key, _)| !matches!(key, Key::Sslcert | Key::Sslmode))
        .cloned();
    if sslaccept.is_none() || accepts_any || mode == Some(SslModeText::Disable) {
        return rest
            .chain(sslmode.map(|mode| (Key::Sslmode, mode)))
            .collect();
    }
    let root_certs = pairs
        .iter()
        .filter(|(key, _)| *key == Key::Sslcert && !has(Key::Sslrootcert))
        .map(|(_, path)| (Key::Sslrootcert, path.clone()));
    rest.chain(root_certs).chain([verify_full()]).collect()
}

fn verify_full() -> (Key, String) {
    (
        Key::Sslmode,
        <&str>::from(SslModeText::VerifyFull).to_owned(),
    )
}

fn canonical_head(head: &str) -> String {
    let Some((scheme, rest)) = head.split_once("://") else {
        return head.to_owned();
    };
    let (netloc, path) = rest.split_at(rest.find('/').unwrap_or(rest.len()));
    let Some((userinfo, hostport)) = netloc.rsplit_once('@') else {
        return head.to_owned();
    };
    let userinfo = match userinfo.split_once(':') {
        Some((user, password)) => format!("{}:{}", reencode(user), reencode(password)),
        None => reencode(userinfo),
    };
    format!("{scheme}://{userinfo}@{hostport}{path}")
}

fn reencode(text: &str) -> String {
    quote(&percent_decode_str(text).decode_utf8_lossy())
}

/// Python's `urllib.parse.quote(text, safe="")`, so libpq never reads a `+` as a space.
fn quote(text: &str) -> String {
    utf8_percent_encode(text, &UNRESERVED).to_string()
}

#[cfg(test)]
mod tests {
    use rstest::rstest;

    use super::connect_options;

    fn libpq_url(url: &str) -> Result<String, crate::InvalidIpv6Url> {
        connect_options(url).map(|options| options.to_string())
    }

    #[rstest]
    #[case::quaint_keys_dropped_and_libpq_keys_kept(
        "postgresql://u@pooler:6543/db?schema=tenant&pgbouncer=true&connection_limit=5&connect_timeout=3&channel_binding=require&options=-c%20statement_timeout%3D5000",
        "postgresql://u@pooler:6543/db?connect_timeout=3&options=-c%20statement_timeout%3D5000"
    )]
    #[case::an_unverified_mode_is_passed_on_as_written(
        "postgresql://writer/db?sslmode=allow",
        "postgresql://writer/db?sslmode=allow"
    )]
    #[case::empty_values_are_dropped(
        "postgresql://writer/db?connect_timeout=&application_name=billing",
        "postgresql://writer/db?application_name=billing"
    )]
    #[case::a_ca_without_verification_leaves_libpq_its_defaults(
        "postgresql://writer/db?sslcert=/ca.pem",
        "postgresql://writer/db"
    )]
    #[case::strict_becomes_verify_full_with_the_ca_as_root(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::any_accept_mode_but_accept_invalid_certs_verifies(
        "postgresql://writer/db?sslmode=require&sslcert=/ca.pem&sslaccept=yes",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::disable_stays_off(
        "postgresql://writer/db?sslmode=disable&sslcert=/ca.pem&sslaccept=strict",
        "postgresql://writer/db?sslmode=disable"
    )]
    #[case::prefer_with_verification_becomes_verify_full(
        "postgresql://writer/db?sslmode=prefer&sslaccept=strict&sslcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::an_explicit_root_cert_wins_over_the_quaint_ca(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslcert=/pinned.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::every_quaint_ca_becomes_a_root_cert(
        "postgresql://writer/db?sslcert=/a.pem&sslcert=/b.pem&sslaccept=strict",
        "postgresql://writer/db?sslrootcert=%2Fa.pem&sslrootcert=%2Fb.pem&sslmode=verify-full"
    )]
    #[case::the_fragment_is_kept(
        "postgresql://writer/db?sslmode=require&sslaccept=strict&sslcert=/ca.pem#tag",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full#tag"
    )]
    #[case::a_query_left_empty_is_dropped_before_the_fragment(
        "postgresql://writer/db?schema=x#frag",
        "postgresql://writer/db#frag"
    )]
    #[case::a_trailing_newline_is_not_part_of_the_query(
        "postgresql://writer/db?sslmode=require\n",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::a_trailing_space_is_part_of_the_value(
        "postgresql://writer/db?sslmode=require ",
        "postgresql://writer/db?sslmode=require%20"
    )]
    #[case::a_mixed_case_scheme_is_lowercased_for_psycopg(
        "PostgreSQL://writer/db?sslmode=require",
        "postgresql://writer/db?sslmode=require"
    )]
    #[case::an_upper_case_scheme_with_a_user_is_lowercased_for_psycopg(
        "POSTGRES://u@writer/db?connect_timeout=3",
        "postgres://u@writer/db?connect_timeout=3"
    )]
    #[case::an_empty_query_is_left_alone("postgresql://writer/db?", "postgresql://writer/db?")]
    #[case::a_libpq_root_cert_verifies_what_quaint_verifies(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_root_cert_alone_verifies(
        "postgresql://writer/db?sslrootcert=/ca.pem",
        "postgresql://writer/db?sslrootcert=%2Fca.pem&sslmode=verify-full"
    )]
    #[case::a_libpq_verify_ca_stays_chain_only(
        "postgresql://writer/db?sslmode=verify-ca&sslrootcert=/ca.pem",
        "postgresql://writer/db?sslmode=verify-ca&sslrootcert=%2Fca.pem"
    )]
    #[case::a_libpq_root_cert_under_accept_invalid_certs_is_left_alone(
        "postgresql://writer/db?sslmode=require&sslrootcert=/ca.pem&sslaccept=accept_invalid_certs",
        "postgresql://writer/db?sslmode=require&sslrootcert=%2Fca.pem"
    )]
    #[case::a_client_certificate_url_is_left_to_libpq(
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=/ca.pem&sslcert=/client.crt&sslkey=/client.key",
        "postgresql://writer/db?sslmode=verify-full&sslrootcert=%2Fca.pem&sslcert=%2Fclient.crt&sslkey=%2Fclient.key"
    )]
    #[case::a_bracketed_ipv6_host_is_kept(
        "postgresql://writer@[::1]:5433/db?connect_timeout=3",
        "postgresql://writer@[::1]:5433/db?connect_timeout=3"
    )]
    #[case::a_bracketed_ipv6_host_with_a_zone_is_kept(
        "postgresql://writer@[fe80::1%25eth0]/db",
        "postgresql://writer@[fe80::1%25eth0]/db"
    )]
    fn a_quaint_url_becomes_the_url_libpq_reads(#[case] url: &str, #[case] expected: &str) {
        assert_eq!(libpq_url(url).unwrap(), expected);
    }

    #[rstest]
    fn an_empty_password_keeps_its_separator() {
        let url = format!("postgresql://{}@writer/db", ["u", ""].join(":"));

        assert_eq!(libpq_url(&url).unwrap(), url);
    }

    #[rstest]
    fn credentials_are_reencoded_for_libpq() {
        let url = |password: &str| {
            let userinfo = ["u", password].join(":");
            format!("postgresql://{userinfo}@writer:5433/litellm")
        };

        assert_eq!(
            libpq_url(&url(&["wr ong", "'p%zw"].concat())).unwrap(),
            url(&["wr%20ong", "%27p%25zw"].concat())
        );
    }

    /// libpq echoes a url it cannot parse, password included, so a host Python's `urlsplit` refuses is
    /// refused here, before psycopg sees it, with a message that does not carry the url.
    #[rstest]
    #[case::an_unclosed_bracket("[::1/db?sslmode=require")]
    #[case::an_unclosed_bracket_without_a_query("[::1/db")]
    #[case::a_closing_bracket_alone("::1]/db")]
    #[case::text_after_the_brackets("[::1]x/db")]
    #[case::text_before_the_brackets("h[::1]/db")]
    #[case::empty_brackets("[]/db")]
    #[case::an_ipv4_address_in_brackets("[127.0.0.1]/db")]
    fn a_malformed_ipv6_host_is_refused_without_echoing_the_url(#[case] host_and_path: &str) {
        let secret = ["credential", "value"].join("-");
        let url = format!("postgresql://u:{secret}@{host_and_path}");

        let error = libpq_url(&url).unwrap_err().to_string();

        assert!(!error.contains(&secret), "{error}");
        assert_eq!(error, "Invalid IPv6 URL");
    }
}
