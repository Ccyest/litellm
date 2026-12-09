//! A database url split the way Python's `urlsplit` splits it, so a rewrite for another format changes the
//! query and leaves the rest as written.

use std::{net::Ipv6Addr, path::PathBuf};

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};
use url::{Host, Url};

use crate::{
    location::{DEFAULT_PORT, HostParameter},
    query::Query,
    tls::Server,
};

/// The characters Python's `urllib.parse.quote(text, safe="")` leaves as they are.
pub(crate) const UNRESERVED: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

/// A bracketed host Python's `urlsplit` refuses. The message carries no part of the url, since the url may
/// carry a password.
#[derive(Debug, thiserror::Error)]
#[error("Invalid IPv6 URL")]
pub struct InvalidIpv6Url;

#[derive(Clone, PartialEq, Eq)]
pub(crate) struct DatabaseUrl {
    /// Everything before the `?`.
    pub head: String,
    /// `None` when the url has no `?` or nothing after it.
    pub query: Option<Query>,
    /// `None` when the url has no `#` or nothing after it.
    pub fragment: Option<String>,
}

impl DatabaseUrl {
    pub(crate) fn parse(url: &str) -> Self {
        let text = url_text(url);
        let (resource, fragment) = match text.split_once('#') {
            Some((resource, fragment)) => (resource, Some(fragment)),
            None => (text.as_str(), None),
        };
        let (head, query) = resource.split_once('?').unwrap_or((resource, ""));
        Self {
            head: head.to_owned(),
            query: (!query.is_empty()).then(|| Query::parse(query)),
            fragment: fragment
                .filter(|fragment| !fragment.is_empty())
                .map(str::to_owned),
        }
    }

    /// `Err` where `urlsplit` raises for the brackets around the host: a bracket left unclosed, text beside
    /// the brackets, or brackets around anything but an IPv6 address or an IPvFuture.
    pub(crate) fn check_host(&self) -> Result<(), InvalidIpv6Url> {
        let Some((_, rest)) = self.head.split_once("//") else {
            return Ok(());
        };
        let netloc = &rest[..rest.find('/').unwrap_or(rest.len())];
        let host_and_port = netloc.rsplit_once('@').map_or(netloc, |(_, host)| host);
        match (netloc.contains('['), netloc.contains(']')) {
            (false, false) => Ok(()),
            (true, true) => match host_and_port.split_once('[') {
                Some(("", bracketed)) => {
                    let (host, port) = bracketed.split_once(']').unwrap_or((bracketed, ""));
                    match port.is_empty() || port.starts_with(':') {
                        true => bracketed_host(host),
                        false => Err(InvalidIpv6Url),
                    }
                }
                _ => Err(InvalidIpv6Url),
            },
            _ => Err(InvalidIpv6Url),
        }
    }
}

fn bracketed_host(host: &str) -> Result<(), InvalidIpv6Url> {
    let valid = match host.strip_prefix('v') {
        Some(future) => future.split_once('.').is_some_and(|(version, rest)| {
            !version.is_empty()
                && version.chars().all(|c| c.is_ascii_hexdigit())
                && !rest.is_empty()
        }),
        None => {
            let address = host.split_once('%').map_or(host, |(address, _)| address);
            address.parse::<Ipv6Addr>().is_ok()
        }
    };
    valid.then_some(()).ok_or(InvalidIpv6Url)
}

/// `url` as Python's `urlsplit` reads it: without leading whitespace, without any tab or line break, and
/// with its scheme in lower case.
fn url_text(url: &str) -> String {
    let text: String = url
        .trim_start_matches(|c: char| c <= ' ')
        .chars()
        .filter(|c| !matches!(c, '\t' | '\r' | '\n'))
        .collect();
    match text.split_once(':') {
        Some((scheme, rest)) if is_scheme(scheme) => {
            format!("{}:{rest}", scheme.to_ascii_lowercase())
        }
        _ => text,
    }
}

fn is_scheme(text: &str) -> bool {
    text.starts_with(|c: char| c.is_ascii_alphabetic())
        && text
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, '+' | '-' | '.'))
}

/// The server a client reaches the url at, for a caller that asks it before connecting: libpq's `?host=`
/// when it names one socket directory or one host, which takes the url's port, and otherwise the url's own
/// host. A list of hosts falls back to the url's, since the native pool refuses one by name.
pub(crate) fn server(head: &str, query: &Query) -> Server {
    let (host, port) = url_server(head);
    match HostParameter::read(query) {
        Some(HostParameter::Socket(directory)) => Server::Socket(PathBuf::from(directory)),
        Some(HostParameter::Tcp(named)) => Server::Tcp {
            host: named.to_owned(),
            port,
        },
        Some(HostParameter::List) | None => Server::Tcp { host, port },
    }
}

/// The host and port the url's `head` names.
pub(crate) fn url_server(head: &str) -> (String, u16) {
    let parsed = Url::parse(head).ok();
    let host = parsed.as_ref().and_then(Url::host).map(|host| match host {
        Host::Ipv6(address) => address.to_string(),
        other => other.to_string().to_lowercase(),
    });
    let port = parsed.as_ref().and_then(Url::port).unwrap_or(DEFAULT_PORT);
    (host.unwrap_or_default(), port)
}
