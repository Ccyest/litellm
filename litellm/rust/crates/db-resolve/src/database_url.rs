//! A database url split the way Python's `urlsplit` splits it, so a rewrite for another format changes the
//! query and leaves the rest as written.

use percent_encoding::{AsciiSet, NON_ALPHANUMERIC};

use crate::query::Query;

/// The characters Python's `urllib.parse.quote(text, safe="")` leaves as they are.
pub(crate) const UNRESERVED: AsciiSet = NON_ALPHANUMERIC
    .remove(b'-')
    .remove(b'.')
    .remove(b'_')
    .remove(b'~');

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
